from __future__ import annotations

import hmac
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Literal, Optional, Tuple

import yaml

logger = logging.getLogger("mcp-ltm-server.config")

AccessMode = Literal["ro", "rw"]

_BUNDLE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(ValueError):
    """Raised when the OKF server configuration is invalid."""


@dataclass(frozen=True)
class BundleConfig:
    name: str
    path: Path
    description: str = ""

    @property
    def normalized_root(self) -> str:
        return os.path.normcase(str(self.path.resolve()))


@dataclass(frozen=True)
class AgentProfile:
    name: str
    token: str
    bundles: Dict[str, AccessMode] = field(default_factory=dict)
    default_bundle: Optional[str] = None

    def access_for(self, bundle_name: str) -> Optional[AccessMode]:
        return self.bundles.get(bundle_name)

    def can_read(self, bundle_name: str) -> bool:
        return bundle_name in self.bundles

    def can_write(self, bundle_name: str) -> bool:
        return self.bundles.get(bundle_name) == "rw"


@dataclass(frozen=True)
class ServerConfig:
    host: str
    port: int
    bundles: Dict[str, BundleConfig]
    agents: Dict[str, AgentProfile]
    max_file_bytes: int = 512 * 1024
    # Revision snapshots kept per document path before destructive writes (#49);
    # 0 disables snapshots. Configured via server.revisions_keep.
    revisions_keep: int = 5
    # Extra directories that okf_import may read from (the bundle root itself
    # is always allowed). Configured via server.import_roots in config.yaml.
    import_roots: Tuple[Path, ...] = ()

    def authenticate(self, raw_token: str) -> Optional[AgentProfile]:
        """Constant-time lookup across all valid agent tokens."""
        if not raw_token:
            return None
        matched: Optional[AgentProfile] = None
        for profile in self.agents.values():
            if hmac.compare_digest(profile.token.encode("utf-8"), raw_token.encode("utf-8")):
                matched = profile
        return matched


def _expand_token(raw_value: object, agent_name: str) -> Optional[str]:
    """Expand ${ENV_VAR} references safely; reject missing, empty, or unresolved tokens."""
    if not isinstance(raw_value, str):
        logger.warning("Agent '%s' skipped: token must be a string.", agent_name)
        return None
    text = raw_value.strip()
    if not text:
        logger.warning("Agent '%s' skipped: empty token.", agent_name)
        return None

    missing: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        var = match.group(1)
        val = os.getenv(var)
        if val is None or val == "":
            missing.append(var)
            return ""
        return val

    expanded = _ENV_REF_RE.sub(_replace, text).strip()
    if missing:
        logger.warning(
            "Agent '%s' skipped: unresolved environment variable(s) %s.",
            agent_name,
            ", ".join(missing),
        )
        return None
    if "${" in expanded or not expanded:
        logger.warning("Agent '%s' skipped: token contains unresolved placeholder or is empty.", agent_name)
        return None
    return expanded


def _validate_no_overlapping_bundles(bundles: Dict[str, BundleConfig]) -> None:
    """Reject identical or nested bundle directories so ACL boundaries cannot be bypassed."""
    items = [(b.name, Path(b.normalized_root)) for b in bundles.values()]
    for i in range(len(items)):
        name_a, root_a = items[i]
        for j in range(i + 1, len(items)):
            name_b, root_b = items[j]
            if root_a == root_b:
                raise ConfigError(
                    f"Bundles '{name_a}' and '{name_b}' point to the same directory: {root_a}"
                )
            if root_a in root_b.parents or root_b in root_a.parents:
                raise ConfigError(
                    f"Bundles '{name_a}' ({root_a}) and '{name_b}' ({root_b}) overlap (nested directories are not allowed)."
                )


def load_config(config_path: str | Path) -> ServerConfig:
    """Load and validate config.yaml."""
    path = Path(config_path).expanduser()
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError("Top-level configuration must be a YAML mapping.")

    server_raw = raw.get("server") or {}
    if not isinstance(server_raw, dict):
        raise ConfigError("'server' section must be a mapping.")
    host = str(server_raw.get("host", os.getenv("MCP_HOST", "0.0.0.0")))
    try:
        port = int(server_raw.get("port", os.getenv("MCP_PORT", "8000")))
    except (TypeError, ValueError) as exc:
        raise ConfigError("'server.port' must be an integer.") from exc

    try:
        max_file_bytes = int(server_raw.get("max_file_bytes", 512 * 1024))
    except (TypeError, ValueError) as exc:
        raise ConfigError("'server.max_file_bytes' must be an integer.") from exc
    if max_file_bytes < 1024:
        raise ConfigError("'server.max_file_bytes' must be at least 1024 bytes.")

    try:
        revisions_keep = int(server_raw.get("revisions_keep", 5))
    except (TypeError, ValueError) as exc:
        raise ConfigError("'server.revisions_keep' must be an integer.") from exc
    if revisions_keep < 0:
        raise ConfigError(
            "'server.revisions_keep' must be 0 or greater (0 disables revision snapshots)."
        )

    bundles_raw = raw.get("bundles") or {}
    if not isinstance(bundles_raw, dict) or not bundles_raw:
        raise ConfigError("'bundles' must be a non-empty mapping.")

    base_dir = path.resolve().parent

    import_roots_raw = server_raw.get("import_roots") or []
    if not isinstance(import_roots_raw, list):
        raise ConfigError("'server.import_roots' must be a list of directory paths.")
    import_roots: list[Path] = []
    for item in import_roots_raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError("'server.import_roots' entries must be non-empty path strings.")
        raw_root = Path(os.path.expandvars(item)).expanduser()
        resolved_root = (
            (base_dir / raw_root).resolve() if not raw_root.is_absolute() else raw_root.resolve()
        )
        if resolved_root not in import_roots:
            import_roots.append(resolved_root)

    bundles: Dict[str, BundleConfig] = {}
    for name, cfg in bundles_raw.items():
        if not isinstance(name, str) or not _BUNDLE_NAME_RE.match(name):
            raise ConfigError(
                f"Invalid bundle name '{name}'. Use letters, digits, '-' or '_'."
            )
        if not isinstance(cfg, dict) or not cfg.get("path"):
            raise ConfigError(f"Bundle '{name}' must define a 'path'.")
        raw_p = Path(os.path.expandvars(str(cfg["path"]))).expanduser()
        resolved_p = (base_dir / raw_p).resolve() if not raw_p.is_absolute() else raw_p.resolve()
        desc = str(cfg.get("description", "")).strip()
        bundles[name] = BundleConfig(name=name, path=resolved_p, description=desc)

    _validate_no_overlapping_bundles(bundles)

    agents_raw = raw.get("agents") or {}
    if not isinstance(agents_raw, dict):
        raise ConfigError("'agents' section must be a mapping.")

    agents: Dict[str, AgentProfile] = {}
    seen_tokens: Dict[str, str] = {}
    for agent_name, cfg in agents_raw.items():
        if not isinstance(agent_name, str) or not _BUNDLE_NAME_RE.match(agent_name):
            raise ConfigError(
                f"Invalid agent name '{agent_name}'. Use letters, digits, '-' or '_'."
            )
        if not isinstance(cfg, dict):
            raise ConfigError(f"Agent '{agent_name}' configuration must be a mapping.")

        token = _expand_token(cfg.get("token"), agent_name)
        if token is None:
            continue
        if token in seen_tokens:
            raise ConfigError(
                f"Duplicate bearer token configured for agents '{seen_tokens[token]}' and '{agent_name}'."
            )
        seen_tokens[token] = agent_name

        grants_raw = cfg.get("bundles") or {}
        if not isinstance(grants_raw, dict):
            raise ConfigError(f"Agent '{agent_name}.bundles' must be a mapping.")
        grants: Dict[str, AccessMode] = {}
        for bname, mode in grants_raw.items():
            if bname not in bundles:
                raise ConfigError(
                    f"Agent '{agent_name}' references unknown bundle '{bname}'."
                )
            if mode not in ("ro", "rw"):
                raise ConfigError(
                    f"Agent '{agent_name}' bundle '{bname}' has invalid access '{mode}' (expected 'ro' or 'rw')."
                )
            grants[bname] = mode

        default_bundle = cfg.get("default_bundle")
        if default_bundle is not None:
            default_bundle = str(default_bundle)
            if default_bundle not in grants:
                raise ConfigError(
                    f"Agent '{agent_name}' default_bundle '{default_bundle}' is not in its granted bundles."
                )

        agents[agent_name] = AgentProfile(
            name=agent_name,
            token=token,
            bundles=grants,
            default_bundle=default_bundle,
        )

    return ServerConfig(
        host=host,
        port=port,
        bundles=bundles,
        agents=agents,
        max_file_bytes=max_file_bytes,
        revisions_keep=revisions_keep,
        import_roots=tuple(import_roots),
    )


class ConfigManager:
    """Thread-safe hot-reloading wrapper around config.yaml."""

    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path).expanduser()
        self._lock = threading.Lock()
        self._config: Optional[ServerConfig] = None
        self._fingerprint: Optional[Tuple[int, int]] = None

    def _stat_fingerprint(self) -> Tuple[int, int]:
        st = self.config_path.stat()
        return (st.st_mtime_ns, st.st_size)

    def get(self, force_reload: bool = False) -> ServerConfig:
        with self._lock:
            fp = self._stat_fingerprint()
            if force_reload or self._config is None or self._fingerprint != fp:
                cfg = load_config(self.config_path)
                self._config = cfg
                self._fingerprint = fp
                logger.info(
                    "Loaded OKF config from %s (%d bundle(s), %d active agent(s)).",
                    self.config_path,
                    len(cfg.bundles),
                    len(cfg.agents),
                )
            return self._config
