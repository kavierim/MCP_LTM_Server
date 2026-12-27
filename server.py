from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import subprocess
import tomllib
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent

from config import AgentProfile, BundleConfig, ConfigError, ConfigManager, ServerConfig
from okf_store import (
    OKF_VERSION,
    RECOMMENDED_TYPES,
    OKFConflictError,
    OKFError,
    OKFNotFoundError,
    OKFSecurityError,
    OKFStaleVersionError,
    OKFStore,
    paginate_search_hits,
)

load_dotenv()

_REPO_ROOT = Path(__file__).resolve().parent
_PYPROJECT_PATH = _REPO_ROOT / "pyproject.toml"
_PACKAGE_NAME = "okf-mcp-server"


def read_project_version(pyproject_path: Path = _PYPROJECT_PATH) -> str:
    """Read ``[project].version`` from pyproject.toml (single source of truth).

    Falls back to installed package metadata when the checkout file is not
    readable, and to ``"unknown"`` when neither yields a version.
    """
    try:
        with Path(pyproject_path).open("rb") as fh:
            data = tomllib.load(fh)
        version = str(data.get("project", {}).get("version", "")).strip()
        if version:
            return version
    except (OSError, tomllib.TOMLDecodeError, ValueError, AttributeError):
        pass
    try:
        return importlib_metadata.version(_PACKAGE_NAME)
    except importlib_metadata.PackageNotFoundError:
        return "unknown"


# Public release number exposed as /health.server_version and MCP
# initialize serverInfo.version. Bump only in pyproject.toml.
__version__ = read_project_version()
# Process start time: one boundary for started_at and the tool-schema hashes.
SERVER_STARTED_AT = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
HEALTH_DETAIL_FULL = os.getenv("HEALTH_DETAIL", "").strip().lower() == "full"


def _git_output(args: List[str]) -> str:
    """Run a read-only git command in the repo checkout; '' on any failure."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(_REPO_ROOT), *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def collect_build_details() -> Dict[str, str]:
    """Build details exposed only behind HEALTH_DETAIL=full (never by default)."""
    if not (_REPO_ROOT / ".git").exists():
        return {"git_sha": "", "git_branch": "", "build_date": ""}
    return {
        "git_sha": _git_output(["rev-parse", "--short", "HEAD"]),
        "git_branch": _git_output(["rev-parse", "--abbrev-ref", "HEAD"]),
        "build_date": _git_output(["log", "-1", "--format=%cI"]),
    }


_BUILD_DETAILS: Dict[str, str] = collect_build_details() if HEALTH_DETAIL_FULL else {}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("mcp-ltm-server")

CONFIG_PATH = os.getenv("OKF_CONFIG_PATH", "config.yaml")
config_manager = ConfigManager(CONFIG_PATH)

# Request-scoped authenticated agent & config snapshot.
_agent_ctx: contextvars.ContextVar[Optional[AgentProfile]] = contextvars.ContextVar(
    "okf_agent_ctx", default=None
)
_config_ctx: contextvars.ContextVar[Optional[ServerConfig]] = contextvars.ContextVar(
    "okf_config_ctx", default=None
)


class _AccessDeniedError(OKFError):
    """Raised when authentication is missing or a write is denied by ACL."""

    code = "access_denied"


class _BundleNotFoundError(OKFError):
    """Raised when a bundle is unknown or not granted to this agent."""

    code = "not_found"


def _get_ctx() -> Tuple[AgentProfile, ServerConfig]:
    agent = _agent_ctx.get()
    cfg = _config_ctx.get()
    if agent is None or cfg is None:
        raise _AccessDeniedError("Authentication context missing.")
    return agent, cfg


def _resolve_bundle(
    bundle: Optional[str],
    *,
    require_write: bool = False,
) -> Tuple[AgentProfile, BundleConfig, OKFStore]:
    agent, cfg = _get_ctx()
    target = (bundle or "").strip()
    if not target:
        if agent.default_bundle:
            target = agent.default_bundle
        elif not require_write and len(agent.bundles) == 1:
            target = next(iter(agent.bundles))
        else:
            allowed = ", ".join(
                f"{name} ({mode})" for name, mode in sorted(agent.bundles.items())
            )
            raise OKFError(
                f"Specify 'bundle'. Available bundles for this agent: {allowed or 'none'}."
            )

    access = agent.access_for(target)
    if access is None:
        raise _BundleNotFoundError(f"Bundle '{target}' not found or access denied.")
    if require_write and access != "rw":
        raise _AccessDeniedError(
            f"Write denied: agent '{agent.name}' has read-only ('ro') access to bundle '{target}'."
        )

    bundle_cfg = cfg.bundles[target]
    return agent, bundle_cfg, OKFStore(bundle_cfg, max_file_bytes=cfg.max_file_bytes)


def _json(payload: object) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _ok_result(payload: object) -> CallToolResult:
    """Wrap a successful JSON payload in a normal MCP tool result."""
    return CallToolResult(content=[TextContent(type="text", text=_json(payload))])


def _error_code(exc: OKFError) -> str:
    """Map OKF domain/ACL errors to stable machine-readable codes."""
    if isinstance(exc, _AccessDeniedError):
        return exc.code
    if isinstance(exc, _BundleNotFoundError):
        return exc.code
    if isinstance(exc, OKFSecurityError):
        # Path traversal, bundle escape, or reserved-path misuse.
        return "access_denied"
    if isinstance(exc, OKFNotFoundError):
        return "not_found"
    if isinstance(exc, OKFStaleVersionError):
        # Optimistic-concurrency precondition (expected_etag / expected_updated_at)
        # no longer matches the stored document: the caller must re-read and retry.
        return "stale_version"
    if isinstance(exc, OKFConflictError):
        # A move whose destination is already occupied is a state conflict;
        # duplicate writes are reported as 'exists'.
        if "Destination already exists" in str(exc):
            return "conflict"
        return "exists"
    if isinstance(exc, OKFError):
        return "validation"
    return "other"


def _error_result(exc: OKFError) -> CallToolResult:
    """Return a tool error as an MCP isError result with a structured payload."""
    payload = {"error": {"code": _error_code(exc), "message": str(exc)}}
    return CallToolResult(
        content=[TextContent(type="text", text=_json(payload))],
        structured_content=payload,
        is_error=True,
    )


# --- MCP Tools ---


class AuthContextMiddleware:
    """Bind per-message agent/config context from the inbound HTTP request.

    Streamable HTTP tool handlers execute in a long-lived session task started
    during initialize, where request-scoped contextvars set by the ASGI auth
    middleware are not visible. Each MCP message carries the Starlette Request
    that delivered it in ``ctx.request``, so re-authenticate its Bearer token
    per message and expose the result through the same contextvars as before.
    """

    async def __call__(self, ctx, call_next):
        request = ctx.request
        if request is None:
            return await call_next(ctx)

        auth_header = request.headers.get("authorization", "")
        token = ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(" ", 1)[1].strip()

        agent = cfg = None
        if token:
            try:
                cfg = config_manager.get()
                agent = cfg.authenticate(token)
            except ConfigError:
                agent = cfg = None

        agent_tok = _agent_ctx.set(agent)
        cfg_tok = _config_ctx.set(cfg)
        try:
            return await call_next(ctx)
        finally:
            _agent_ctx.reset(agent_tok)
            _config_ctx.reset(cfg_tok)


mcp = MCPServer(
    "OKF-Memory",
    version=__version__,
    instructions=(
        "Single-user multi-bundle Open Knowledge Format (OKF v0.3) memory server. "
        "Start by calling okf_bundles to see which bundles are accessible ('ro' or 'rw'), "
        "use okf_browse or okf_search to locate existing notes, prefer relative Markdown links, "
        "and use okf_move / okf_delete(mode='archive') / okf_audit to keep bundles organized."
    ),
    middleware=[AuthContextMiddleware()],
)


@mcp.tool()
def okf_bundles() -> CallToolResult:
    """List OKF bundles accessible to this agent with purpose and access mode ('ro' or 'rw')."""
    # Each bundle entry also carries stats from the canonical bundle_stats()
    # memo: document_count (live documents, same count as okf_audit),
    # archived_count (documents under _archive/), last_updated (newest
    # timestamp in the bundle log; null when none) and log_truncated (true when
    # the log scan hit its byte budget). Only granted bundles are listed.
    try:
        agent, cfg = _get_ctx()
        items = []
        for name, mode in sorted(agent.bundles.items()):
            bundle_cfg = cfg.bundles[name]
            store = OKFStore(bundle_cfg, max_file_bytes=cfg.max_file_bytes)
            stats = store.bundle_stats()
            items.append(
                {
                    "name": name,
                    "access": mode,
                    "default": name == agent.default_bundle,
                    "description": bundle_cfg.description,
                    "document_count": stats["document_count"],
                    "archived_count": stats["archived_count"],
                    "last_updated": stats["last_updated"],
                    "log_truncated": stats["log_truncated"],
                }
            )
        return _ok_result({"agent": agent.name, "okf_version": OKF_VERSION, "bundles": items})
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_browse(bundle: Optional[str] = None, scope: str = "") -> CallToolResult:
    """
    Read a bundle's index.md (root or subdirectory scope) and list folders/documents.
    'unindexed_documents' lists documents in the scope that are not linked from its index.md.
    Use this first to understand the structure of an OKF bundle before searching or writing.
    """
    try:
        _agent, _bcfg, store = _resolve_bundle(bundle, require_write=False)
        return _ok_result(store.browse(scope))
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_search(
    query: str,
    bundle: Optional[str] = None,
    scope: str = "",
    doc_type: Optional[str] = None,
    tags: Optional[List[str]] = None,
    include_archived: bool = False,
    limit: int = 15,
    offset: int = 0,
    fuzzy: bool = True,
) -> CallToolResult:
    """
    Search OKF documents across title, tags, description, path, and body.
    If 'bundle' is omitted, searches all bundles accessible to this agent.

    Each query token matches by exact lowercase substring first. With
    fuzzy=True (default) a token without an exact hit may also match a Finnish
    inflected/stemmed word (shared 6-character prefix, tokens of >= 5 chars) or
    a word within edit distance <= 2 (tokens of >= 7 chars); those hits have
    clearly lower weights and always rank below exact matches (see 'match').
    Pass fuzzy=False for exact-substring-only matching.

    Results include 'score', 'match' ('exact'|'fuzzy'), 'count', 'total',
    'offset', 'limit', 'has_more' and 'next_offset'. 'limit' is clamped to
    1..50; page through more hits with offset=next_offset while has_more=True.
    """
    try:
        agent, cfg = _get_ctx()
        clamped_limit = max(1, min(int(limit), 50))
        start = max(0, int(offset))
        if bundle and bundle.strip():
            _agent, _bcfg, store = _resolve_bundle(bundle, require_write=False)
            all_hits = store.search_all(
                query,
                scope=scope,
                doc_type=doc_type,
                tags=tags,
                include_archived=include_archived,
                fuzzy=fuzzy,
            )
        else:
            all_hits = []
            for bname in sorted(agent.bundles):
                store = OKFStore(cfg.bundles[bname], max_file_bytes=cfg.max_file_bytes)
                all_hits.extend(
                    store.search_all(
                        query,
                        scope=scope,
                        doc_type=doc_type,
                        tags=tags,
                        include_archived=include_archived,
                        fuzzy=fuzzy,
                    )
                )
            all_hits.sort(
                key=lambda item: (
                    item.get("match") == "exact",
                    item["score"],
                    item["updated_at"],
                ),
                reverse=True,
            )
        page = paginate_search_hits(all_hits, limit=clamped_limit, offset=start)
        return _ok_result({"query": query, **page})
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_read(bundle: str, path: str) -> CallToolResult:
    """
    Read a full OKF document (YAML frontmatter, Markdown body, and relative links).
    The response also carries the document's version handle: 'etag' (content hash
    'sha256:<16 hex>' of the stored file) and 'updated_at' (effective version
    timestamp: frontmatter updated_at, then created_at, then file mtime). Pass
    either back as expected_etag / expected_updated_at on okf_update, okf_move or
    okf_delete for optimistic concurrency on shared ('rw') bundles.
    """
    try:
        _agent, _bcfg, store = _resolve_bundle(bundle, require_write=False)
        return _ok_result(store.read(path))
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_write(
    title: str,
    content: str,
    bundle: Optional[str] = None,
    doc_type: str = "note",
    scope: str = "",
    description: Optional[str] = None,
    tags: Optional[List[str]] = None,
    links: Optional[List[str]] = None,
    resource: Optional[str] = None,
    slug: Optional[str] = None,
    overwrite: bool = False,
) -> CallToolResult:
    """
    Create a new OKF Markdown document (requires 'rw' access).
    Recommended doc_type values: concept, decision, preference, howto, reference, note, todo.
    Links should be bundle-relative paths (e.g., 'global/uv.md'); they are stored as file-relative Markdown links.
    The response reports 'index_updated' (auto index.md updated) and 'index_warning' when a hand-written
    index.md was skipped and needs a manual entry or okf_reindex(add_markers=true).
    """
    try:
        agent, _bcfg, store = _resolve_bundle(bundle, require_write=True)
        result = store.write(
            agent.name,
            title=title,
            content=content,
            doc_type=doc_type,
            scope=scope,
            description=description,
            tags=tags,
            links=links,
            resource=resource,
            slug=slug,
            overwrite=overwrite,
        )
        return _ok_result(result)
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_update(
    path: str,
    bundle: Optional[str] = None,
    content: Optional[str] = None,
    mode: str = "replace",
    title: Optional[str] = None,
    description: Optional[str] = None,
    doc_type: Optional[str] = None,
    tags: Optional[List[str]] = None,
    links: Optional[List[str]] = None,
    resource: Optional[str] = None,
    expected_etag: Optional[str] = None,
    expected_updated_at: Optional[str] = None,
) -> CallToolResult:
    """
    Update an existing OKF document (requires 'rw' access).
    mode='replace' replaces body; mode='append' inserts content before ## Related.
    Passing None preserves existing metadata/links; passing a list (even []) replaces them.
    Unknown frontmatter keys are preserved untouched.

    Optimistic concurrency (shared bundles): pass 'expected_etag' and/or
    'expected_updated_at' from an earlier okf_read (or from the 'etag'/'updated_at'
    of a previous write/update). If the stored document changed since then, nothing
    is written and the call fails with error code 'stale_version' — re-read and
    retry. Omit both for the previous last-write-wins behaviour.
    The response carries the document's new 'etag' and 'updated_at'.
    """
    try:
        agent, _bcfg, store = _resolve_bundle(bundle, require_write=True)
        result = store.update(
            agent.name,
            rel_path=path,
            content=content,
            mode=mode,
            title=title,
            description=description,
            doc_type=doc_type,
            tags=tags,
            links=links,
            resource=resource,
            expected_etag=expected_etag,
            expected_updated_at=expected_updated_at,
        )
        return _ok_result(result)
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_move(
    from_path: str,
    to_path: str,
    bundle: Optional[str] = None,
    prune_empty: bool = True,
    expected_etag: Optional[str] = None,
    expected_updated_at: Optional[str] = None,
) -> CallToolResult:
    """
    Move or rename a document inside an 'rw' bundle.
    Automatically rewrites both incoming and outgoing relative Markdown links (skipping code blocks),
    updates index.md files, logs the move, and optionally prunes empty directories.
    The response reports 'index_updated' and 'index_warning' for skipped hand-written index.md files.

    Optimistic concurrency: pass 'expected_etag' and/or 'expected_updated_at' of the
    source document (from okf_read) to refuse the move with error code 'stale_version'
    if the document changed since it was read (nothing is written on a mismatch).
    The response carries the moved document's new 'etag' and 'updated_at'.
    """
    try:
        agent, _bcfg, store = _resolve_bundle(bundle, require_write=True)
        result = store.move(
            agent.name,
            from_path=from_path,
            to_path=to_path,
            prune_empty=prune_empty,
            expected_etag=expected_etag,
            expected_updated_at=expected_updated_at,
        )
        return _ok_result(result)
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_delete(
    path: str,
    bundle: Optional[str] = None,
    mode: str = "archive",
    reason: Optional[str] = None,
    replace_links_with: Optional[str] = None,
    rewrite_incoming: bool = True,
    prune_empty: bool = True,
    expected_etag: Optional[str] = None,
    expected_updated_at: Optional[str] = None,
) -> CallToolResult:
    """
    Archive (default, safe) or permanently delete a document in an 'rw' bundle.
    When archiving, the file is moved under '_archive/' with status='archived';
    'archived_at' and 'updated_at' are both set to the archive timestamp (and 'archived_reason' when given).
    Incoming relative links from live documents are always reported in 'incoming_links'.
    By default (rewrite_incoming=True) archiving rewrites those links to the '_archive/...' path so
    they keep working and okf_audit reports them under 'stale_links_to_archive' instead of broken_links;
    set rewrite_incoming=False to leave them untouched. 'replace_links_with' takes precedence and
    redirects incoming links to that live document instead (useful when merging notes).
    The response reports 'index_updated' and 'index_warning' for skipped hand-written index.md files.

    Optimistic concurrency: pass 'expected_etag' and/or 'expected_updated_at' from
    okf_read to refuse the delete/archive with error code 'stale_version' if the
    document changed since it was read (nothing is written on a mismatch).
    """
    try:
        agent, _bcfg, store = _resolve_bundle(bundle, require_write=True)
        result = store.delete(
            agent.name,
            rel_path=path,
            mode=mode,
            reason=reason,
            replace_links_with=replace_links_with,
            rewrite_incoming=rewrite_incoming,
            prune_empty=prune_empty,
            expected_etag=expected_etag,
            expected_updated_at=expected_updated_at,
        )
        return _ok_result(result)
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_restore(
    path: str,
    bundle: Optional[str] = None,
    to_path: Optional[str] = None,
    overwrite: bool = False,
    rewrite_incoming: bool = True,
    expected_etag: Optional[str] = None,
    expected_updated_at: Optional[str] = None,
) -> CallToolResult:
    """
    Restore an archived document from '_archive/' back into the live bundle (requires 'rw' access).
    'path' must point at a document under '_archive/'. By default the file returns to its original
    path (the archive path without the '_archive/' prefix); pass 'to_path' to restore it elsewhere.
    If the destination already exists the call fails with error code 'conflict' and writes nothing,
    unless overwrite=True. Archive frontmatter markers ('status', 'archived_at', 'archived_reason')
    are removed, 'created_at' is kept and 'updated_at' is bumped.
    Live documents still linking at the archived path are reported in 'incoming_links'; by default
    (rewrite_incoming=True) those links are rewritten back to the restored live path and listed in
    'rewritten_back' / 'incoming_files_updated' (set rewrite_incoming=False to only report them).
    Auto-managed index.md files are refreshed and a 'RESTORE' entry is appended to log.md.

    Optimistic concurrency: pass 'expected_etag' and/or 'expected_updated_at' of the archived copy
    (from okf_read) to refuse the restore with error code 'stale_version' if it changed since it was
    read (nothing is written on a mismatch).
    """
    try:
        agent, _bcfg, store = _resolve_bundle(bundle, require_write=True)
        result = store.restore(
            agent.name,
            path=path,
            to_path=to_path,
            overwrite=overwrite,
            rewrite_incoming=rewrite_incoming,
            expected_etag=expected_etag,
            expected_updated_at=expected_updated_at,
        )
        return _ok_result(result)
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_log(bundle: Optional[str] = None, limit: int = 20) -> CallToolResult:
    """Read the most recent entries from a bundle's log.md."""
    try:
        _agent, bcfg, store = _resolve_bundle(bundle, require_write=False)
        entries = store.read_log(limit=limit)
        return _ok_result({"bundle": bcfg.name, "count": len(entries), "entries": entries})
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_audit(
    bundle: Optional[str] = None,
    older_than_days: Optional[int] = None,
    strict_frontmatter: bool = True,
) -> CallToolResult:
    """
    Inspect a bundle for maintenance opportunities: broken relative links, stale links whose
    target only exists under '_archive/' ('stale_links_to_archive'), orphan notes,
    missing/invalid frontmatter, duplicate titles, empty folders, stale documents,
    documents missing from an index.md ('unindexed_documents'), and index.md files
    without marker blocks ('index_missing_markers') or with stale auto-index blocks ('index_stale').
    With strict_frontmatter=True (default) frontmatter_issues also reports warnings for
    missing created_at/updated_at timestamps and non-canonical (not lowercase) doc types;
    pass strict_frontmatter=False for the legacy timestamp-blind report.
    Every frontmatter_issues entry has the same shape: path, issue, severity
    ("error" for unreadable documents or invalid YAML frontmatter, "warning" for lint
    findings) and detail (human-readable sentence).
    """
    try:
        _agent, _bcfg, store = _resolve_bundle(bundle, require_write=False)
        return _ok_result(
            store.audit(older_than_days=older_than_days, strict_frontmatter=strict_frontmatter)
        )
    except OKFError as exc:
        return _error_result(exc)


@mcp.tool()
def okf_reindex(
    bundle: Optional[str] = None,
    dry_run: bool = True,
    add_markers: bool = False,
    prune_empty: bool = True,
) -> CallToolResult:
    """
    Rebuild auto-managed index.md blocks and optionally prune empty subdirectories in an 'rw' bundle.
    Defaults to dry_run=True to preview changes safely; each action lists 'would_add' and 'would_remove'
    index entries. Existing manual index.md files without auto-index markers are skipped unless
    add_markers=True (which appends a marker block after existing content).
    """
    try:
        agent, _bcfg, store = _resolve_bundle(bundle, require_write=True)
        return _ok_result(
            store.reindex(
                agent.name,
                dry_run=dry_run,
                add_markers=add_markers,
                prune_empty=prune_empty,
            )
        )
    except OKFError as exc:
        return _error_result(exc)


# --- FastAPI & Auth Middleware ---

# Streamable HTTP transport. Built with path "/" so that mounting it at "/mcp"
# exposes POST/GET/DELETE /mcp. DNS rebinding protection is disabled because the
# server binds to 0.0.0.0 and agents connect via arbitrary hostnames/IPs.
streamable = mcp.streamable_http_app(
    streamable_http_path="/",
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting OKF MCP Memory Server (config: %s)...", CONFIG_PATH)
    try:
        cfg = config_manager.get(force_reload=True)
        logger.info(
            "Ready: %d bundle(s), %d active agent(s), recommended types: %s",
            len(cfg.bundles),
            len(cfg.agents),
            ", ".join(RECOMMENDED_TYPES),
        )
    except ConfigError as exc:
        logger.error("Initial config load failed: %s", exc)
    # FastAPI does not run the lifespan of mounted Starlette apps, so run the
    # Streamable HTTP session manager here for the lifetime of the server.
    async with streamable.router.lifespan_context(streamable):
        yield
    logger.info("Shutting down OKF MCP Memory Server...")


app = FastAPI(title="OKF Remote Memory Server", lifespan=lifespan)


class StreamableHTTPPathAlias:
    """Serve exact /mcp without Starlette's 307 trailing-slash redirect.

    The streamable app is mounted at /mcp with its route at "/", which Starlette
    only matches as /mcp/ (and redirects /mcp -> /mcp/). MCP clients expect the
    endpoint itself at /mcp, so normalize the exact path before routing.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("path") == "/mcp":
            scope = dict(scope)
            scope["path"] = "/mcp/"
            if "raw_path" in scope:
                scope["raw_path"] = b"/mcp/"
        await self.app(scope, receive, send)


class AuthMiddleware:
    """Raw ASGI middleware enforcing Bearer Token auth and per-agent bundle ACL context."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path.startswith("/mcp"):
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            auth_header = headers.get(b"authorization")
            if not auth_header:
                await self._send_json(send, 401, {"detail": "Missing Bearer token"})
                return

            try:
                auth_str = auth_header.decode("utf-8")
            except UnicodeDecodeError:
                await self._send_json(send, 401, {"detail": "Invalid header encoding"})
                return

            if not auth_str.lower().startswith("bearer "):
                await self._send_json(send, 401, {"detail": "Invalid Authorization scheme"})
                return

            token = auth_str.split(" ", 1)[1].strip()
            if not token:
                await self._send_json(send, 401, {"detail": "Token missing"})
                return

            try:
                cfg = config_manager.get()
            except ConfigError as exc:
                logger.error("Configuration error: %s", exc)
                await self._send_json(send, 503, {"detail": "Server configuration error"})
                return

            agent = cfg.authenticate(token)
            if agent is None:
                logger.warning("Rejected invalid Bearer token.")
                await self._send_json(send, 403, {"detail": "Invalid credentials"})
                return

            agent_tok = _agent_ctx.set(agent)
            cfg_tok = _config_ctx.set(cfg)
            try:
                await self.app(scope, receive, send)
            finally:
                _agent_ctx.reset(agent_tok)
                _config_ctx.reset(cfg_tok)
        else:
            await self.app(scope, receive, send)

    async def _send_json(self, send, status: int, content: dict):
        body = json.dumps(content).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


app.add_middleware(StreamableHTTPPathAlias)
app.add_middleware(AuthMiddleware)

app.mount("/mcp", streamable)


def tools_schema_hashes(mcp_server: MCPServer) -> Tuple[str, str]:
    """Return ``(schema_hash, contract_hash)`` for the registered tools.

    Fixed projection (documented in README): every tool entry is exactly
    ``{"name", "description", "inputSchema"}`` - today that is already what
    ``tools/list`` returns, so the projection is the identity. Entries are
    sorted by ``name`` and serialized as canonical JSON (``sort_keys=True``,
    ``separators=(",", ":")``, ``ensure_ascii=False``, UTF-8) before sha256; the
    exposed value is ``"sha256:" + first 16 hex``. ``contract_hash`` uses the
    same canonical form on ``{"name", "inputSchema"}`` only (a breaking-change
    signal; description edits do not move it).
    """
    entries: List[Dict[str, Any]] = []
    for tool in mcp_server._tool_manager.list_tools():
        entries.append(
            {
                "name": str(tool.name),
                "description": tool.description or "",
                "inputSchema": tool.parameters or {},
            }
        )
    entries.sort(key=lambda item: item["name"])

    def _hash(items: List[Dict[str, Any]]) -> str:
        blob = json.dumps(
            items, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return "sha256:" + hashlib.sha256(blob).hexdigest()[:16]

    contract = [
        {"name": item["name"], "inputSchema": item["inputSchema"]} for item in entries
    ]
    return _hash(entries), _hash(contract)


# Computed once at startup (same boundary as started_at): tools/list only
# changes on restart, so /health never hashes per request.
TOOLS_SCHEMA_HASH, TOOLS_CONTRACT_HASH = tools_schema_hashes(mcp)


def build_health_payload(
    *,
    detail: bool = False,
    build_details: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Payload for GET /health: server-level scalars/ids only, no paths or names.

    Default keys are the historical four (status/transport/storage/okf_version)
    plus server_version, started_at and the two tool-schema hashes. git sha /
    branch / build date are added only when ``detail`` is True
    (HEALTH_DETAIL=full).
    """
    payload: Dict[str, Any] = {
        "status": "online",
        "transport": "streamable-http",
        "storage": "okf",
        "okf_version": OKF_VERSION,
        "server_version": __version__,
        "started_at": SERVER_STARTED_AT,
        "schema_hash": TOOLS_SCHEMA_HASH,
        "contract_hash": TOOLS_CONTRACT_HASH,
    }
    if detail:
        details = build_details if build_details is not None else collect_build_details()
        for key in ("git_sha", "git_branch", "build_date"):
            payload[key] = details.get(key, "")
    return payload


@app.get("/health")
def health_check():
    return build_health_payload(
        detail=HEALTH_DETAIL_FULL,
        build_details=_BUILD_DETAILS if HEALTH_DETAIL_FULL else None,
    )


if __name__ == "__main__":
    cfg = config_manager.get()
    uvicorn.run(app, host=cfg.host, port=cfg.port)
