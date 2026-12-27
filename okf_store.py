from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import tempfile
import threading
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, unquote

import yaml

from config import BundleConfig

OKF_VERSION = "0.3"
ARCHIVE_DIR = "_archive"
# Revision snapshots of destructive writes live under _archive/revisions/<path>/<id>.md
# (with a JSON sidecar per snapshot). Keeping them under _archive/ excludes them from
# document counts, default search and audit, like archived documents.
REVISIONS_DIR = f"{ARCHIVE_DIR}/revisions"
DEFAULT_REVISIONS_KEEP = 5
REVISIONS_BUNDLE_MAX_COUNT = 500
REVISIONS_BUNDLE_MAX_BYTES = 100 * 1024 * 1024
REVISION_SNAPSHOT_SUFFIX = ".snapshot"
AUTO_START = "<!-- okf:auto-index:start -->"
AUTO_END = "<!-- okf:auto-index:end -->"
RELATED_HEADING = "## Related"
RESERVED_FILENAMES = frozenset({"index.md", "log.md"})
# Sentinel summary for the BASELINE log entry written when a bundle has no
# candidate paths to fingerprint (empty bundle): the baseline still exists.
EMPTY_BASELINE_SUMMARY = "(empty bundle)"
# Reserved names in the OKF layout: reserved files plus the archive directory.
# Single source of truth reused by write/update/move/delete/restore/reindex/import.
RESERVED_NAMES = RESERVED_FILENAMES | frozenset({ARCHIVE_DIR})

# Frontmatter keys owned by the server. They are never accepted as arbitrary
# frontmatter input or from an imported source document; the server sets or
# clears them itself (through validated tool parameters where #48 defines one):
#   * archive lifecycle markers: status, archived_at, archived_reason, replaced_by,
#     archived_from_status
#   * lifecycle/provenance fields (#48): verified, stale_after, superseded_by
#   * provenance/batch markers: generated, import_id
#   * timestamps: created_at, updated_at
ARCHIVE_MARKER_FIELDS = ("status", "archived_at", "archived_reason", "replaced_by")
ARCHIVED_FROM_STATUS_KEY = "archived_from_status"
# OKF v0.3 §5.4 lifecycle values accepted from tool input (never "archived").
LIFECYCLE_STATUS_VALUES = ("draft", "stable", "deprecated")
DEFAULT_STATUS = "stable"
# Values accepted by okf_search(status=...): the lifecycle values plus
# "archived" (which only matches archived documents, never with current=true) (#50).
SEARCH_STATUS_FILTER_VALUES = ("draft", "stable", "deprecated", "archived")
SERVER_OWNED_FRONTMATTER_KEYS = frozenset(ARCHIVE_MARKER_FIELDS) | frozenset(
    {
        "generated",
        "created_at",
        "updated_at",
        "import_id",
        "verified",
        "stale_after",
        "superseded_by",
        ARCHIVED_FROM_STATUS_KEY,
    }
)
# Imported Markdown trees are untrusted input: keys that look like identity,
# ACL, or lifecycle metadata are dropped so they cannot be injected into a
# bundle. Ordinary user metadata (tags, aliases, custom keys) is preserved.
_IMPORT_BLOCKED_KEY_RE = re.compile(
    r"(?:^|[_-])(?:acl|acls|access|agent|agents|auth|by|group|groups|id|identity|"
    r"owner|owners|permission|permissions|principal|principals|role|roles|secret|"
    r"stale_after|status|superseded_by|token|user|users|verified)(?:$|[_-])"
)
IMPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
WINDOWS_RESERVED_STEMS = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)
RECOMMENDED_TYPES = (
    "concept",
    "decision",
    "preference",
    "howto",
    "reference",
    "note",
    "todo",
)

# Search tuning. Exact-substring weights are unchanged from the original
# implementation; fuzzy (inflection / typo) hits use clearly lower weights and
# always rank below documents that matched every token exactly.
SEARCH_LIMIT_MAX = 50
# Batch-read guards (okf_read_many / okf_browse(include_body=true)): hard caps
# applied instead of failing the whole call; overflow sets ``truncated: true``.
READ_MANY_MAX_PATHS = 50
READ_MANY_MAX_BYTES = 1024 * 1024  # 1 MiB of JSON-serialized item/entry payload
EXACT_FIELD_WEIGHTS = {"title": 8, "tags": 6, "desc": 4, "rel": 3, "body": 2}
FUZZY_FIELD_WEIGHTS = {"title": 4, "tags": 3, "desc": 2, "rel": 1, "body": 1}
FUZZY_PREFIX_LEN = 6  # shared word prefix used as a lightweight stem
FUZZY_MIN_PREFIX_TOKEN_LEN = 5  # shorter tokens only match by exact substring
FUZZY_MIN_EDIT_TOKEN_LEN = 7  # edit distance allowed only for tokens > 6 chars
FUZZY_MAX_EDIT_DISTANCE = 2

_INVALID_SEGMENT_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_SEARCH_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_MD_LINK_RE = re.compile(
    r"(?<!\!)\[(?P<text>(?:\\.|[^\]\\])*)\]\((?P<dest>[^)\r\n]+)\)"
)
_DEST_SPLIT_RE = re.compile(r'^\s*(<[^>]+>|[^\s]+)(.*)$')
_FENCE_RE = re.compile(r"^([ \t]*)(`{3,}|~{3,})")
_LOG_DATE_HEADING_RE = re.compile(r"(?m)^##[ \t]+(\d{4}-\d{2}-\d{2})[ \t]*$")
_LOG_TS_PREFIX_RE = re.compile(
    r"^[-*+][ \t]+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)[ \t]+"
)
_LOG_AGENT_ACTION_RE = re.compile(r"^\[([^\]]+)\][ \t]+([A-Za-z]+)(?:[ \t]+(.*))?$")
_LOG_SEQ_SUFFIX_RE = re.compile(r"[ \t]+\[seq=(\d+)\][ \t]*$")
# Additive fingerprint suffix on new log lines (#47): ``[size=123 sha256=<hex>]``
# always sits directly BEFORE the anchored ``[seq=N]`` suffix so legacy parsing
# (which strips ``[seq=N]`` from the end) keeps working.  Parsing accepts an
# abbreviated hash (16..64 hex chars) so older/shorter forms stay readable.
LOG_FINGERPRINT_SUFFIX_RE = re.compile(
    r"[ \t]+\[size=(\d+)[ \t]+sha256=([0-9a-f]{16,64})\][ \t]*$"
)
# Upper bound for walking the retained seq window when reporting gaps, so a
# corrupt ``[seq=99999999999]`` line cannot make okf_audit iterate forever.
LOG_INTEGRITY_GAP_SCAN_LIMIT = 100_000
_LOG_FILTER_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
# Structured fingerprint suffix on SNAPSHOT / RESTORE log lines: [size=N sha256=<64 hex>].
_LOG_FINGERPRINT_RE = re.compile(r"[ \t]+\[size=(\d+) sha256=([0-9a-f]{64})\][ \t]*$")
_REVISION_ID_RE = re.compile(r"^(\d{8}T\d{6}Z)_([0-9a-f]{8})$")


class OKFError(Exception):
    """Domain error for OKF bundle operations."""


class OKFNotFoundError(OKFError):
    """Raised when a document or scope does not exist."""


class OKFConflictError(OKFError):
    """Raised when a write or move would collide with an existing document."""


class OKFStaleVersionError(OKFConflictError):
    """Raised when an optimistic-concurrency precondition no longer matches.

    ``update`` / ``move`` / ``delete`` accept an optional ``expected_etag``
    and/or ``expected_updated_at`` read from the document earlier; when the
    stored version differs from the expectation the call fails with this error
    before anything is written (no file, index, or log mutation).
    """


class OKFImportConflictError(OKFConflictError):
    """Whole-batch import rejection when any destination path conflicts.

    ``details`` carries the planned response (``would_create`` / ``would_skip``
    / ``conflicts``) so callers see the same shape as a dry run.  Nothing is
    written when this error is raised.
    """

    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details = details or {}


class OKFSecurityError(OKFError):
    """Raised on path traversal, symlink escape, or reserved-path misuse."""


_BUNDLE_LOCKS_GUARD = threading.Lock()
_BUNDLE_LOCKS: Dict[str, Any] = {}


def get_bundle_lock(bundle: BundleConfig) -> Any:
    """Return a re-usable re-entrant lock keyed by normalized resolved directory path."""
    key = bundle.normalized_root
    with _BUNDLE_LOCKS_GUARD:
        lock = _BUNDLE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _BUNDLE_LOCKS[key] = lock
        return lock


# --- Bundle stats memoization -------------------------------------------------
# One canonical bundle_stats() memo per bundle directory. Mutating operations
# bump the per-bundle generation counter while holding the same bundle lock that
# serializes writes and log appends; out-of-band filesystem changes are caught
# by a cheap stat-only mtime gate. A gate miss recomputes the canonical
# (size, content_sha256) fingerprints of the bundle's documents, so mtime-only
# changes (git checkout, copy) do not alter the stats and coarse filesystem
# timestamps cannot hide a content change. This is the same "changed" definition
# used for okf_log's unlogged_changes detection (#34).
BUNDLE_STATS_LOG_MAX_BYTES = 256 * 1024
_BUNDLE_STATE_GUARD = threading.Lock()
_BUNDLE_GENERATIONS: Dict[str, int] = {}
_BUNDLE_STATS_MEMO: Dict[str, Dict[str, Any]] = {}


def bundle_generation(bundle: BundleConfig) -> int:
    """Current per-bundle generation counter (0 when nothing has been written)."""
    key = bundle.normalized_root
    with _BUNDLE_STATE_GUARD:
        return _BUNDLE_GENERATIONS.get(key, 0)


def bump_bundle_generation(bundle: BundleConfig) -> int:
    """Increment the per-bundle generation counter.

    Writers call this while holding the bundle lock (the same lock that
    serializes log.md appends), so a stats memo computed before the write is
    never mistaken for the post-write state.
    """
    key = bundle.normalized_root
    with _BUNDLE_STATE_GUARD:
        generation = _BUNDLE_GENERATIONS.get(key, 0) + 1
        _BUNDLE_GENERATIONS[key] = generation
        return generation


def reset_bundle_stats_cache(bundle: Optional[BundleConfig] = None) -> None:
    """Drop memoized stats (and generation counters) for one or all bundles."""
    with _BUNDLE_STATE_GUARD:
        if bundle is None:
            _BUNDLE_STATS_MEMO.clear()
            _BUNDLE_GENERATIONS.clear()
            return
        key = bundle.normalized_root
        _BUNDLE_STATS_MEMO.pop(key, None)
        _BUNDLE_GENERATIONS.pop(key, None)


def content_fingerprint(path: Path) -> Tuple[int, str]:
    """Canonical ``(size, content_sha256)`` fingerprint of a file's bytes.

    Single definition of "has this file changed?" used by the bundle_stats
    memo (and shared with okf_log's unlogged_changes detection, #34): a file
    counts as changed only when its size or content hash differs; mtime alone
    is never conclusive.
    """
    try:
        data = path.read_bytes()
    except OSError:
        return (-1, "")
    return (len(data), hashlib.sha256(data).hexdigest())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_from_mtime(path: Path) -> str:
    """UTC ISO-8601 timestamp derived from a file's mtime ('' if unavailable)."""
    try:
        ts = path.stat().st_mtime
    except OSError:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def document_etag(raw_text: str) -> str:
    """Version handle for a document's stored bytes: ``sha256:<16 hex>``.

    Content-addressed over the exact file text (frontmatter + body), so any
    change to the document yields a new ETag — including two writes that land
    within the same second, where ``updated_at`` (1-second resolution) would
    still be equal. This is the preferred handle for optimistic concurrency.
    """
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:16]
    return f"sha256:{digest}"


def _json_payload_bytes(payload: Any) -> int:
    """UTF-8 size of a JSON-serialized payload (batch-read byte budget accounting)."""
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def _read_error_code(exc: OKFError) -> str:
    """Machine-readable code for a per-path read failure (same codes as okf_read)."""
    if isinstance(exc, OKFSecurityError):
        return "access_denied"
    if isinstance(exc, OKFNotFoundError):
        return "not_found"
    return "validation"


def _version_updated_at(frontmatter: Dict[str, Any], abs_path: Path) -> str:
    """Effective version timestamp: frontmatter updated_at → created_at → mtime."""
    ts = str(frontmatter.get("updated_at") or frontmatter.get("created_at") or "").strip()
    return ts or _iso_from_mtime(abs_path)


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


_ACTOR_SLASH_RE = re.compile(r"^[^\s/:]+/[^\s/]+$")
_ACTOR_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$")
_RFC3339_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_RFC3339_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def _actor_from_agent(agent_name: str) -> str:
    """OKF v0.3 §7 actor string for the authenticated caller.

    MCP agent names are plain identifiers (``coder``, ``agent-a``); they are
    emitted as the §7 ``process:<id>`` scheme. A caller already shaped like a
    §7 actor (``human:reviewer``, ``producer/1.0``) is kept as-is.
    """
    name = str(agent_name or "").strip()
    if _ACTOR_SLASH_RE.match(name) or _ACTOR_SCHEME_RE.match(name):
        return name
    return f"process:{name}"


def _validate_actor(value: Any, field: str = "actor") -> str:
    """Validate an OKF v0.3 §7 actor string (``producer/version`` or ``scheme:id``)."""
    if not isinstance(value, str):
        raise OKFError(
            f"Invalid {field}: expected an OKF §7 actor string such as "
            "'human:name', 'process:nightly' or 'agent/1.0'."
        )
    text = value.strip()
    if not text or re.search(r"\s", text):
        raise OKFError(
            f"Invalid {field}: {value!r} is not an OKF §7 actor string "
            "(expected '<producer>/<version>' or '<scheme>:<id>' without whitespace)."
        )
    if not (_ACTOR_SLASH_RE.match(text) or _ACTOR_SCHEME_RE.match(text)):
        raise OKFError(
            f"Invalid {field}: {value!r} is not an OKF §7 actor string "
            "(expected '<producer>/<version>' or '<scheme>:<id>')."
        )
    return text


def _validate_rfc3339(value: Any, field: str) -> str:
    """Validate an RFC 3339 date-time (with offset) or date string; return it stripped."""
    if not isinstance(value, str):
        raise OKFError(f"Invalid {field}: expected an RFC 3339 timestamp or date string.")
    text = value.strip()
    if _RFC3339_DATE_RE.match(text):
        try:
            datetime.strptime(text, "%Y-%m-%d")
        except ValueError:
            raise OKFError(f"Invalid {field}: {value!r} is not a valid RFC 3339 date.") from None
        return text
    if _RFC3339_TS_RE.match(text):
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            raise OKFError(
                f"Invalid {field}: {value!r} is not a valid RFC 3339 timestamp."
            ) from None
        if dt.tzinfo is None:
            raise OKFError(
                f"Invalid {field}: {value!r} must carry a UTC offset (e.g. 'Z' or '+02:00')."
            )
        return text
    raise OKFError(
        f"Invalid {field}: {value!r} is not an RFC 3339 timestamp "
        "(e.g. '2026-06-30T14:00:00Z') or date ('2026-06-30')."
    )


def _validate_status_input(value: Any) -> str:
    """Validate a ``status`` argument; return '' for an explicit clear request."""
    if not isinstance(value, str):
        raise OKFError("Invalid status: expected one of 'draft', 'stable', 'deprecated'.")
    text = value.strip()
    if not text:
        return ""
    if text == "archived":
        raise OKFError(
            "Invalid status 'archived': that value is reserved for okf_delete(mode='archive')."
        )
    if text not in LIFECYCLE_STATUS_VALUES:
        raise OKFError(
            f"Invalid status {text!r}: expected one of 'draft', 'stable', 'deprecated'."
        )
    return text


def _validate_stale_after_input(value: Any) -> str:
    """Validate a ``stale_after`` argument (RFC 3339 timestamp or date); '' clears it."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise OKFError("Invalid stale_after: expected an RFC 3339 timestamp or date string.")
    if not value.strip():
        return ""
    return _validate_rfc3339(value, "stale_after")


def _validate_superseded_by_input(value: Any) -> str:
    """Validate a ``superseded_by`` argument (single path per §6.2); '' clears it."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise OKFError("Invalid superseded_by: expected a single path string.")
    text = value.strip()
    if not text:
        return ""
    if any(ch.isspace() for ch in text) or any(ord(ch) < 32 for ch in text):
        raise OKFError(
            "Invalid superseded_by: path must be a single string without whitespace "
            "(percent-encode spaces)."
        )
    if "://" not in text:
        if "\\" in text:
            raise OKFError("Invalid superseded_by: use forward slashes ('/') in paths.")
        if any(segment == ".." for segment in text.split("/")):
            raise OKFError("Invalid superseded_by: path must not contain '..' segments.")
    return text


def _normalize_verified_input(value: Any, *, default_at: str) -> List[Dict[str, str]]:
    """Normalize a ``verified`` argument into a list of ``{by, at}`` events (§5.2).

    Accepts one event mapping or a list of mappings; ``at`` defaults to the
    server clock when omitted and is validated as RFC 3339 when supplied.
    """
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    events: List[Dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            raise OKFError(
                "Invalid verified: expected a {by, at} mapping or a list of {by, at} mappings."
            )
        extra = set(item) - {"by", "at"}
        if extra:
            raise OKFError(
                f"Invalid verified event: unexpected key(s) {sorted(extra)}; "
                "only 'by' and 'at' are allowed."
            )
        if "by" not in item:
            raise OKFError("Invalid verified event: 'by' is required (an OKF §7 actor string).")
        by = _validate_actor(item.get("by"), "verified.by")
        at_raw = item.get("at")
        if at_raw is None or (isinstance(at_raw, str) and not at_raw.strip()):
            at = default_at
        else:
            at = _validate_rfc3339(at_raw, "verified.at")
        events.append({"by": by, "at": at})
    return events


def _existing_verified_events(value: Any) -> List[Dict[str, str]]:
    """Best-effort read of stored ``verified`` events (lenient on hand-written input)."""
    items = value if isinstance(value, list) else ([value] if isinstance(value, dict) else [])
    events: List[Dict[str, str]] = []
    for item in items:
        if (
            isinstance(item, dict)
            and isinstance(item.get("by"), str)
            and isinstance(item.get("at"), str)
            and item["by"].strip()
            and item["at"].strip()
        ):
            events.append({"by": item["by"], "at": item["at"]})
    return events


def _normalized_body_for_change(text: str) -> str:
    """Whitespace-normalized body text used to detect *meaningful* content edits (§5.2)."""
    clean = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    return " ".join(clean.split())


def _parse_log_bound(value: Any, *, end_of_day: bool, name: str) -> datetime:
    """Parse a ``since`` / ``until`` log filter value to an aware UTC datetime."""
    text = value.strip() if isinstance(value, str) else ""
    error = OKFError(f"Invalid '{name}' timestamp: {value!r} (expected ISO-8601 date or datetime).")
    if not text or not _LOG_FILTER_TS_RE.match(text):
        raise error
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        try:
            dt = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            raise error from None
        if end_of_day:
            dt = dt + timedelta(hours=23, minutes=59, seconds=59, microseconds=999999)
        return dt
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        raise error from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _log_ts_sort_key(ts: Optional[str]) -> datetime:
    parsed = _parse_iso_dt(ts)
    return parsed if parsed is not None else datetime.min.replace(tzinfo=timezone.utc)


def _raw_status_value(frontmatter: Dict[str, Any]) -> Optional[str]:
    """Raw stored ``status`` value as-is (``None`` when absent or blank) (#50).

    Never normalized: an unknown value such as ``"Reference"`` is returned
    verbatim so clients can display it (OKF v0.3 §11.2).
    """
    raw = frontmatter.get("status")
    if raw is None:
        return None
    text = raw.strip() if isinstance(raw, str) else str(raw).strip()
    return text or None


def _effective_status(frontmatter: Dict[str, Any], rel_path: str) -> str:
    """Effective lifecycle status of a stored document (OKF v0.3 §5.4, #50).

    * archived documents (under ``_archive/`` or carrying ``status: archived``)
      are ``archived``;
    * an absent or blank ``status`` key means ``stable``;
    * any other stored value is returned as stored, so an unknown value is
      never treated as ``stable`` (§5.4 / §11.2).
    """
    if _is_archived_path(rel_path):
        return "archived"
    raw = _raw_status_value(frontmatter)
    return raw if raw is not None else DEFAULT_STATUS


def _parse_search_status_filter(value: Any) -> Optional[Set[str]]:
    """Parse ``okf_search(status=...)`` into a set of effective status values.

    ``None`` / blank means no filter. A comma-separated list is a union
    (``"draft,stable"``); only ``draft``, ``stable``, ``deprecated`` and
    ``archived`` are accepted — anything else is a validation error so a typo
    fails loudly instead of silently matching nothing.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise OKFError(
            "Invalid status filter: expected a comma-separated list of "
            "'draft', 'stable', 'deprecated', 'archived'."
        )
    text = value.strip()
    if not text:
        return None
    wanted: Set[str] = set()
    for part in text.split(","):
        token = part.strip().lower()
        if not token:
            raise OKFError(
                f"Invalid status filter {value!r}: empty entry in the comma-separated list."
            )
        if token not in SEARCH_STATUS_FILTER_VALUES:
            raise OKFError(
                f"Invalid status filter {value!r}: expected one of 'draft', 'stable', "
                "'deprecated', 'archived' (comma-separated)."
            )
        wanted.add(token)
    return wanted


def _split_log_reason(text: str) -> Tuple[str, Optional[str]]:
    """Split ``"<detail> — <reason>"`` into its two parts."""
    if " — " in text:
        main, reason = text.split(" — ", 1)
        reason = reason.strip()
        return main.strip(), (reason or None)
    return text.strip(), None


def _fill_log_summary_fields(record: Dict[str, Any], summary: str) -> None:
    """Populate path/from_path/to_path/reason on a structured log record."""
    # SNAPSHOT / RESTORE revision lines end with a ``[size=N sha256=...]`` fingerprint;
    # strip it before parsing the human-readable fields (it stays in ``raw``).
    text = _LOG_FINGERPRINT_RE.sub("", (summary or "").strip()).strip()
    action = record.get("action") or ""
    if action in ("MOVE", "RESTORE"):
        main, reason = _split_log_reason(text)
        record["reason"] = reason
        if " -> " in main:
            src, dst = main.split(" -> ", 1)
            record["from_path"] = src.strip() or None
            record["to_path"] = dst.strip() or None
            record["path"] = record["to_path"]
        else:
            record["path"] = main or None
    elif action == "SNAPSHOT":
        main, reason = _split_log_reason(text)
        record["reason"] = reason
        if " -> " in main:
            src, dst = main.split(" -> ", 1)
            record["path"] = src.strip() or None
            record["to_path"] = dst.strip() or None
        else:
            record["path"] = main or None
    elif action in ("ARCHIVE", "DELETE"):
        main, reason = _split_log_reason(text)
        record["reason"] = reason
        if action == "ARCHIVE" and " -> " in main:
            src, dst = main.split(" -> ", 1)
            record["path"] = src.strip() or None
            record["to_path"] = dst.strip() or None
        else:
            record["path"] = main or None
    elif action in ("WRITE", "OVERWRITE", "LINKS"):
        record["path"] = text.split(" — ", 1)[0].strip() or None
    elif action == "BASELINE":
        # Baseline lines carry just the fingerprinted path; the empty-bundle
        # sentinel "(empty bundle)" has no path.
        if text and text != EMPTY_BASELINE_SUMMARY:
            record["path"] = text.split(" — ", 1)[0].strip() or None
    elif action == "INDEX":
        match = re.match(r"^(?P<path>.*?)[ \t]+\((?:created|updated|markers_appended)\)$", text)
        record["path"] = ((match.group("path") if match else text).strip()) or None
    elif action == "UPDATE":
        match = re.match(r"^(?P<path>.*?)[ \t]+\((?:replace|append)\)$", text)
        record["path"] = ((match.group("path") if match else text).strip()) or None
    else:
        record["reason"] = text or None


def _assign_log_seqs(records: List[Dict[str, Any]]) -> None:
    """Assign ``seq`` to legacy lines (no ``[seq=N]``) without clobbering explicit ones."""
    used = {int(r["seq"]) for r in records if r.get("seq") is not None}
    legacy = [r for r in records if r.get("seq") is None]
    legacy.sort(key=lambda r: (_log_ts_sort_key(r.get("ts")), r["_order"]))
    candidate = 1
    for record in legacy:
        while candidate in used:
            candidate += 1
        record["seq"] = candidate
        used.add(candidate)
        candidate += 1


def _parse_log_records(raw_text: str) -> List[Dict[str, Any]]:
    """Parse ``log.md`` into structured records (newest-last file order preserved).

    Every bullet entry becomes ``{seq, ts, agent, action, path, from_path, to_path,
    reason, fingerprint, raw}`` plus internal ``_order`` / ``_explicit_seq``.
    Missing structured fields are ``None``; ``ts`` falls back to the surrounding
    ``## YYYY-MM-DD`` heading date. Explicit ``[seq=N]`` suffixes written by
    ``_append_log`` are kept, legacy entries get sequential numbers derived from
    their chronological position.

    ``fingerprint`` is the optional ``{"size": int, "sha256": str}`` parsed from
    the additive ``[size=N sha256=<hex>]`` suffix that sits directly before
    ``[seq=N]`` on newer lines (#47); legacy lines yield ``None``. ``_explicit_seq``
    records whether the ``[seq=N]`` suffix was actually present in the file (as
    opposed to a synthetic number assigned by ``_assign_log_seqs``).
    """
    body, _ = _strip_frontmatter(raw_text)
    records: List[Dict[str, Any]] = []
    current_date = ""
    order = 0
    for line in body.splitlines():
        stripped = line.strip()
        date_heading = re.match(r"^##[ \t]+(\d{4}-\d{2}-\d{2})[ \t]*$", stripped)
        if date_heading:
            current_date = date_heading.group(1)
            continue
        if re.match(r"^#{1,2}[ \t]", stripped):
            current_date = ""
            continue
        if not stripped.startswith(("- ", "* ", "+ ")):
            continue
        order += 1
        seq: Optional[int] = None
        parse_src = stripped
        m_seq = _LOG_SEQ_SUFFIX_RE.search(stripped)
        if m_seq:
            seq = int(m_seq.group(1))
            parse_src = stripped[: m_seq.start()].rstrip()
        fingerprint: Optional[Dict[str, Any]] = None
        m_fp = LOG_FINGERPRINT_SUFFIX_RE.search(parse_src)
        if m_fp:
            fingerprint = {"size": int(m_fp.group(1)), "sha256": m_fp.group(2)}
            parse_src = parse_src[: m_fp.start()].rstrip()
        record: Dict[str, Any] = {
            "seq": seq,
            "ts": None,
            "agent": None,
            "action": None,
            "path": None,
            "from_path": None,
            "to_path": None,
            "reason": None,
            "fingerprint": fingerprint,
            "raw": stripped,
            "_order": order,
            "_explicit_seq": m_seq is not None,
        }
        m_ts = _LOG_TS_PREFIX_RE.match(parse_src)
        if m_ts:
            record["ts"] = m_ts.group(1)
            rest = parse_src[m_ts.end():]
            m_aa = _LOG_AGENT_ACTION_RE.match(rest)
            if m_aa:
                record["agent"] = m_aa.group(1).strip() or None
                record["action"] = m_aa.group(2).upper()
                _fill_log_summary_fields(record, m_aa.group(3) or "")
        if record["ts"] is None and current_date:
            record["ts"] = current_date
        records.append(record)
    _assign_log_seqs(records)
    return records


def _next_log_seq(raw_text: str) -> int:
    """Next per-bundle monotonic ``seq`` derived from the existing log text."""
    records = _parse_log_records(raw_text)
    return max((int(r["seq"]) for r in records), default=0) + 1


def _content_fingerprint_matches(disk: Tuple[int, str], logged: Dict[str, Any]) -> bool:
    """True when a logged ``{"size", "sha256"}`` matches a disk ``(size, sha256)``.

    Compares both size and content hash (no mtime heuristics); the logged hash
    may be abbreviated, the disk hash is the full SHA-256 of the file bytes.
    """
    try:
        size = int(logged.get("size"))
    except (TypeError, ValueError):
        return False
    sha = str(logged.get("sha256") or "").lower()
    if size != disk[0] or not sha:
        return False
    return disk[1].lower().startswith(sha)


def _log_integrity(
    records: Sequence[Dict[str, Any]], *, log_truncated: bool
) -> Dict[str, Any]:
    """Structural integrity summary of the parsed log (``okf_audit.log_integrity``).

    Additive, read-only view built from ``_parse_log_records`` (#47). Fields:

    - ``total_records``: parsed bullet entries (legacy hand-written bullets included).
    - ``explicit_seq_count``: entries that physically carry ``[seq=N]`` in the file.
      Legacy entries get a synthetic ``seq`` from ``_assign_log_seqs`` on every
      parse, so a mixed log commonly has fewer explicit seqs than records.
    - ``max_seq``: highest seq in the merged set; ``window_min_seq``: lowest. When
      ``window_min_seq > 1`` the retained history starts above seq 1 (the log was
      trimmed/rotated), and numbers below it are not reported as gaps.
    - ``seq_gaps``: numbers in ``window_min_seq..max_seq`` missing from the merged set;
      ``seq_gaps_truncated`` is true (and ``seq_gaps`` empty) when that span exceeds
      ``LOG_INTEGRITY_GAP_SCAN_LIMIT`` (corrupt huge seq).
    - ``seq_missing_count``: ``max_seq - window_min_seq + 1 - len(records)``, i.e.
      how many numbers in the retained window have no entry.
    - ``duplicate_seq``: seq numbers used by more than one entry.
    - ``malformed``: raw bullet lines carrying ``[seq=`` that do not parse as
      ``<ts> [agent] ACTION ... [seq=N]`` (strict format).
    - ``hand_edited``: raw bullet lines that carry an inline ISO timestamp but no
      ``[agent] ACTION`` (hand-written server-style lines). Legacy bullets under a
      ``## YYYY-MM-DD`` heading (no inline timestamp) are not counted here.
    - ``log_truncated``: the stats log scan hit its byte budget / the log could not
      be read.
    - ``baseline_present``: a ``BASELINE`` entry exists in the retained window.

    Deletion signal: for a **mixed** log (legacy entries without explicit
    ``[seq=N]`` alongside explicit ones) ``seq_gaps`` is unreliable, because the
    synthetic numbers are recomputed per parse and fill the lowest free slots.
    The reliable signal there is ``max_seq > total_records`` (equivalently
    ``seq_missing_count > 0``): a removed line shifts a synthetic number into a
    gap or lowers the count relative to the persisted counter. For a fully
    explicit log both signals agree. Deleting only the newest entry/entries is
    not detectable from the log alone. Numbers below ``window_min_seq`` are
    treated as rotated away (``log_truncated`` damping), not as deletions.
    """
    total = len(records)
    seqs = [int(r["seq"]) for r in records if r.get("seq") is not None]
    counts: Dict[int, int] = {}
    for seq in seqs:
        counts[seq] = counts.get(seq, 0) + 1
    max_seq = max(seqs) if seqs else 0
    window_min_seq = min(seqs) if seqs else 0
    duplicates = sorted(seq for seq, count in counts.items() if count > 1)
    gaps: List[int] = []
    gaps_truncated = False
    if seqs and max_seq >= window_min_seq:
        span = max_seq - window_min_seq + 1
        if span <= LOG_INTEGRITY_GAP_SCAN_LIMIT:
            gaps = [n for n in range(window_min_seq, max_seq + 1) if n not in counts]
        else:
            gaps_truncated = True
    missing_count = max(0, (max_seq - window_min_seq + 1) - len(seqs)) if seqs else 0
    malformed: List[str] = []
    hand_edited: List[str] = []
    for record in records:
        raw = str(record.get("raw") or "")
        if "[seq=" in raw and (
            not record.get("_explicit_seq")
            or record.get("action") is None
            or record.get("ts") is None
        ):
            malformed.append(raw)
        if _LOG_TS_PREFIX_RE.match(raw) and (
            record.get("agent") is None or record.get("action") is None
        ):
            hand_edited.append(raw)
    return {
        "total_records": total,
        "explicit_seq_count": sum(1 for r in records if r.get("_explicit_seq")),
        "max_seq": max_seq,
        "window_min_seq": window_min_seq,
        "seq_gaps": gaps,
        "seq_gaps_truncated": gaps_truncated,
        "seq_missing_count": missing_count,
        "duplicate_seq": duplicates,
        "malformed": malformed,
        "hand_edited": hand_edited,
        "log_truncated": bool(log_truncated),
        "baseline_present": any(
            str(r.get("action") or "").upper() == "BASELINE" for r in records
        ),
    }


def _public_log_item(record: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "seq": record["seq"],
        "ts": record["ts"],
        "agent": record["agent"],
        "action": record["action"],
        "path": record["path"],
        "from_path": record["from_path"],
        "to_path": record["to_path"],
        "reason": record["reason"],
        "fingerprint": record.get("fingerprint"),
        "raw": record["raw"],
    }


def _log_path_matches(record: Dict[str, Any], prefix: str) -> bool:
    """True when any path side of the record (path/from_path/to_path) matches ``prefix``."""
    norm = prefix.strip().replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return True
    low = norm.lower()
    base = low.rstrip("/")
    for field in ("path", "from_path", "to_path"):
        candidate = record.get(field)
        if not candidate:
            continue
        cand = str(candidate).lower()
        if cand.startswith("./"):
            cand = cand[2:]
        if cand == low or cand == base or cand.startswith(base + "/"):
            return True
    return False


def slugify(text: str, max_len: int = 80) -> str:
    """Produce a safe, readable, Windows-compatible kebab-case slug."""
    normalized = unicodedata.normalize("NFKD", text or "")
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", ascii_text).strip("-").lower()
    slug = re.sub(r"-{2,}", "-", slug)[:max_len].strip("-. ")
    if not slug:
        slug = "note"
    if slug in WINDOWS_RESERVED_STEMS:
        slug = f"{slug}-note"
    return slug


def normalize_type(doc_type: str) -> str:
    t = slugify(doc_type or "note", max_len=40)
    return t or "note"


def normalize_tags(tags: Optional[Sequence[str]]) -> List[str]:
    if not tags:
        return []
    out: List[str] = []
    seen = set()
    for raw in tags:
        tag = str(raw).strip().lstrip("#")
        if not tag:
            continue
        key = tag.lower()
        if key not in seen:
            seen.add(key)
            out.append(tag)
    return out


def normalize_rel_path(rel_path: str, *, allow_empty: bool = False, expect_md: bool = False) -> str:
    """Validate and normalize a bundle-relative POSIX path."""
    raw = (rel_path or "").strip().replace("\\", "/")
    if not raw:
        if allow_empty:
            return ""
        raise OKFSecurityError("Path must not be empty.")
    if raw.startswith("/") or re.match(r"^[a-zA-Z]:", raw):
        raise OKFSecurityError(f"Absolute paths are not allowed: '{rel_path}'.")

    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if not parts:
        if allow_empty:
            return ""
        raise OKFSecurityError(f"Invalid path: '{rel_path}'.")

    for part in parts:
        if part == ".." or part.startswith("."):
            raise OKFSecurityError(f"Forbidden path segment '{part}' in '{rel_path}'.")
        if _INVALID_SEGMENT_CHARS.search(part) or part.endswith((".", " ")):
            raise OKFSecurityError(f"Invalid characters in path segment '{part}'.")
        stem = part.rsplit(".", 1)[0].lower()
        if stem in WINDOWS_RESERVED_STEMS:
            raise OKFSecurityError(f"Windows reserved name '{part}' is not allowed.")

    normalized = "/".join(parts)
    if expect_md and not normalized.lower().endswith(".md"):
        normalized = f"{normalized}.md"
    return normalized


def _is_archived_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/")
    return norm.split("/", 1)[0] == ARCHIVE_DIR


def _is_revision_path(rel_path: str) -> bool:
    """True for paths under ``_archive/revisions/`` (revision snapshots, not archived docs)."""
    norm = rel_path.replace("\\", "/").strip("/").lower()
    prefix = REVISIONS_DIR.lower()
    return norm == prefix or norm.startswith(prefix + "/")


def _text_fingerprint(text: str) -> Tuple[int, str]:
    """``(size, sha256 hex)`` of a text payload's UTF-8 bytes (same rule as files)."""
    data = text.encode("utf-8")
    return (len(data), hashlib.sha256(data).hexdigest())


def _is_reserved_doc_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/").lower()
    if not norm:
        return False
    parts = norm.split("/")
    if parts[0] in RESERVED_NAMES:
        return True
    name = posixpath.basename(norm)
    return name in RESERVED_NAMES


def _sanitize_import_frontmatter(
    frontmatter: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[str]]:
    """Return (clean frontmatter, stripped keys) for an imported document.

    Drops the shared server-owned keys (``SERVER_OWNED_FRONTMATTER_KEYS``) and
    identity/ACL/lifecycle-looking keys (``_IMPORT_BLOCKED_KEY_RE``); ordinary
    user metadata such as ``tags``, ``aliases`` or custom keys is preserved.
    """
    clean: Dict[str, Any] = {}
    stripped: List[str] = []
    for raw_key, value in (frontmatter or {}).items():
        key = str(raw_key)
        if key in SERVER_OWNED_FRONTMATTER_KEYS or _IMPORT_BLOCKED_KEY_RE.search(key.lower()):
            stripped.append(key)
            continue
        clean[key] = value
    return clean, sorted(stripped)


def _server_owned_frontmatter(**fields: Any) -> Dict[str, Any]:
    """Build server-owned frontmatter fields, validating against the shared list.

    write/update/move/delete/restore/import stamp server-owned keys through this
    helper or strip them with ``_sanitize_import_frontmatter``; the key list
    lives only in ``SERVER_OWNED_FRONTMATTER_KEYS``.
    """
    unknown = set(fields) - SERVER_OWNED_FRONTMATTER_KEYS
    if unknown:
        raise ValueError(f"Unexpected server-owned frontmatter keys: {sorted(unknown)}")
    return fields


def _assert_inside_root(root: Path, candidate: Path) -> Path:
    resolved_root = root.resolve()
    resolved_cand = candidate.resolve()
    norm_root = os.path.normcase(str(resolved_root))
    norm_cand = os.path.normcase(str(resolved_cand))
    if norm_cand != norm_root and not norm_cand.startswith(norm_root + os.sep):
        raise OKFSecurityError(f"Path escapes bundle root: {candidate}")
    # Also ensure no path component inside root is a symlink escaping root.
    rel = os.path.relpath(norm_cand, norm_root)
    if rel == "..":
        raise OKFSecurityError(f"Path escapes bundle root: {candidate}")
    return resolved_cand


def _resolve_existing_ci_collision(target_dir: Path, filename: str) -> Optional[Path]:
    """Check case-insensitive filename collision inside target_dir."""
    if not target_dir.is_dir():
        return None
    wanted = filename.lower()
    for entry in target_dir.iterdir():
        if entry.name.lower() == wanted:
            return entry
    return None


def _atomic_write_text(path: Path, text: str) -> None:
    """Write UTF-8 LF text atomically into path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lf_text = text.replace("\r\n", "\n").replace("\r", "\n")
    fd, tmp_name = tempfile.mkstemp(prefix=".okf-tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(lf_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@dataclass
class ParsedDoc:
    frontmatter: Dict[str, Any]
    body: str
    fm_error: Optional[str] = None
    had_frontmatter: bool = False


def parse_document(raw_text: str) -> ParsedDoc:
    """Split YAML frontmatter and Markdown body safely."""
    match = _FRONTMATTER_RE.match(raw_text)
    if not match:
        return ParsedDoc(frontmatter={}, body=raw_text, fm_error=None, had_frontmatter=False)
    fm_text = match.group(1)
    body = raw_text[match.end():]
    try:
        data = yaml.safe_load(fm_text)
    except yaml.YAMLError as exc:
        return ParsedDoc(
            frontmatter={},
            body=body,
            fm_error=f"Invalid YAML frontmatter: {exc}",
            had_frontmatter=True,
        )
    if data is None:
        return ParsedDoc(frontmatter={}, body=body, fm_error=None, had_frontmatter=True)
    if not isinstance(data, dict):
        return ParsedDoc(
            frontmatter={},
            body=body,
            fm_error="Frontmatter must be a YAML mapping.",
            had_frontmatter=True,
        )
    return ParsedDoc(frontmatter=data, body=body, fm_error=None, had_frontmatter=True)


def dump_document(frontmatter: Dict[str, Any], body: str) -> str:
    """Serialize YAML frontmatter and Markdown body cleanly (UTF-8, LF)."""
    fm_yaml = yaml.safe_dump(
        frontmatter,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    ).strip()
    clean_body = body.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
    if clean_body and not clean_body.endswith("\n"):
        clean_body += "\n"
    if not clean_body:
        return f"---\n{fm_yaml}\n---\n"
    return f"---\n{fm_yaml}\n---\n\n{clean_body}"


def _strip_frontmatter(text: str) -> Tuple[str, bool]:
    """Remove a leading YAML frontmatter block. Returns (body, had_frontmatter)."""
    parsed = parse_document(text)
    if not parsed.had_frontmatter:
        return text, False
    return parsed.body.lstrip("\n"), True


_AUTO_BLOCK_RE = re.compile(re.escape(AUTO_START) + r".*?" + re.escape(AUTO_END), re.DOTALL)


def _index_block_entries(block_text: Optional[str]) -> List[str]:
    """Return the Markdown bullet entry lines of an auto-index block, in order."""
    if not block_text:
        return []
    return [line.strip() for line in block_text.splitlines() if line.lstrip().startswith("- ")]


def _diff_index_block_entries(
    old_block: Optional[str], new_block: Optional[str]
) -> Tuple[List[str], List[str]]:
    """Return (entries_added, entries_removed) bullet lines between two auto-index blocks."""
    old_entries = _index_block_entries(old_block)
    new_entries = _index_block_entries(new_block)
    old_set = set(old_entries)
    new_set = set(new_entries)
    added = [e for e in new_entries if e not in old_set]
    removed = [e for e in old_entries if e not in new_set]
    return added, removed


def _manual_index_rows_to_remove(text: str, marker_rows: Sequence[str]) -> List[str]:
    """Hand-written index rows that the appended marker block would duplicate.

    Used by ``okf_reindex(add_markers=true, dry_run=true)``: the marker block is
    appended *after* existing content, so a manual row identical to one the
    block will render becomes a duplicate the operator should delete by hand.
    Rows are compared on their stripped line text and returned in file order.
    """
    wanted = set(marker_rows)
    rows: List[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped in wanted and stripped not in rows:
            rows.append(stripped)
    return rows


# Statuses ``_update_index_for_scope`` / ``_index_update_plan`` return when the
# index file was actually (re)written; only those get an ``INDEX`` log entry.
INDEX_WRITE_STATUSES = ("created", "updated", "markers_appended")


def _dedupe_index_changes(changes: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Collapse repeated ``(path, status)`` index rewrites, keeping the first one."""
    seen: Dict[str, Tuple[str, str]] = {}
    for rel, status in changes:
        key = rel.lower()
        if key not in seen:
            seen[key] = (rel, status)
    return list(seen.values())


def _extract_title(frontmatter: Dict[str, Any], body: str, rel_path: str) -> str:
    if isinstance(frontmatter.get("title"), str) and frontmatter["title"].strip():
        return frontmatter["title"].strip()
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    stem = posixpath.basename(rel_path).rsplit(".", 1)[0]
    return stem.replace("-", " ").replace("_", " ").strip() or rel_path


def _index_row_meta(frontmatter: Dict[str, Any], body: str, rel_path: str) -> Dict[str, str]:
    """Index-row metadata (title, type, description) for a document, from its frontmatter."""
    return {
        "title": _extract_title(frontmatter, body, rel_path),
        "type": str(frontmatter.get("type", "note")).strip(),
        "description": str(frontmatter.get("description", "")).strip(),
    }


class _DryRunOverlay:
    """In-memory document overlay used to predict index/prune effects of a dry-run.

    A dry-run writes nothing, yet a real call derives ``index_updated`` /
    ``index_warning`` / ``pruned_dirs`` from the filesystem *after* its own
    changes.  The overlay describes the pending document set — documents that
    would be gone and documents that would appear (with their index-row
    metadata) — so index rendering and prune prediction can run against the
    would-be state without touching disk.
    """

    def __init__(self) -> None:
        self.removed: set[str] = set()  # lower-cased bundle-relative files/dirs that would be gone
        self.added: Dict[str, Dict[str, str]] = {}  # rel path -> index-row metadata

    def is_removed(self, rel_path: str) -> bool:
        return rel_path.lower() in self.removed

    def remove(self, rel_path: str) -> None:
        self.removed.add(rel_path.lower())
        self.added = {k: v for k, v in self.added.items() if k.lower() != rel_path.lower()}

    def add(self, rel_path: str, meta: Dict[str, str]) -> None:
        self.added[rel_path] = meta
        self.removed.discard(rel_path.lower())

    def has_added_under(self, scope_rel: str) -> bool:
        scope = scope_rel.strip("/").lower()
        prefix = f"{scope}/" if scope else ""
        return any(rel.lower().startswith(prefix) for rel in self.added)


def _extract_first_paragraph(body: str, max_len: int = 200) -> str:
    """Return a one-line description from the first prose paragraph of a Markdown body.

    Leading headings, HTML comments, code fences, and blank lines are skipped;
    the first block of consecutive prose lines is joined with single spaces.
    """
    if not body:
        return ""
    lines = body.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    para: List[str] = []
    in_fence = False
    for line in lines:
        stripped = line.strip()
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            if para:
                break
            continue
        if in_fence:
            continue
        if not stripped:
            if para:
                break
            continue
        if stripped.startswith("#") or stripped.startswith("<!--"):
            if para:
                break
            continue
        para.append(stripped)
    text = re.sub(r"\s+", " ", " ".join(para)).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text


def _relative_link(from_rel_path: str, to_rel_path: str) -> str:
    """Compute a POSIX relative link path from one bundle file to another."""
    from_dir = posixpath.dirname(from_rel_path) or "."
    rel = posixpath.relpath(to_rel_path, start=from_dir)
    parts = [quote(p, safe="-._~()") for p in rel.split("/")]
    return "/".join(parts)


def _split_link_destination(dest: str) -> Tuple[str, str, str, str]:
    """Return (target_path, fragment, suffix_after_url, wrapper) for a Markdown link destination."""
    m = _DEST_SPLIT_RE.match(dest)
    if not m:
        return dest, "", "", ""
    raw_url = m.group(1)
    suffix = m.group(2)
    wrapper = ""
    if raw_url.startswith("<") and raw_url.endswith(">"):
        wrapper = "<>"
        raw_url = raw_url[1:-1]
    if "#" in raw_url:
        base, frag = raw_url.split("#", 1)
        return base, "#" + frag, suffix, wrapper
    return raw_url, "", suffix, wrapper


def _is_external_link(url: str) -> bool:
    lower = url.lower()
    return (
        not url
        or url.startswith("#")
        or lower.startswith(("http://", "https://", "mailto:", "ftp://", "data:", "tel:"))
    )


def _resolve_md_link(from_rel_path: str, raw_target: str) -> Optional[str]:
    """Resolve a relative Markdown link target to a bundle-relative POSIX path, or None if external/outside."""
    if _is_external_link(raw_target):
        return None
    decoded = unquote(raw_target).replace("\\", "/")
    if decoded.startswith("/") or re.match(r"^[a-zA-Z]:", decoded):
        return None
    from_dir = posixpath.dirname(from_rel_path) or "."
    joined = posixpath.normpath(posixpath.join(from_dir, decoded))
    if joined == ".." or joined.startswith("../"):
        return None
    if joined == ".":
        return None
    return joined


def _iter_non_code_segments(line: str) -> List[Tuple[bool, str]]:
    """Split a Markdown line into (is_code, text) chunks skipping inline backtick spans."""
    segments: List[Tuple[bool, str]] = []
    i = 0
    n = len(line)
    buf_start = 0
    while i < n:
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            tick_len = j - i
            close_pat = "`" * tick_len
            close_idx = line.find(close_pat, j)
            while close_idx != -1:
                after = close_idx + tick_len
                if after < n and line[after] == "`":
                    close_idx = line.find(close_pat, after + 1)
                    continue
                break
            if close_idx != -1:
                if i > buf_start:
                    segments.append((False, line[buf_start:i]))
                segments.append((True, line[i : close_idx + tick_len]))
                i = close_idx + tick_len
                buf_start = i
                continue
            i = j
            continue
        i += 1
    if buf_start < n:
        segments.append((False, line[buf_start:]))
    return segments


def iter_markdown_links(text: str) -> List[Tuple[str, str]]:
    """Return list of (link_text, raw_target_without_fragment) skipping fenced and inline code."""
    results: List[Tuple[str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(2)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                continue
        if in_fence:
            continue
        for is_code, chunk in _iter_non_code_segments(line):
            if is_code:
                continue
            for m in _MD_LINK_RE.finditer(chunk):
                base, _frag, _suffix, _wrapper = _split_link_destination(m.group("dest"))
                if base and not _is_external_link(base):
                    results.append((m.group("text"), base))
    return results


def rewrite_markdown_links(
    text: str,
    old_doc_rel: str,
    new_doc_rel: str,
    target_map: Dict[str, str],
) -> Tuple[str, int]:
    """
    Rewrite relative Markdown links safely (skipping fenced & inline code blocks).
    Handles both incoming links (via target_map[old_target] = new_target) and
    outgoing links when the containing document itself moves (old_doc_rel != new_doc_rel).
    Returns (updated_text, rewrite_count).
    """
    norm_map = {k.lower(): v for k, v in target_map.items()}
    count = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    out_lines: List[str] = []

    for line in text.splitlines(keepends=True):
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(2)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                out_lines.append(line)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                out_lines.append(line)
                continue
        if in_fence:
            out_lines.append(line)
            continue

        new_chunks: List[str] = []
        for is_code, chunk in _iter_non_code_segments(line):
            if is_code:
                new_chunks.append(chunk)
                continue

            def _repl(m: re.Match[str]) -> str:
                nonlocal count
                link_text = m.group("text")
                dest = m.group("dest")
                base, frag, suffix, wrapper = _split_link_destination(dest)
                resolved = _resolve_md_link(old_doc_rel, base)
                if resolved is None:
                    return m.group(0)
                mapped_target = norm_map.get(resolved.lower(), resolved)
                target_changed = mapped_target.lower() != resolved.lower()
                doc_moved = old_doc_rel.lower() != new_doc_rel.lower()
                if not target_changed and not doc_moved:
                    return m.group(0)
                new_rel = _relative_link(new_doc_rel, mapped_target)
                if new_rel == base and not target_changed:
                    return m.group(0)
                count += 1
                formatted_url = f"<{new_rel}{frag}>" if wrapper else f"{new_rel}{frag}"
                return f"[{link_text}]({formatted_url}{suffix})"

            new_chunks.append(_MD_LINK_RE.sub(_repl, chunk))
        out_lines.append("".join(new_chunks))

    return "".join(out_lines), count


def _upsert_related_section(body: str, link_entries: Sequence[Tuple[str, str]]) -> str:
    """Replace or append a clean ## Related section containing relative Markdown links."""
    section_re = re.compile(r"(?ms)^## Related[ \t]*\n.*?(?=^## |\Z)")
    stripped = section_re.sub("", body).rstrip()
    if not link_entries:
        return (stripped + "\n") if stripped else ""

    lines = [RELATED_HEADING, ""]
    for title, rel_url in link_entries:
        lines.append(f"- [{title}]({rel_url})")
    block = "\n".join(lines) + "\n"
    if not stripped:
        return block
    return f"{stripped}\n\n{block}"


class OKFStore:
    """Document operations for one OKF bundle."""

    def __init__(
        self,
        bundle: BundleConfig,
        max_file_bytes: int = 512 * 1024,
        revisions_keep: int = DEFAULT_REVISIONS_KEEP,
    ):
        self.bundle = bundle
        self.root = bundle.path.resolve()
        self.max_file_bytes = max_file_bytes
        # Number of revision snapshots kept per document path (0 disables snapshots).
        try:
            keep = int(revisions_keep)
        except (TypeError, ValueError):
            keep = DEFAULT_REVISIONS_KEEP
        self.revisions_keep = max(0, keep)

    def _safe_abs(self, rel_path: str) -> Path:
        candidate = self.root / rel_path
        return _assert_inside_root(self.root, candidate)

    def _read_text_limited(self, path: Path) -> str:
        size = path.stat().st_size
        if size > self.max_file_bytes:
            raise OKFError(
                f"File exceeds size limit ({size} > {self.max_file_bytes} bytes): {path.name}"
            )
        return path.read_text(encoding="utf-8", errors="replace")

    def _check_write_size(self, text: str) -> None:
        size = len(text.encode("utf-8"))
        if size > self.max_file_bytes:
            raise OKFError(f"Content exceeds size limit ({size} > {self.max_file_bytes} bytes).")

    def _iter_docs(self, *, include_archived: bool = False) -> List[Tuple[str, Path]]:
        """Walk all active (non-hidden, non-index, non-log) Markdown documents."""
        if not self.root.is_dir():
            return []
        docs: List[Tuple[str, Path]] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            # Prune hidden directories (.git, .obsidian, .trash) and optionally _archive.
            dirnames[:] = sorted(
                d
                for d in dirnames
                if not d.startswith(".")
                and (include_archived or d != ARCHIVE_DIR)
            )
            cur = Path(dirpath)
            for fname in sorted(filenames):
                if fname.startswith(".") or not fname.lower().endswith(".md"):
                    continue
                if fname.lower() in RESERVED_FILENAMES:
                    continue
                full = cur / fname
                try:
                    _assert_inside_root(self.root, full)
                except OKFSecurityError:
                    continue
                rel = full.relative_to(self.root).as_posix()
                docs.append((rel, full))
        docs.sort(key=lambda pair: pair[0].lower())
        return docs

    def _iter_archived_docs(self) -> List[Tuple[str, Path]]:
        """Walk ``_archive/`` for archived Markdown documents (single canonical rule).

        Hidden directories and dotfiles are skipped and every path must stay
        inside the bundle root. This is the same archived-document set
        okf_audit classifies stale links against and bundle_stats reports as
        ``archived_count``.
        """
        archive_root = self.root / ARCHIVE_DIR
        docs: List[Tuple[str, Path]] = []
        if not archive_root.is_dir():
            return docs
        for dirpath, dirnames, filenames in os.walk(archive_root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            cur = Path(dirpath)
            for fname in sorted(filenames):
                if fname.startswith(".") or not fname.lower().endswith(".md"):
                    continue
                full = cur / fname
                try:
                    _assert_inside_root(self.root, full)
                except OKFSecurityError:
                    continue
                docs.append((full.relative_to(self.root).as_posix(), full))
        docs.sort(key=lambda pair: pair[0].lower())
        return docs

    def _build_link_entries(
        self, from_rel: str, link_paths: Sequence[str]
    ) -> List[Tuple[str, str]]:
        entries: List[Tuple[str, str]] = []
        seen = set()
        for raw_target in link_paths:
            norm_target = normalize_rel_path(raw_target, expect_md=True)
            if norm_target.lower() in seen:
                continue
            seen.add(norm_target.lower())
            abs_target = self._safe_abs(norm_target)
            title = posixpath.basename(norm_target).rsplit(".", 1)[0]
            if abs_target.is_file():
                try:
                    parsed = parse_document(self._read_text_limited(abs_target))
                    title = _extract_title(parsed.frontmatter, parsed.body, norm_target)
                except OKFError:
                    pass
            rel_url = _relative_link(from_rel, norm_target)
            entries.append((title, rel_url))
        return entries

    def _log_fingerprint_suffix(self, rel_path: Optional[str]) -> str:
        """``[size=N sha256=<hex>]`` suffix for ``rel_path`` (``''`` when absent).

        Computed from disk inside the bundle lock, after the document/index
        write the log entry describes, so the recorded fingerprint is the
        file's post-write state. Missing or unreadable files yield no suffix
        (an entry never claims a fingerprint it could not read).
        """
        if not rel_path:
            return ""
        try:
            abs_path = self._safe_abs(rel_path)
        except OKFError:
            return ""
        if not abs_path.is_file():
            return ""
        size, sha = content_fingerprint(abs_path)
        if size < 0 or not sha:
            return ""
        return f"[size={size} sha256={sha}]"

    def _append_log(
        self,
        agent_name: str,
        action: str,
        summary: str,
        *,
        fingerprint_path: Optional[str] = None,
    ) -> None:
        """Append one entry to ``log.md`` under its ISO date heading (OKF v0.3 §9)."""
        self._append_log_entries(
            agent_name,
            action,
            [summary],
            fingerprint_paths=[fingerprint_path] if fingerprint_path else None,
        )

    def _append_log_entries(
        self,
        agent_name: str,
        action: str,
        summaries: Sequence[str],
        *,
        actions: Optional[Sequence[str]] = None,
        fingerprint_paths: Optional[Sequence[Optional[str]]] = None,
    ) -> None:
        """Append several entries at once to ``log.md`` under its ISO date heading.

        ``log.md`` carries no frontmatter; entries sit under ``## YYYY-MM-DD``
        headings with newest dates first.  Legacy files are appended to in place.
        Every new line ends with ``[seq=N]``: a per-bundle monotonically increasing
        counter derived from the existing log under the bundle lock, so it survives
        restarts and gives clients a stable incremental cursor (``since_seq``).
        Bulk operations (import, baseline) use this to rewrite ``log.md`` once per run.

        ``actions`` optionally gives each entry its own action (default ``action``);
        ``fingerprint_paths`` optionally names, per entry, the bundle-relative file
        whose ``[size=N sha256=<hex>]`` suffix is recorded (the suffix sits directly
        before ``[seq=N]``, see ``LOG_FINGERPRINT_SUFFIX_RE``). Both sequences must
        match ``summaries`` in length.
        """
        if not summaries:
            return
        if actions is not None and len(actions) != len(summaries):
            raise OKFError("actions and summaries must have the same length.")
        if fingerprint_paths is not None and len(fingerprint_paths) != len(summaries):
            raise OKFError("fingerprint_paths and summaries must have the same length.")
        lock = get_bundle_lock(self.bundle)
        with lock:
            log_path = self._safe_abs("log.md")
            ts = _utc_now_iso()
            today = ts[:10]

            def _render(start_seq: int) -> str:
                lines: List[str] = []
                for i, summary in enumerate(summaries):
                    entry_action = actions[i] if actions is not None else action
                    base = f"- {ts} [{agent_name}] {entry_action} {summary}".rstrip()
                    if fingerprint_paths is not None:
                        suffix = self._log_fingerprint_suffix(fingerprint_paths[i])
                        if suffix:
                            base = f"{base} {suffix}"
                    lines.append(f"{base} [seq={start_seq + i}]")
                return "\n".join(lines)

            if not log_path.is_file():
                entry = _render(1)
                _atomic_write_text(log_path, f"# Change Log\n\n## {today}\n\n{entry}\n")
                return

            existing = self._read_text_limited(log_path)
            seq = _next_log_seq(existing)
            entry = _render(seq)
            headings = list(_LOG_DATE_HEADING_RE.finditer(existing))
            today_heading = next((m for m in headings if m.group(1) == today), None)
            if today_heading is not None:
                tail = existing[today_heading.end():]
                next_heading = re.search(r"(?m)^#{1,2}[ \t]", tail)
                if next_heading is None:
                    section_body, rest = tail, ""
                else:
                    section_body = tail[:next_heading.start()]
                    rest = tail[next_heading.start():]
                body = section_body.strip("\n")
                section = f"## {today}\n\n"
                if body:
                    section += body + "\n"
                section += entry + "\n"
                updated = existing[:today_heading.start()] + section
                if rest:
                    updated += "\n" + rest
                _atomic_write_text(log_path, updated)
                return

            # New date heading: keep dates descending (newest first). Without any
            # existing date heading, insert right below the H1 title.
            if headings:
                older = [m for m in headings if m.group(1) < today]
                if older:
                    before = existing[:older[0].start()].rstrip("\n") + "\n\n"
                    after = existing[older[0].start():]
                else:
                    before = existing.rstrip("\n") + "\n\n"
                    after = ""
            else:
                pos = 0
                fm = _FRONTMATTER_RE.match(existing)
                if fm:
                    pos = fm.end()
                h1 = re.search(r"(?m)^#[ \t]+[^\n]*(?:\n|$)", existing[pos:])
                if h1:
                    pos += h1.end()
                before = existing[:pos].rstrip("\n")
                if before:
                    before += "\n\n"
                after = existing[pos:].lstrip("\n")
            updated = before + f"## {today}\n\n{entry}\n"
            if after:
                updated += "\n" + after
            _atomic_write_text(log_path, updated)

    def _rel_is_file(self, rel_path: str) -> bool:
        """True when ``rel_path`` resolves inside the bundle and is an existing file."""
        try:
            return self._safe_abs(rel_path).is_file()
        except OKFError:
            return False

    def _append_operation_log(
        self,
        agent_name: str,
        action: str,
        summary: str,
        *,
        fingerprint_path: Optional[str] = None,
        index_changes: Sequence[Tuple[str, str]] = (),
        link_paths: Sequence[str] = (),
    ) -> None:
        """Log one operation in a single batch: main entry + INDEX + LINKS entries.

        Order of the appended lines: the main entry, then one ``INDEX <path>
        (<status>)`` entry per index.md the operation rewrote, then one ``LINKS
        <path>`` entry per document whose links the operation rewrote. Every
        entry that names a file on disk carries that file's ``[size=N
        sha256=<hex>]`` fingerprint so ``okf_audit`` can tell server writes from
        out-of-band edits per path (#47). An index that this same operation
        pruned again (empty-directory cleanup) gets no ``INDEX`` entry: there is
        no file left to fingerprint.
        """
        actions: List[str] = [action]
        summaries: List[str] = [summary]
        fps: List[Optional[str]] = [fingerprint_path]
        for rel, status in index_changes:
            if not self._rel_is_file(rel):
                continue
            actions.append("INDEX")
            summaries.append(f"{rel} ({status})")
            fps.append(rel)
        for rel in link_paths:
            actions.append("LINKS")
            summaries.append(rel)
            fps.append(rel)
        self._append_log_entries(
            agent_name, action, summaries, actions=actions, fingerprint_paths=fps
        )

    def _dir_has_live_md(self, dir_path: Path, overlay: Optional["_DryRunOverlay"] = None) -> bool:
        """True when a directory holds (or would hold, per overlay) a live .md document."""
        if dir_path.is_dir():
            for p in dir_path.rglob("*.md"):
                parts = p.relative_to(self.root).parts
                if any(part.startswith(".") for part in parts):
                    continue
                if ARCHIVE_DIR in parts[:-1]:
                    continue
                if p.name.lower() in RESERVED_FILENAMES:
                    continue
                if overlay is not None and overlay.is_removed(p.relative_to(self.root).as_posix()):
                    continue
                return True
        if overlay is not None:
            try:
                dir_rel = dir_path.relative_to(self.root).as_posix()
            except ValueError:
                return False
            prefix = "" if dir_rel in ("", ".") else f"{dir_rel.lower()}/"
            for rel in overlay.added:
                low = rel.lower()
                if not low.startswith(prefix) or not low.endswith(".md"):
                    continue
                parts = rel.split("/")
                if any(part.startswith(".") for part in parts):
                    continue
                if ARCHIVE_DIR in parts[:-1]:
                    continue
                if posixpath.basename(low) in RESERVED_FILENAMES:
                    continue
                return True
        return False

    def _render_dir_index_block(
        self, scope_rel: str, overlay: Optional["_DryRunOverlay"] = None
    ) -> str:
        """Render the auto-managed index block for a given scope ('' = bundle root).

        ``overlay`` (dry-run only) renders the block as it would look after the
        pending document removals/additions had been applied.
        """
        scope_dir = self.root if not scope_rel else self._safe_abs(scope_rel)
        scope_prefix = f"{scope_rel}/" if scope_rel else ""
        if not scope_dir.is_dir() and not (
            overlay is not None and overlay.has_added_under(scope_rel)
        ):
            return f"{AUTO_START}\n_Empty scope._\n{AUTO_END}"

        subdirs: List[str] = []
        files: List[Tuple[str, str, str]] = []  # (title, link_href, meta)

        # Candidate children: on-disk entries minus overlay removals ...
        candidates: Dict[str, Tuple[Path, bool]] = {}
        if scope_dir.is_dir():
            for entry in scope_dir.iterdir():
                if entry.name.startswith("."):
                    continue
                try:
                    _assert_inside_root(self.root, entry)
                except OKFSecurityError:
                    continue
                if not (entry.is_dir() or entry.is_file()):
                    continue
                rel = entry.relative_to(self.root).as_posix()
                if overlay is not None and overlay.is_removed(rel):
                    continue
                candidates[entry.name] = (entry, entry.is_dir())
        # ... plus overlay additions (new documents, move destinations, new folders).
        overlay_meta: Dict[str, Dict[str, str]] = {}
        if overlay is not None:
            for rel, row_meta in overlay.added.items():
                low = rel.lower()
                if not low.startswith(scope_prefix.lower()):
                    continue
                inner = rel[len(scope_prefix):]
                parts = inner.split("/")
                if len(parts) == 1:
                    name = parts[0]
                    if (
                        name.startswith(".")
                        or not low.endswith(".md")
                        or name.lower() in RESERVED_FILENAMES
                    ):
                        continue
                    overlay_meta[name.lower()] = row_meta
                    if name not in candidates:
                        candidates[name] = (scope_dir / name, False)
                else:
                    top = parts[0]
                    if top.startswith(".") or top == ARCHIVE_DIR:
                        continue
                    if top not in candidates:
                        candidates[top] = (scope_dir / top, True)

        for name in sorted(candidates, key=lambda n: n.lower()):
            entry, is_dir = candidates[name]
            if is_dir:
                if name == ARCHIVE_DIR:
                    continue
                # Include directory only if it contains at least one non-reserved .md file.
                if self._dir_has_live_md(entry, overlay):
                    subdirs.append(name)
            elif name.lower().endswith(".md"):
                if name.lower() in RESERVED_FILENAMES:
                    continue
                row_meta = overlay_meta.get(name.lower())
                if row_meta is None:
                    rel = entry.relative_to(self.root).as_posix()
                    try:
                        parsed = parse_document(self._read_text_limited(entry))
                        row_meta = _index_row_meta(parsed.frontmatter, parsed.body, rel)
                    except OKFError:
                        row_meta = {"title": entry.stem, "type": "note", "description": ""}
                doc_type = row_meta["type"]
                desc = row_meta["description"]
                meta = f" (`{doc_type}`)" if doc_type else ""
                if desc:
                    meta += f" — {desc}"
                files.append((row_meta["title"], quote(name, safe="-._~()"), meta))

        lines: List[str] = [AUTO_START]
        if subdirs:
            lines.append("## Folders")
            lines.append("")
            for d in subdirs:
                lines.append(f"- [{d}/]({quote(d, safe='-._~()')}/index.md)")
            lines.append("")
        if files:
            lines.append("## Documents")
            lines.append("")
            for title, href, meta in files:
                lines.append(f"- [{title}]({href}){meta}")
        elif not subdirs:
            lines.append("_No documents yet._")
        lines.append(AUTO_END)
        return "\n".join(lines).rstrip()

    def _index_update_plan(
        self, scope_rel: str, new_block: str, *, allow_add_markers: bool = False
    ) -> Tuple[bool, str, Optional[str]]:
        """Compute what ``_update_index_for_scope`` would do without touching disk.

        Returns ``(would_change, status, new_text)``; ``new_text`` is the full new
        ``index.md`` content to write when ``would_change`` is true, else ``None``.
        """
        idx_rel = "index.md" if not scope_rel else f"{scope_rel}/index.md"
        idx_path = self._safe_abs(idx_rel)
        if idx_path.is_file():
            existing = self._read_text_limited(idx_path)
            base = existing
            if scope_rel:
                base, _stripped = _strip_frontmatter(existing)
            if AUTO_START in base and AUTO_END in base:
                updated = _AUTO_BLOCK_RE.sub(lambda _: new_block, base, count=1)
                if updated != existing:
                    return True, "updated", updated
                return False, "unchanged", None
            if not allow_add_markers:
                if base != existing:
                    return True, "updated", base
                return False, "skipped_manual_index", None
            return True, "markers_appended", base.rstrip() + "\n\n" + new_block + "\n"

        title = self.bundle.name if not scope_rel else posixpath.basename(scope_rel)
        body = f"# {title}\n\n{new_block}\n"
        if not scope_rel:
            fm: Dict[str, Any] = {"okf_version": OKF_VERSION, "title": title}
            if self.bundle.description:
                fm["description"] = self.bundle.description
            return True, "created", dump_document(fm, body)
        return True, "created", body

    def _update_index_for_scope(self, scope_rel: str, *, allow_add_markers: bool = False) -> Tuple[bool, str]:
        """
        Update index.md for a single scope.
        If index.md exists WITHOUT auto-index markers, leave it untouched unless allow_add_markers=True.
        Subdirectory index.md files never carry frontmatter (OKF v0.3 §8); existing
        frontmatter on subdirectory indexes is stripped during update.
        Returns (changed, action_status).
        """
        new_block = self._render_dir_index_block(scope_rel)
        changed, status, new_text = self._index_update_plan(
            scope_rel, new_block, allow_add_markers=allow_add_markers
        )
        if changed and new_text is not None:
            idx_rel = "index.md" if not scope_rel else f"{scope_rel}/index.md"
            _atomic_write_text(self._safe_abs(idx_rel), new_text)
        return changed, status

    def _update_scope_chain_indexes(self, scope_rel: str) -> Dict[str, Any]:
        """Update index.md for scope_rel and all parent scopes up to root.

        Returns ``{"index_updated": bool, "manual_indexes": [rel, ...],
        "index_files": [(rel, status), ...]}`` where manual_indexes lists
        hand-written index.md files that were left untouched and index_files
        lists every index.md this call actually rewrote (status ``created`` /
        ``updated`` / ``markers_appended``) — the caller logs them as ``INDEX``
        entries so the audit's fingerprint ledger stays in sync (#47).
        """
        index_updated = False
        manual_indexes: List[str] = []
        index_files: List[Tuple[str, str]] = []
        cur = scope_rel.strip("/")
        while True:
            scope_dir = self.root if not cur else self._safe_abs(cur)
            if not cur or scope_dir.is_dir():
                changed, status = self._update_index_for_scope(cur, allow_add_markers=False)
                if changed:
                    index_updated = True
                    index_files.append(("index.md" if not cur else f"{cur}/index.md", status))
                if status == "skipped_manual_index":
                    manual_indexes.append("index.md" if not cur else f"{cur}/index.md")
            if not cur:
                break
            cur = posixpath.dirname(cur)
        return {
            "index_updated": index_updated,
            "manual_indexes": manual_indexes,
            "index_files": index_files,
        }

    def _predict_scope_chain_indexes(
        self, scope_rel: str, overlay: _DryRunOverlay
    ) -> Dict[str, Any]:
        """Dry-run twin of ``_update_scope_chain_indexes``: predicts without writing.

        Returns the same ``{"index_updated", "manual_indexes"}`` dict the real call
        would produce for the would-be bundle state described by ``overlay``.
        """
        index_updated = False
        manual_indexes: List[str] = []
        cur = scope_rel.strip("/")
        while True:
            scope_dir = self.root if not cur else self._safe_abs(cur)
            if not cur or scope_dir.is_dir() or overlay.has_added_under(cur):
                new_block = self._render_dir_index_block(cur, overlay=overlay)
                changed, status, _new_text = self._index_update_plan(
                    cur, new_block, allow_add_markers=False
                )
                if changed:
                    index_updated = True
                if status == "skipped_manual_index":
                    manual_indexes.append("index.md" if not cur else f"{cur}/index.md")
            if not cur:
                break
            cur = posixpath.dirname(cur)
        return {"index_updated": index_updated, "manual_indexes": manual_indexes}

    def _index_manual_warning(self, manual_indexes: Sequence[str]) -> Optional[str]:
        unique = list(dict.fromkeys(manual_indexes))
        if not unique:
            return None
        if len(unique) == 1:
            return (
                f"manual {unique[0]} — add an entry or run "
                "okf_reindex(add_markers=true)"
            )
        return (
            f"manual indexes not updated ({', '.join(unique)}) — add an entry or run "
            "okf_reindex(add_markers=true)"
        )

    def _index_result_fields(
        self, index_updated: bool, manual_indexes: Sequence[str]
    ) -> Dict[str, Any]:
        """Build the index_updated / index_warning response fields."""
        return {
            "index_updated": index_updated,
            "index_warning": self._index_manual_warning(manual_indexes),
        }

    def _prune_empty_dirs(self, start_dir: Path) -> List[str]:
        """Remove empty subdirectories between start_dir and bundle root (never root, hidden, or _archive)."""
        removed: List[str] = []
        norm_root = os.path.normcase(str(self.root.resolve()))
        cur = start_dir.resolve()
        while os.path.normcase(str(cur)) != norm_root:
            if not cur.is_dir():
                cur = cur.parent
                continue
            rel = cur.relative_to(self.root).as_posix()
            if rel.startswith(".") or _is_archived_path(rel):
                break
            entries = list(cur.iterdir())
            # If only an auto-generated index.md remains, check if it has no documents/folders.
            if not entries:
                cur.rmdir()
                removed.append(rel)
                cur = cur.parent
                continue
            if len(entries) == 1 and entries[0].name.lower() == "index.md":
                try:
                    txt = entries[0].read_text(encoding="utf-8", errors="replace")
                except OSError:
                    break
                if AUTO_START in txt and "_No documents yet._" in txt:
                    entries[0].unlink()
                    cur.rmdir()
                    removed.append(rel)
                    cur = cur.parent
                    continue
            break
        return removed

    def _predict_pruned_dirs(self, start_dir: Path, overlay: _DryRunOverlay) -> List[str]:
        """Dry-run twin of ``_prune_empty_dirs``: lists dirs that would be removed.

        ``overlay`` must already describe the pending document removals so each
        directory is judged by its would-be contents; the cascade up to the bundle
        root mirrors the real pruning order.
        """
        pruned: List[str] = []
        pruned_lower: set[str] = set()
        norm_root = os.path.normcase(str(self.root.resolve()))
        cur = start_dir.resolve()
        while os.path.normcase(str(cur)) != norm_root:
            if not cur.is_dir():
                cur = cur.parent
                continue
            rel = cur.relative_to(self.root).as_posix()
            if rel.startswith(".") or _is_archived_path(rel):
                break
            names: List[str] = []
            for entry in cur.iterdir():
                if not (entry.is_dir() or entry.is_file() or entry.is_symlink()):
                    continue
                entry_rel = entry.relative_to(self.root).as_posix()
                if entry_rel.lower() in pruned_lower or overlay.is_removed(entry_rel):
                    continue
                names.append(entry.name.lower())
            for added_rel in overlay.added:
                if posixpath.dirname(added_rel).lower() == rel.lower():
                    added_name = posixpath.basename(added_rel).lower()
                    if added_name not in names:
                        names.append(added_name)
            if not names:
                pruned.append(rel)
                pruned_lower.add(rel.lower())
                cur = cur.parent
                continue
            # If only an auto-generated index.md remains, check if it has no documents/folders.
            if names == ["index.md"]:
                block = self._render_dir_index_block(rel, overlay=overlay)
                _changed, status, new_text = self._index_update_plan(
                    rel, block, allow_add_markers=False
                )
                if status == "skipped_manual_index":
                    final_text = ""  # manual index.md is left untouched and never auto-pruned
                elif new_text is not None:
                    final_text = new_text
                else:
                    idx_path = self._safe_abs(f"{rel}/index.md")
                    final_text = self._read_text_limited(idx_path) if idx_path.is_file() else ""
                if AUTO_START in final_text and "_No documents yet._" in final_text:
                    pruned.append(rel)
                    pruned_lower.add(rel.lower())
                    cur = cur.parent
                    continue
            break
        return pruned

    # --- Public Read Operations ---

    def browse(
        self,
        scope: str = "",
        *,
        include_body: bool = False,
        max_bytes: int = READ_MANY_MAX_BYTES,
    ) -> Dict[str, Any]:
        """Read a scope's index.md and list its folders and documents.

        With ``include_body=True`` every ``documents`` entry also carries
        ``body`` (the Markdown body) and ``etag`` (the document's version
        handle), so one call yields the full working set. The total size of the
        serialized entries is capped at ``max_bytes`` (clamped to
        1..READ_MANY_MAX_BYTES, default 1 MiB); entries whose body did not fit
        keep their metadata but carry ``body: null``, and the response gains a
        top-level ``truncated: true``. With ``include_body=False`` (default)
        the response is identical to previous releases.
        """
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        if _is_archived_path(norm_scope):
            raise OKFSecurityError("Use okf_search(include_archived=True) to inspect _archive.")
        target_dir = self.root if not norm_scope else self._safe_abs(norm_scope)
        if not target_dir.is_dir():
            if not norm_scope:
                missing: Dict[str, Any] = {
                    "bundle": self.bundle.name,
                    "scope": "",
                    "exists": False,
                    "index": "_Bundle directory does not exist yet (will be created on first write)._",
                    "folders": [],
                    "documents": [],
                    "unindexed_documents": [],
                }
                if include_body:
                    missing["truncated"] = False
                return missing
            raise OKFNotFoundError(f"Scope '{norm_scope}' not found in bundle '{self.bundle.name}'.")

        budget = max(1, min(int(max_bytes), READ_MANY_MAX_BYTES))
        used_bytes = 0
        truncated = False

        idx_path = target_dir / "index.md"
        index_text = self._read_text_limited(idx_path) if idx_path.is_file() else None
        idx_rel = "index.md" if not norm_scope else f"{norm_scope}/index.md"

        folders: List[str] = []
        documents: List[Dict[str, Any]] = []
        for entry in sorted(target_dir.iterdir(), key=lambda p: p.name.lower()):
            if entry.name.startswith(".") or entry.name == ARCHIVE_DIR:
                continue
            try:
                _assert_inside_root(self.root, entry)
            except OKFSecurityError:
                continue
            if entry.is_dir():
                folders.append(entry.name)
            elif entry.is_file() and entry.name.lower().endswith(".md") and entry.name.lower() not in RESERVED_FILENAMES:
                rel = entry.relative_to(self.root).as_posix()
                raw: Optional[str] = None
                try:
                    raw = self._read_text_limited(entry)
                    parsed = parse_document(raw)
                    title = _extract_title(parsed.frontmatter, parsed.body, rel)
                    doc_type = str(parsed.frontmatter.get("type", "note"))
                    desc = str(parsed.frontmatter.get("description", ""))
                except OKFError:
                    title, doc_type, desc = entry.stem, "note", ""
                doc: Dict[str, Any] = {
                    "path": rel,
                    "type": doc_type,
                    "title": title,
                    "description": desc,
                }
                if include_body:
                    doc["etag"] = document_etag(raw) if raw is not None else None
                    if raw is not None:
                        candidate = dict(doc, body=parsed.body)
                        size = _json_payload_bytes(candidate)
                        if used_bytes + size <= budget:
                            used_bytes += size
                            doc["body"] = parsed.body
                        else:
                            doc["body"] = None
                            truncated = True
                    else:
                        doc["body"] = None
                documents.append(doc)

        indexed: set[str] = set()
        if index_text is not None:
            for _lt, raw_t in iter_markdown_links(parse_document(index_text).body):
                res = _resolve_md_link(idx_rel, raw_t)
                if res:
                    indexed.add(res.lower())
        unindexed_documents = [
            doc["path"] for doc in documents if doc["path"].lower() not in indexed
        ]

        result: Dict[str, Any] = {
            "bundle": self.bundle.name,
            "scope": norm_scope,
            "exists": True,
            "has_index": index_text is not None,
            "index": index_text if index_text is not None else "",
            "folders": folders,
            "documents": documents,
            "unindexed_documents": unindexed_documents,
        }
        if include_body:
            result["truncated"] = truncated
        return result

    def _document_version(self, abs_path: Path, raw_text: str) -> Dict[str, str]:
        """Current version handle of a stored document (``etag`` + ``updated_at``)."""
        parsed = parse_document(raw_text)
        return {
            "etag": document_etag(raw_text),
            "updated_at": _version_updated_at(parsed.frontmatter, abs_path),
        }

    def _check_expected_version(
        self,
        rel_path: str,
        abs_path: Path,
        raw_text: str,
        *,
        expected_etag: Optional[str] = None,
        expected_updated_at: Optional[str] = None,
    ) -> None:
        """Enforce optimistic concurrency before any write.

        ``expected_etag`` / ``expected_updated_at`` come from a previous
        ``read()``. ``None`` or blank means "no expectation" (the historical
        last-write-wins behaviour). When both are given, both must match.
        Raises ``OKFStaleVersionError`` so callers never mutate a document
        that changed since it was read.
        """
        want_etag = (expected_etag or "").strip()
        want_ts = (expected_updated_at or "").strip()
        if not want_etag and not want_ts:
            return
        current = self._document_version(abs_path, raw_text)
        problems: List[str] = []
        if want_etag and want_etag != current["etag"]:
            problems.append(f"expected_etag '{want_etag}' != current etag '{current['etag']}'")
        if want_ts and want_ts != current["updated_at"]:
            problems.append(
                f"expected_updated_at '{want_ts}' != current updated_at '{current['updated_at']}'"
            )
        if problems:
            raise OKFStaleVersionError(
                f"Stale version for '{rel_path}': "
                + "; ".join(problems)
                + ". The document changed since it was read: re-read it (okf_read) and retry with the current 'etag' / 'updated_at'."
            )

    # --- Revision snapshots (#49) -------------------------------------------------

    def _revision_dir_rel(self, rel_path: str) -> str:
        return f"{REVISIONS_DIR}/{rel_path}"

    @staticmethod
    def _ts_from_revision_id(rev_id: str) -> str:
        m = _REVISION_ID_RE.match(rev_id)
        if not m:
            return rev_id
        base = m.group(1)
        return (
            f"{base[0:4]}-{base[4:6]}-{base[6:8]}T{base[9:11]}:{base[11:13]}:{base[13:15]}Z"
        )

    @staticmethod
    def _revision_sidecar_for(snapshot_abs: Path) -> Path:
        return snapshot_abs.with_name(
            snapshot_abs.name[: -len(REVISION_SNAPSHOT_SUFFIX)] + ".json"
        )

    def _plan_revision_snapshot(
        self,
        agent_name: str,
        rel_path: str,
        raw_text: str,
        *,
        reason: str,
        ts: str,
    ) -> Optional[Dict[str, Any]]:
        """Deterministic metadata for the snapshot of ``raw_text`` (nothing written).

        Content-addressed naming (``<ts>_<sha8>.snapshot``) makes the plan and the
        real snapshot identical, so dry-run previews can report the would-be
        snapshot with the same payload shape as the real call.
        """
        if self.revisions_keep <= 0 or not raw_text:
            return None
        size, sha256 = _text_fingerprint(raw_text)
        rev_id = f"{re.sub(r'[-:]', '', ts)}_{sha256[:8]}"
        return {
            "revision": rev_id,
            "revision_path": f"{self._revision_dir_rel(rel_path)}/{rev_id}{REVISION_SNAPSHOT_SUFFIX}",
            "ts": ts,
            "size": size,
            "sha256": sha256,
            "etag": document_etag(raw_text),
            "agent": agent_name,
            "reason": reason,
        }

    def _create_revision_snapshot(
        self,
        agent_name: str,
        rel_path: str,
        raw_text: str,
        *,
        reason: str,
        ts: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Snapshot ``raw_text`` under ``_archive/revisions/<path>/`` before a destructive write.

        Writes the raw snapshot bytes (``.snapshot``) plus a ``.json`` sidecar with
        ``{path, ts, size, sha256, agent, etag, reason}``, prunes retention (per-path
        N newest + bundle-level count/byte caps) and appends a ``SNAPSHOT`` log entry
        carrying ``[size=N sha256=...]``. Caller must hold the bundle lock.
        """
        snapshot_ts = ts or _utc_now_iso()
        item = self._plan_revision_snapshot(
            agent_name, rel_path, raw_text, reason=reason, ts=snapshot_ts
        )
        if item is None:
            return None
        snapshot_abs = self._safe_abs(item["revision_path"])
        if not snapshot_abs.is_file():
            _atomic_write_text(snapshot_abs, raw_text)
        sidecar = {
            "path": rel_path,
            "ts": snapshot_ts,
            "size": item["size"],
            "sha256": item["sha256"],
            "agent": agent_name,
            "etag": item["etag"],
            "reason": reason,
        }
        _atomic_write_text(
            self._revision_sidecar_for(snapshot_abs),
            json.dumps(sidecar, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        self._prune_revisions(rel_path, keep_item=item)
        self._append_log(
            agent_name,
            "SNAPSHOT",
            f"{rel_path} -> {item['revision_path']} — {reason} "
            f"[size={item['size']} sha256={item['sha256']}]",
        )
        return dict(item)

    def _delete_revision_item(self, revision_path: str) -> None:
        snap_abs = self._safe_abs(revision_path)
        for path in (snap_abs, self._revision_sidecar_for(snap_abs)):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        rev_root = (self.root / REVISIONS_DIR).resolve()
        cur = snap_abs.parent
        while cur != rev_root and cur != self.root and self.root in cur.parents:
            try:
                cur.rmdir()
            except OSError:
                break
            cur = cur.parent

    def _revision_files(self, rel_path: str) -> List[Tuple[str, Path]]:
        rev_dir = self.root / self._revision_dir_rel(rel_path)
        if not rev_dir.is_dir():
            return []
        found: List[Tuple[str, Path]] = []
        for entry in rev_dir.iterdir():
            if not entry.is_file() or entry.name.startswith("."):
                continue
            if not entry.name.lower().endswith(REVISION_SNAPSHOT_SUFFIX):
                continue
            try:
                _assert_inside_root(self.root, entry)
            except OKFSecurityError:
                continue
            rev_id = entry.name[: -len(REVISION_SNAPSHOT_SUFFIX)]
            found.append((rev_id, entry.resolve()))
        return found

    def _read_revision_item(
        self, rel_path: str, rev_id: str, snapshot_abs: Path
    ) -> Dict[str, Any]:
        """History entry for one snapshot: sidecar metadata + real content fingerprint."""
        sidecar = self._revision_sidecar_for(snapshot_abs)
        data: Dict[str, Any] = {}
        if sidecar.is_file():
            try:
                loaded = json.loads(sidecar.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                loaded = None
            if isinstance(loaded, dict):
                data = loaded
        size, sha256 = content_fingerprint(snapshot_abs)
        try:
            mtime_ns = snapshot_abs.stat().st_mtime_ns
        except OSError:
            mtime_ns = 0
        return {
            "revision": rev_id,
            "revision_path": snapshot_abs.relative_to(self.root).as_posix(),
            "ts": str(data.get("ts") or self._ts_from_revision_id(rev_id)),
            "size": data.get("size") if isinstance(data.get("size"), int) else size,
            "sha256": str(data.get("sha256") or sha256),
            "etag": str(data.get("etag") or f"sha256:{sha256[:16]}"),
            "agent": data.get("agent"),
            "reason": data.get("reason"),
            "path": rel_path,
            "_mtime_ns": mtime_ns,
        }

    @staticmethod
    def _revision_sort_key(item: Dict[str, Any]) -> Tuple[str, int, str]:
        return (
            str(item.get("ts") or ""),
            int(item.get("_mtime_ns") or 0),
            str(item.get("revision") or ""),
        )

    def _list_revisions(self, rel_path: str) -> List[Dict[str, Any]]:
        """All snapshots for ``rel_path``, newest first."""
        items = [
            self._read_revision_item(rel_path, rev_id, snapshot_abs)
            for rev_id, snapshot_abs in self._revision_files(rel_path)
        ]
        items.sort(key=self._revision_sort_key, reverse=True)
        return items

    def _all_revisions(self) -> List[Dict[str, Any]]:
        """Every snapshot in the bundle, newest first (bundle-level retention)."""
        rev_root = self.root / REVISIONS_DIR
        if not rev_root.is_dir():
            return []
        items: List[Dict[str, Any]] = []
        for dirpath, dirnames, filenames in os.walk(rev_root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            cur = Path(dirpath)
            for fname in sorted(filenames):
                if fname.startswith(".") or not fname.lower().endswith(REVISION_SNAPSHOT_SUFFIX):
                    continue
                snap = cur / fname
                try:
                    _assert_inside_root(self.root, snap)
                except OKFSecurityError:
                    continue
                rel_path = snap.parent.relative_to(rev_root).as_posix()
                rev_id = fname[: -len(REVISION_SNAPSHOT_SUFFIX)]
                items.append(self._read_revision_item(rel_path, rev_id, snap.resolve()))
        items.sort(key=self._revision_sort_key, reverse=True)
        return items

    def _prune_revisions(
        self, rel_path: str, *, keep_item: Optional[Dict[str, Any]] = None
    ) -> List[str]:
        """Apply retention: N newest per path, then bundle count/byte caps (oldest first)."""
        removed: List[str] = []
        keep_id = (keep_item or {}).get("revision")
        items = self._list_revisions(rel_path)
        # Per-path retention: the just-written snapshot always survives; the N-1
        # newest older snapshots fill the rest of the per-path budget.
        others = [item for item in items if item["revision"] != keep_id]
        keep_others = max(0, self.revisions_keep - (1 if keep_item else 0))
        for item in others[keep_others:]:
            self._delete_revision_item(item["revision_path"])
            removed.append(item["revision_path"])
        # Bundle-level caps across all paths, pruning oldest by sidecar ts.
        all_items = self._all_revisions()
        total_bytes = sum(int(item.get("size") or 0) for item in all_items)
        excess_count = len(all_items) - REVISIONS_BUNDLE_MAX_COUNT
        keep_rel = (keep_item or {}).get("revision_path")
        for item in reversed(all_items):  # oldest first
            if excess_count <= 0 and total_bytes <= REVISIONS_BUNDLE_MAX_BYTES:
                break
            if keep_rel and item["revision_path"] == keep_rel:
                continue
            self._delete_revision_item(item["revision_path"])
            removed.append(item["revision_path"])
            total_bytes -= int(item.get("size") or 0)
            excess_count -= 1
        return removed

    @staticmethod
    def _public_revision_item(item: Dict[str, Any]) -> Dict[str, Any]:
        return {key: value for key, value in item.items() if not key.startswith("_")}

    def _find_revision(self, rel_path: str, revision: str) -> Dict[str, Any]:
        want = (revision or "").strip()
        if not want:
            raise OKFError(
                "Invalid 'revision': expected a revision id, a revision_path, or 'latest'."
            )
        items = self._list_revisions(rel_path)
        if not items:
            raise OKFNotFoundError(
                f"No revision snapshots for '{rel_path}' in bundle '{self.bundle.name}'."
            )
        if want.lower() == "latest":
            return items[0]
        want_norm = want.replace("\\", "/")
        if want_norm.startswith("./"):
            want_norm = want_norm[2:]
        want_low = want_norm.lower()
        compact = re.sub(r"[^0-9a-zA-Z]", "", want).lower()
        for item in items:
            rel_low = item["revision_path"].lower()
            if want_low in (rel_low, item["revision"].lower()):
                return item
            if compact and compact in (
                re.sub(r"[^0-9a-zA-Z]", "", item["revision"]).lower(),
                item["revision"].split("_", 1)[0].lower(),
            ):
                return item
        raise OKFNotFoundError(
            f"Revision '{want}' not found for '{rel_path}' in bundle '{self.bundle.name}'."
        )

    def history(self, rel_path: str, *, limit: int = 20) -> Dict[str, Any]:
        """List revision snapshots of a live document path, newest first.

        Reads the ``.json`` sidecars under ``_archive/revisions/<path>/`` (and the
        real snapshot fingerprint) without parsing snapshot content. Returns
        ``{bundle, path, count, total, limit, revisions}`` where each revision is
        ``{revision, revision_path, ts, size, sha256, etag, agent, reason, path}``.
        A document that was never destructively updated returns an empty list.
        """
        norm_path = normalize_rel_path(rel_path)
        if _is_archived_path(norm_path) or _is_revision_path(norm_path):
            raise OKFError("okf_history expects a live document path, not a path under _archive/.")
        try:
            requested = int(limit)
        except (TypeError, ValueError):
            raise OKFError("Invalid 'limit': expected an integer.") from None
        clamped = max(1, min(requested, 100))
        lock = get_bundle_lock(self.bundle)
        with lock:
            items = self._list_revisions(norm_path)
        public = [self._public_revision_item(item) for item in items]
        page = public[:clamped]
        return {
            "bundle": self.bundle.name,
            "path": norm_path,
            "count": len(page),
            "total": len(public),
            "limit": clamped,
            "revisions": page,
        }

    def read(self, rel_path: str) -> Dict[str, Any]:
        """Read a document plus its version handle.

        The response keeps its historical fields and adds ``etag`` (content
        hash ``sha256:<16 hex>`` of the stored file) and ``updated_at`` (the
        effective version timestamp: frontmatter ``updated_at``, then
        ``created_at``, then the file's mtime). Pass either value back as
        ``expected_etag`` / ``expected_updated_at`` on ``okf_update``,
        ``okf_move`` or ``okf_delete`` for optimistic concurrency.
        """
        norm_path = normalize_rel_path(rel_path)
        abs_path = self._safe_abs(norm_path)
        if not abs_path.is_file():
            raise OKFNotFoundError(f"Document '{norm_path}' not found in bundle '{self.bundle.name}'.")
        raw = self._read_text_limited(abs_path)
        parsed = parse_document(raw)
        links = [
            {"text": txt, "target": _resolve_md_link(norm_path, raw_t) or raw_t}
            for txt, raw_t in iter_markdown_links(parsed.body)
        ]
        return {
            "bundle": self.bundle.name,
            "path": norm_path,
            "title": _extract_title(parsed.frontmatter, parsed.body, norm_path),
            "frontmatter": parsed.frontmatter,
            "frontmatter_error": parsed.fm_error,
            "body": parsed.body,
            "links": links,
            "etag": document_etag(raw),
            "updated_at": _version_updated_at(parsed.frontmatter, abs_path),
        }

    def read_many(
        self,
        paths: Sequence[str],
        *,
        max_paths: int = READ_MANY_MAX_PATHS,
        max_bytes: int = READ_MANY_MAX_BYTES,
    ) -> Dict[str, Any]:
        """Batch-read several documents in one call (read-only, no side effects).

        Items appear in request order and have exactly the same shape as a
        single ``read()`` result (``bundle``, ``path``, ``title``,
        ``frontmatter``, ``frontmatter_error``, ``body``, ``links``, ``etag``,
        ``updated_at``). Every path goes through the same checks as ``read()``
        (normalization, traversal / bundle escape, reserved names, ``_archive/``
        visibility, file size limit).

        A missing, denied or unreadable path never fails the whole call: it
        produces an ``errors`` entry ``{path, code, message}`` with code
        ``not_found``, ``access_denied`` or ``validation``. Duplicate paths are
        read once (first occurrence wins). Guards: at most ``max_paths``
        (default and hard cap 50) paths are processed — extras are reported as
        errors with code ``limit_exceeded`` — and at most ``max_bytes``
        (default and hard cap 1 MiB) of JSON-serialized items are returned; an
        item that does not fit is skipped with error code ``truncated``. Any cap
        hit sets ``truncated: true``.
        """
        limit_paths = max(1, min(int(max_paths), READ_MANY_MAX_PATHS))
        budget = max(1, min(int(max_bytes), READ_MANY_MAX_BYTES))

        items: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        truncated = False
        used_bytes = 0
        seen: set[str] = set()
        processed = 0

        for raw_path in list(paths or []):
            path_str = str(raw_path)
            try:
                dedupe_key: Optional[str] = normalize_rel_path(path_str).lower()
            except OKFError:
                dedupe_key = None
            if dedupe_key is not None:
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
            if processed >= limit_paths:
                truncated = True
                errors.append(
                    {
                        "path": path_str,
                        "code": "limit_exceeded",
                        "message": f"Skipped: path cap of {limit_paths} exceeded (cap {READ_MANY_MAX_PATHS}).",
                    }
                )
                continue
            processed += 1
            try:
                item = self.read(path_str)
            except OKFError as exc:
                errors.append(
                    {"path": path_str, "code": _read_error_code(exc), "message": str(exc)}
                )
                continue
            size = _json_payload_bytes(item)
            if used_bytes + size > budget:
                truncated = True
                errors.append(
                    {
                        "path": item["path"],
                        "code": "truncated",
                        "message": f"Not included: max_bytes cap ({budget} bytes) reached.",
                    }
                )
                continue
            used_bytes += size
            items.append(item)

        return {
            "bundle": self.bundle.name,
            "count": len(items),
            "items": items,
            "errors": errors,
            "truncated": truncated,
            "limits": {"max_paths": limit_paths, "max_bytes": budget},
        }

    def search_all(
        self,
        query: str,
        *,
        scope: str = "",
        doc_type: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        include_archived: bool = False,
        fuzzy: bool = True,
        status: Optional[str] = None,
        current: bool = False,
        updated_since: Optional[str] = None,
        updated_before: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return every ranked hit for ``query`` (no limit/offset slicing).

        Every hit carries a non-empty ``updated_at``: it is taken from
        frontmatter (``updated_at``, then ``created_at``) and falls back to the
        file's modification time (UTC ISO-8601) when the frontmatter has
        neither, so recency sorting is always deterministic.
        ``updated_at_source`` is ``"frontmatter"`` or ``"mtime"`` accordingly.

        Matching is per query token: exact lowercase substring hits use the
        original field weights (title 8, tags 6, description 4, path 3, body 2).
        A token without any exact hit may still match when ``fuzzy`` is true via
        a lightweight Finnish stem/prefix rule (some word starts with the first
        6 characters of a token of >= 5 chars) or a typo rule (edit distance
        <= 2 to a word, tokens of >= 7 chars); those hits get clearly lower
        weights (title 4, tags 3, description 2, path 1, body 1). Token exactness
        is sticky: a token contributes either its exact or its fuzzy score, never
        both, so exact-only documents keep exactly their old scores and always
        rank above documents that needed a fuzzy hit (see the ``match`` field).

        Lifecycle and recency filters (#50), all opt-in so the default result
        set is unchanged:

        * ``status`` — comma-separated effective statuses (``draft`` /
          ``stable`` / ``deprecated`` / ``archived``). Effective status per OKF
          v0.3 §5.4: an absent or blank ``status`` key means ``stable``; an
          unknown stored value is *not* ``stable``; archived documents (under
          ``_archive/`` or ``status: archived``) are ``archived`` and only
          match ``status="archived"`` with ``include_archived=True``. Invalid
          filter values raise ``OKFError``.
        * ``current=True`` — "current knowledge": only effective ``stable``
          documents (absent or explicit ``stable``); excludes ``draft``,
          ``deprecated``, unknown status values and archived documents. It
          never substitutes a ``superseded_by`` replacement.
        * ``updated_since`` / ``updated_before`` — inclusive ISO-8601 bounds
          compared against the effective ``updated_at`` above (frontmatter
          first, mtime fallback). A date-only value resolves to 00:00:00Z of
          that day; both bounds are inclusive.

        Every hit also carries ``status`` (the raw stored value, ``None`` when
        absent, §11.2) and ``superseded_by`` (raw when present, else ``None``).
        """
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        q = (query or "").strip().lower()
        q_tokens = [tok for tok in q.split() if tok]
        wanted_type = normalize_type(doc_type) if doc_type else None
        wanted_tags = {t.lower() for t in normalize_tags(tags)}
        wanted_status = _parse_search_status_filter(status)
        since_dt = (
            _parse_log_bound(updated_since, end_of_day=False, name="updated_since")
            if updated_since
            else None
        )
        before_dt = (
            _parse_log_bound(updated_before, end_of_day=False, name="updated_before")
            if updated_before
            else None
        )

        hits: List[Dict[str, Any]] = []
        for rel, full in self._iter_docs(include_archived=include_archived):
            if norm_scope and not (rel == norm_scope or rel.startswith(norm_scope + "/")):
                continue
            try:
                parsed = parse_document(self._read_text_limited(full))
            except OKFError:
                continue

            fm = parsed.frontmatter
            title = _extract_title(fm, parsed.body, rel)
            dtype = str(fm.get("type", "note")).strip()
            desc = str(fm.get("description", "")).strip()
            doc_tags_raw = fm.get("tags") if isinstance(fm.get("tags"), list) else []
            doc_tags = [str(t) for t in doc_tags_raw]
            doc_tags_lower = {t.lower() for t in doc_tags}

            if wanted_type and dtype.lower() != wanted_type:
                continue
            if wanted_tags and not wanted_tags.issubset(doc_tags_lower):
                continue
            raw_status = _raw_status_value(fm)
            eff_status = _effective_status(fm, rel)
            if wanted_status is not None and eff_status not in wanted_status:
                continue
            # An archived-status document is only reachable with include_archived
            # when a status filter is in use (live copies with status: archived are
            # an out-of-band anomaly flagged by okf_audit). Without filters the
            # default result set is unchanged.
            if (
                wanted_status is not None
                and eff_status == "archived"
                and not include_archived
            ):
                continue
            if current and eff_status != DEFAULT_STATUS:
                continue

            score = 0
            used_fuzzy = False
            if q_tokens:
                fields = {
                    "title": title.lower(),
                    "tags": " ".join(doc_tags).lower(),
                    "desc": desc.lower(),
                    "rel": rel.lower(),
                    "body": parsed.body.lower(),
                }
                fuzzy_fields: Optional[Dict[str, Dict[str, Sequence[str]]]] = None
                for tok in q_tokens:
                    tok_score = 0
                    for name, text in fields.items():
                        if tok in text:
                            tok_score += EXACT_FIELD_WEIGHTS[name]
                    if tok_score == 0 and fuzzy:
                        if fuzzy_fields is None:
                            fuzzy_fields = {
                                name: _index_words_by_first_char(text)
                                for name, text in fields.items()
                            }
                        for name, words_by_first in fuzzy_fields.items():
                            if _fuzzy_token_match(tok, words_by_first):
                                tok_score += FUZZY_FIELD_WEIGHTS[name]
                        if tok_score > 0:
                            used_fuzzy = True
                    if tok_score == 0:
                        score = 0
                        break
                    score += tok_score
                if score == 0:
                    continue
            else:
                score = 1

            snippet = _make_snippet(parsed.body, q_tokens)
            # Never return an empty updated_at: fall back to the file's mtime so that
            # recency sorting stays deterministic. 'updated_at_source' tells callers
            # whether the value came from frontmatter or from the filesystem.
            updated_at = str(fm.get("updated_at") or fm.get("created_at") or "").strip()
            if updated_at:
                updated_at_source = "frontmatter"
            else:
                updated_at = _iso_from_mtime(full)
                if not updated_at:
                    continue
                updated_at_source = "mtime"
            # Recency bounds (#50) compare against the same effective updated_at
            # that the hit returns (frontmatter first, mtime fallback), inclusive.
            if since_dt is not None or before_dt is not None:
                ts_dt = _parse_iso_dt(updated_at)
                if ts_dt is None:
                    continue
                ts_dt = ts_dt.astimezone(timezone.utc)
                if since_dt is not None and ts_dt < since_dt:
                    continue
                if before_dt is not None and ts_dt > before_dt:
                    continue
            superseded_raw = fm.get("superseded_by")
            superseded_by: Optional[str] = None
            if superseded_raw is not None:
                superseded_by = str(superseded_raw).strip() or None
            hits.append(
                {
                    "bundle": self.bundle.name,
                    "path": rel,
                    "type": dtype,
                    "title": title,
                    "description": desc,
                    "tags": doc_tags,
                    "updated_at": updated_at,
                    "updated_at_source": updated_at_source,
                    "archived": _is_archived_path(rel),
                    "status": raw_status,
                    "superseded_by": superseded_by,
                    "snippet": snippet,
                    "score": score,
                    "match": "fuzzy" if used_fuzzy else "exact",
                }
            )

        hits.sort(key=_search_hit_sort_key, reverse=True)
        return hits

    def search(
        self,
        query: str,
        *,
        scope: str = "",
        doc_type: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        include_archived: bool = False,
        limit: int = 15,
        offset: int = 0,
        fuzzy: bool = True,
        status: Optional[str] = None,
        current: bool = False,
        updated_since: Optional[str] = None,
        updated_before: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Search documents and return one page of ranked hits.

        ``limit`` is clamped to 1..50 (unchanged) and ``offset`` skips that many
        top-ranked hits so results past 50 can be reached. See ``search_all`` for
        the matching rules (``fuzzy`` toggles prefix/edit-distance matching) and
        the lifecycle/recency filters (``status``, ``current``,
        ``updated_since``, ``updated_before``).
        """
        hits = self.search_all(
            query,
            scope=scope,
            doc_type=doc_type,
            tags=tags,
            include_archived=include_archived,
            fuzzy=fuzzy,
            status=status,
            current=current,
            updated_since=updated_since,
            updated_before=updated_before,
        )
        start = max(0, int(offset))
        clamped_limit = max(1, min(int(limit), SEARCH_LIMIT_MAX))
        return hits[start : start + clamped_limit]

    def search_page(
        self,
        query: str,
        *,
        scope: str = "",
        doc_type: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        include_archived: bool = False,
        limit: int = 15,
        offset: int = 0,
        fuzzy: bool = True,
        status: Optional[str] = None,
        current: bool = False,
        updated_since: Optional[str] = None,
        updated_before: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Like ``search`` but returns a page dict with pagination metadata.

        Filters are applied before pagination, so ``total`` / ``has_more``
        reflect the filtered result set.
        """
        hits = self.search_all(
            query,
            scope=scope,
            doc_type=doc_type,
            tags=tags,
            include_archived=include_archived,
            fuzzy=fuzzy,
            status=status,
            current=current,
            updated_since=updated_since,
            updated_before=updated_before,
        )
        return paginate_search_hits(hits, limit=limit, offset=offset)

    def read_log(self, limit: int = 20) -> List[str]:
        """Return log entries newest first, across bullet styles and date headings."""
        return self.read_log_page(limit=limit)["entries"]

    def read_log_page(
        self,
        limit: int = 20,
        *,
        offset: int = 0,
        since: Optional[str] = None,
        until: Optional[str] = None,
        since_seq: Optional[int] = None,
        path_prefix: Optional[str] = None,
        action: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Read ``log.md`` as structured items with filters and offset paging.

        Returns both the raw ``entries`` list (existing shape) and structured
        ``items`` carrying ``{seq, ts, agent, action, path, from_path, to_path,
        reason, fingerprint, raw}``. ``fingerprint`` is ``{size, sha256}`` parsed
        from the additive ``[size=N sha256=<hex>]`` suffix (``None`` on legacy
        lines, #47). Entries are newest first.

        ``since`` / ``until`` are inclusive ISO-8601 bounds compared against the
        entry timestamp (falling back to its ``## YYYY-MM-DD`` heading date; a
        date-only ``until`` covers the whole day). ``since_seq`` keeps entries
        with ``seq > since_seq``; ``path_prefix`` matches ``path``, ``from_path``
        or ``to_path`` (so both sides of a MOVE/RESTORE match); ``action`` is a
        case-insensitive action name (WRITE, OVERWRITE, UPDATE, MOVE, ARCHIVE,
        DELETE, RESTORE, SNAPSHOT, REINDEX, INDEX, LINKS, IMPORT, REVERT_IMPORT,
        BASELINE).

        Paging fields: ``total`` (matched entries), ``count`` (this page),
        ``offset``, ``limit`` (clamped 1..100), ``has_more`` and ``next_offset``.
        ``has_more`` / ``next_offset`` only mean another page exists; they never
        imply data loss.

        ``log_truncated`` / ``resync_required`` are ``False`` normally, including
        when pagination has more pages. They become ``True`` only when an explicit
        ``since_seq`` cursor cannot be served completely because earlier history is
        no longer in the log (retained window starts above seq 1 — the log was
        trimmed — and ``since_seq < min_retained_seq - 1``), or when no sequence
        numbers can be parsed from a non-empty log. The client should then reload
        without ``since_seq``.
        """
        clamped = max(1, min(int(limit), 100))
        off = max(0, int(offset or 0))
        since_dt = _parse_log_bound(since, end_of_day=False, name="since") if since else None
        until_dt = _parse_log_bound(until, end_of_day=True, name="until") if until else None
        seq_after: Optional[int] = None
        if since_seq is not None:
            try:
                seq_after = int(since_seq)
            except (TypeError, ValueError):
                raise OKFError("Invalid 'since_seq': expected an integer.") from None
        action_filter = action.strip().upper() if isinstance(action, str) and action.strip() else None
        path_filter = path_prefix if isinstance(path_prefix, str) and path_prefix.strip() else None

        records: List[Dict[str, Any]] = []
        log_path = self._safe_abs("log.md")
        if log_path.is_file():
            records = _parse_log_records(self._read_text_limited(log_path))

        matched: List[Dict[str, Any]] = []
        for record in records:
            if seq_after is not None and int(record["seq"]) <= seq_after:
                continue
            if action_filter is not None and (record.get("action") or "").upper() != action_filter:
                continue
            if path_filter is not None and not _log_path_matches(record, path_filter):
                continue
            if since_dt is not None or until_dt is not None:
                ts_dt = _parse_iso_dt(record.get("ts"))
                if ts_dt is None:
                    continue
                ts_dt = ts_dt.astimezone(timezone.utc)
                if since_dt is not None and ts_dt < since_dt:
                    continue
                if until_dt is not None and ts_dt > until_dt:
                    continue
            matched.append(record)

        matched.sort(key=lambda r: (_log_ts_sort_key(r.get("ts")), int(r["seq"])), reverse=True)
        total = len(matched)
        page = matched[off: off + clamped]
        items = [_public_log_item(record) for record in page]
        entries = [item["raw"] for item in items]
        has_more = off + len(items) < total
        next_offset = off + len(items) if has_more else None
        # Truncation means trimmed history / an unservable cursor, never "more pages".
        log_truncated = False
        if seq_after is not None and records:
            known_seqs = [int(r["seq"]) for r in records if r.get("seq") is not None]
            if not known_seqs:
                log_truncated = True
            else:
                min_retained_seq = min(known_seqs)
                if min_retained_seq > 1 and seq_after < min_retained_seq - 1:
                    log_truncated = True
        return {
            "items": items,
            "entries": entries,
            "total": total,
            "count": len(entries),
            "limit": clamped,
            "offset": off,
            "has_more": has_more,
            "next_offset": next_offset,
            "log_truncated": log_truncated,
            "resync_required": log_truncated,
        }

    def _stats_gate(self) -> Tuple[Any, ...]:
        """Cheap stat-only gate for out-of-band changes to the bundle tree.

        Walks the tree without reading file contents and returns the root /
        newest directory / newest file mtime plus file count and total bytes.
        A mismatch means "maybe changed" and triggers fingerprint recomputation;
        it is never used as proof that content changed.
        """
        if not self.root.is_dir():
            return (False,)
        try:
            root_mtime = self.root.stat().st_mtime_ns
        except OSError:
            return (False,)
        max_dir_mtime = root_mtime
        max_file_mtime = 0
        file_count = 0
        total_bytes = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            cur = Path(dirpath)
            try:
                dir_mtime = cur.stat().st_mtime_ns
            except OSError:
                continue
            if dir_mtime > max_dir_mtime:
                max_dir_mtime = dir_mtime
            for fname in filenames:
                if fname.startswith("."):
                    continue
                try:
                    st = (cur / fname).stat()
                except OSError:
                    continue
                file_count += 1
                total_bytes += st.st_size
                if st.st_mtime_ns > max_file_mtime:
                    max_file_mtime = st.st_mtime_ns
        return (True, root_mtime, max_dir_mtime, max_file_mtime, file_count, total_bytes)

    def _log_last_updated(self) -> Tuple[Optional[str], bool]:
        """Newest entry timestamp in ``log.md`` and whether the scan was truncated.

        Dates come from the log entries themselves (inline ISO timestamp, or
        the ``## YYYY-MM-DD`` heading at day precision). The scan is bounded by
        ``BUNDLE_STATS_LOG_MAX_BYTES`` bytes; when the log is larger the scan
        stops and reports ``log_truncated=True`` instead of guessing from file
        mtimes.
        """
        log_path = self.root / "log.md"
        if not log_path.is_file():
            return None, False
        budget = max(1, int(BUNDLE_STATS_LOG_MAX_BYTES))
        latest: Optional[str] = None
        latest_dt: Optional[datetime] = None
        current_date = ""
        consumed = 0
        truncated = False
        try:
            with log_path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    consumed += len(line.encode("utf-8", errors="replace"))
                    if consumed > budget:
                        truncated = True
                        break
                    stripped = line.strip()
                    date_heading = re.match(
                        r"^##[ \t]+(\d{4}-\d{2}-\d{2})[ \t]*$", stripped
                    )
                    if date_heading:
                        current_date = date_heading.group(1)
                        continue
                    if re.match(r"^#{1,2}[ \t]", stripped):
                        current_date = ""
                        continue
                    if not stripped.startswith(("- ", "* ", "+ ")):
                        continue
                    ts_match = re.match(
                        r"^[-*+][ \t]+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
                        stripped,
                    )
                    candidate = ""
                    if ts_match:
                        candidate = ts_match.group(1) + "Z"
                    elif current_date:
                        candidate = current_date + "T00:00:00Z"
                    if not candidate:
                        continue
                    dt = _parse_iso_dt(candidate)
                    if dt is None:
                        continue
                    if latest_dt is None or dt > latest_dt:
                        latest_dt = dt
                        latest = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except OSError:
            return None, True
        return latest, truncated

    def bundle_stats(self) -> Dict[str, Any]:
        """Canonical per-bundle stats memo shared by okf_bundles and okf_audit.

        Returns ``document_count`` (live documents - the same ``_iter_docs``
        set okf_audit reports as ``document_count``), ``archived_count``
        (documents under ``_archive/``, the same set okf_audit classifies as
        archived), ``last_updated`` (newest timestamp in the log tail; ``None``
        when the log has no parseable entry - never a file mtime guess) and
        ``log_truncated`` (True when the log scan stopped at its byte budget or
        could not be read).

        Memoization: writers bump the per-bundle generation counter inside the
        bundle lock; a cheap stat-only gate catches out-of-band changes and, on
        a gate miss, documents are compared by their ``(size, content_sha256)``
        fingerprint. When neither the generation nor the gate/fingerprints are
        conclusive the stats are recomputed - stale values are never served.
        """
        key = self.bundle.normalized_root
        stats: Dict[str, Any] = {}
        for _attempt in range(2):
            generation = bundle_generation(self.bundle)
            gate = self._stats_gate()
            with _BUNDLE_STATE_GUARD:
                memo = _BUNDLE_STATS_MEMO.get(key)
                if (
                    memo is not None
                    and memo["generation"] == generation
                    and memo["gate"] == gate
                ):
                    return dict(memo["stats"])

            live_docs = self._iter_docs(include_archived=False)
            fingerprints = {rel: content_fingerprint(full) for rel, full in live_docs}
            archived_docs = self._iter_archived_docs()
            archived_paths = [rel for rel, _full in archived_docs]
            log_path = self.root / "log.md"
            log_fp = content_fingerprint(log_path) if log_path.is_file() else None

            with _BUNDLE_STATE_GUARD:
                memo = _BUNDLE_STATS_MEMO.get(key)
                if (
                    memo is not None
                    and memo["generation"] == generation
                    and memo["fingerprints"] == fingerprints
                    and memo["archived_paths"] == archived_paths
                    and memo["log_fp"] == log_fp
                ):
                    # mtime-only change (git checkout / copy): same content,
                    # same generation -> the memoized stats still hold.
                    memo["gate"] = gate
                    return dict(memo["stats"])

            last_updated, log_truncated = self._log_last_updated()
            stats = {
                "document_count": len(live_docs),
                "archived_count": len(archived_docs),
                "last_updated": last_updated,
                "log_truncated": log_truncated,
            }
            if bundle_generation(self.bundle) != generation:
                # A writer landed while we were scanning; recompute rather
                # than memoize a mix of pre- and post-write state.
                continue
            with _BUNDLE_STATE_GUARD:
                _BUNDLE_STATS_MEMO[key] = {
                    "generation": generation,
                    "gate": gate,
                    "stats": stats,
                    "fingerprints": fingerprints,
                    "archived_paths": archived_paths,
                    "log_fp": log_fp,
                }
            return dict(stats)
        return dict(stats)

    def audit(
        self,
        older_than_days: Optional[int] = None,
        *,
        strict_frontmatter: bool = True,
        baseline_write: bool = True,
        agent_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Audit a bundle for maintenance issues.

        With ``strict_frontmatter=True`` (default) ``frontmatter_issues`` also carries
        warning entries: ``missing_created_at`` / ``missing_updated_at`` for documents
        whose frontmatter lacks the timestamp fields, and ``non_canonical_doc_type``
        when ``type`` is not written in its lowercase canonical form.  Pass
        ``strict_frontmatter=False`` for the legacy (timestamp-blind) report.

        Every ``frontmatter_issues`` entry has the same shape:
        ``{"path", "issue", "severity", "detail"}``.  ``severity`` is ``"error"`` when
        the document cannot be read or its frontmatter is not valid YAML/mapping, and
        ``"warning"`` for lint findings on otherwise readable documents (missing
        required fields, non-canonical type, log.md / subdirectory index layout).
        ``detail`` is a human-readable sentence; ``issue`` strings are stable codes.

        Out-of-band edit detection (#47, additive): ``unlogged_changes`` lists
        ``{"path", "reason"}`` for live documents and ``index.md`` files whose disk
        ``content_fingerprint`` ``(size, content_sha256)`` differs from the newest
        ``[size=N sha256=<hex>]`` fingerprint logged for that path — no mtime
        heuristics.  Reasons: ``hand_edited`` (document edited outside the server),
        ``reserved_file`` (a reserved ``index.md`` edited outside the server) and
        ``never_logged`` (no logged fingerprint for the path).
        ``log.md`` itself is excluded (an entry cannot fingerprint the file it is
        appended to) and so is ``_archive/``.  Without a ``BASELINE`` entry in the
        retained log the comparison is skipped: ``unlogged_audit_skipped: true``
        plus ``unlogged_audit_skipped_reason`` (``baseline_initialized`` /
        ``no_baseline`` / ``no_baseline_in_window`` / ``log_truncated``); with
        ``baseline_write=True`` (rw bundles) the first call writes one ``BASELINE``
        entry per path under the bundle lock (``unlogged_baseline_written``).
        ``log_integrity`` is the structural seq/baseline summary documented on
        ``_log_integrity``.
        """
        docs = self._iter_docs(include_archived=False)
        existing_lower = {rel.lower(): rel for rel, _ in docs}
        # Include index.md and log.md as valid link targets
        if self.root.is_dir():
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != ARCHIVE_DIR]
                for fname in filenames:
                    if fname.lower() in RESERVED_FILENAMES:
                        rel = (Path(dirpath) / fname).relative_to(self.root).as_posix()
                        existing_lower[rel.lower()] = rel

        # Archived documents: used to tell stale post-archive links apart from genuine typos.
        archived_lower: Dict[str, str] = {
            rel.lower(): rel for rel, _full in self._iter_archived_docs()
        }

        def _classify_link(res: str) -> Tuple[str, str]:
            """Return ('active'|'stale'|'broken', archived_path) for a resolved bundle-relative link."""
            low = res.lower()
            if low in existing_lower:
                return "active", res
            if low in archived_lower:
                return "stale", archived_lower[low]
            archived_candidate = f"{ARCHIVE_DIR}/{res}"
            if archived_candidate.lower() in archived_lower:
                return "stale", archived_lower[archived_candidate.lower()]
            return "broken", res

        broken_links: List[Dict[str, str]] = []
        stale_links: List[Dict[str, str]] = []
        incoming: Dict[str, int] = {rel.lower(): 0 for rel, _ in docs}
        frontmatter_issues: List[Dict[str, str]] = []
        title_map: Dict[str, List[str]] = {}
        stale_docs: List[Dict[str, str]] = []
        indexed_targets: set[str] = set()
        index_missing_markers: List[str] = []
        index_stale: List[str] = []
        index_paths: List[str] = []
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=int(older_than_days))
            if older_than_days is not None and older_than_days >= 0
            else None
        )

        # Also count links originating from index.md files (excluding reserved docs themselves)
        if self.root.is_dir():
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != ARCHIVE_DIR]
                for fname in filenames:
                    if fname.lower() != "index.md":
                        continue
                    idx_full = Path(dirpath) / fname
                    idx_rel = idx_full.relative_to(self.root).as_posix()
                    index_paths.append(idx_rel)
                    try:
                        txt = self._read_text_limited(idx_full)
                    except OKFError:
                        continue
                    # OKF v0.3 §8: only the bundle-root index.md may have frontmatter.
                    base = txt
                    if idx_rel != "index.md":
                        base, has_fm = _strip_frontmatter(txt)
                        if has_fm:
                            frontmatter_issues.append(
                                {
                                    "path": idx_rel,
                                    "issue": "subdirectory_index_has_frontmatter",
                                    "severity": "warning",
                                    "detail": (
                                        "Only the bundle-root index.md may have frontmatter "
                                        "(OKF v0.3 §8); subdirectory index.md files must not."
                                    ),
                                }
                            )
                    if (
                        AUTO_START in base
                        and AUTO_END in base
                        and base.index(AUTO_START) < base.index(AUTO_END)
                    ):
                        block_match = _AUTO_BLOCK_RE.search(base)
                        scope = posixpath.dirname(idx_rel)
                        if (
                            block_match is None
                            or block_match.group(0) != self._render_dir_index_block(scope)
                        ):
                            index_stale.append(idx_rel)
                    else:
                        index_missing_markers.append(idx_rel)
                    for _lt, raw_t in iter_markdown_links(base):
                        res = _resolve_md_link(idx_rel, raw_t)
                        if not res:
                            continue
                        indexed_targets.add(res.lower())
                        kind, archived_path = _classify_link(res)
                        if kind == "active":
                            if res.lower() in incoming:
                                incoming[res.lower()] += 1
                        elif kind == "stale":
                            stale_links.append(
                                {"source": idx_rel, "target": res, "archived_path": archived_path}
                            )
                        else:
                            broken_links.append({"source": idx_rel, "target": res})

        # OKF v0.3 §9: log.md has no frontmatter and entries sit under ISO date headings.
        log_path = self.root / "log.md"
        log_records: List[Dict[str, Any]] = []
        log_read_error = False
        if log_path.is_file():
            try:
                log_txt = self._read_text_limited(log_path)
                log_records = _parse_log_records(log_txt)
            except OKFError:
                log_txt = ""
                log_read_error = True
            log_body, log_had_fm = _strip_frontmatter(log_txt)
            if log_had_fm:
                frontmatter_issues.append(
                    {
                        "path": "log.md",
                        "issue": "log_has_frontmatter",
                        "severity": "warning",
                        "detail": "log.md must have no frontmatter (OKF v0.3 §9).",
                    }
                )
            in_date_section = False
            outside_entries = 0
            for line in log_body.splitlines():
                stripped = line.strip()
                heading = re.match(r"^#{1,2}[ \t]+(.*)$", stripped)
                if heading:
                    in_date_section = bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", heading.group(1).strip()))
                    continue
                if stripped.startswith(("- ", "* ", "+ ")) and not in_date_section:
                    outside_entries += 1
            if outside_entries:
                frontmatter_issues.append(
                    {
                        "path": "log.md",
                        "issue": "log_entries_outside_date_heading",
                        "severity": "warning",
                        "detail": (
                            f"{outside_entries} log entr{'y is' if outside_entries == 1 else 'ies are'} "
                            "not under an ISO date (## YYYY-MM-DD) heading."
                        ),
                    }
                )

        for rel, full in docs:
            try:
                parsed = parse_document(self._read_text_limited(full))
            except OKFError as exc:
                frontmatter_issues.append(
                    {
                        "path": rel,
                        "issue": str(exc),
                        "severity": "error",
                        "detail": f"Document could not be read: {exc}",
                    }
                )
                continue

            if parsed.fm_error:
                frontmatter_issues.append(
                    {
                        "path": rel,
                        "issue": parsed.fm_error,
                        "severity": "error",
                        "detail": f"Frontmatter is invalid: {parsed.fm_error}",
                    }
                )
            else:
                missing: List[str] = []
                if not parsed.frontmatter.get("title"):
                    missing.append("title")
                if not parsed.frontmatter.get("type"):
                    missing.append("type")
                if missing:
                    frontmatter_issues.append(
                        {
                            "path": rel,
                            "issue": f"Missing frontmatter field(s): {', '.join(missing)}",
                            "severity": "warning",
                            "detail": (
                                f"Frontmatter is missing required field(s): {', '.join(missing)}."
                            ),
                        }
                    )
                if strict_frontmatter:
                    for field in ("created_at", "updated_at"):
                        if not str(parsed.frontmatter.get(field) or "").strip():
                            frontmatter_issues.append(
                                {
                                    "path": rel,
                                    "issue": f"missing_{field}",
                                    "severity": "warning",
                                    "detail": f"Frontmatter field '{field}' is missing.",
                                }
                            )
                    raw_type = parsed.frontmatter.get("type")
                    if isinstance(raw_type, str) and raw_type.strip():
                        canonical = normalize_type(raw_type)
                        if raw_type.strip() != canonical:
                            frontmatter_issues.append(
                                {
                                    "path": rel,
                                    "issue": "non_canonical_doc_type",
                                    "severity": "warning",
                                    "detail": (
                                        f"Doc type '{raw_type.strip()}' is not canonical; "
                                        f"use '{canonical}'."
                                    ),
                                }
                            )
                # Archive markers must never survive on a live document (#48).
                live_status = parsed.frontmatter.get("status")
                if isinstance(live_status, str) and live_status.strip() == "archived":
                    frontmatter_issues.append(
                        {
                            "path": rel,
                            "issue": "archived_status_on_live_document",
                            "severity": "warning",
                            "detail": (
                                "Live document carries status 'archived'; archived copies "
                                "belong under _archive/ (use okf_delete / okf_restore)."
                            ),
                        }
                    )
                if ARCHIVED_FROM_STATUS_KEY in parsed.frontmatter:
                    frontmatter_issues.append(
                        {
                            "path": rel,
                            "issue": "archived_from_status_on_live_document",
                            "severity": "warning",
                            "detail": (
                                f"Live document carries '{ARCHIVED_FROM_STATUS_KEY}', an "
                                "archive-only marker removed by okf_restore."
                            ),
                        }
                    )

            title = _extract_title(parsed.frontmatter, parsed.body, rel)
            norm_t = slugify(title)
            title_map.setdefault(norm_t, []).append(rel)

            if cutoff is not None:
                ts = _parse_iso_dt(
                    parsed.frontmatter.get("updated_at") or parsed.frontmatter.get("created_at")
                )
                if ts is not None and ts < cutoff:
                    stale_docs.append({"path": rel, "updated_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ")})

            for _lt, raw_t in iter_markdown_links(parsed.body):
                res = _resolve_md_link(rel, raw_t)
                if res is None:
                    continue
                kind, archived_path = _classify_link(res)
                if kind == "active":
                    if res.lower() in incoming:
                        incoming[res.lower()] += 1
                elif kind == "stale":
                    stale_links.append(
                        {"source": rel, "target": res, "archived_path": archived_path}
                    )
                else:
                    broken_links.append({"source": rel, "target": res})

        orphans = [rel for rel, _ in docs if incoming.get(rel.lower(), 0) == 0]
        unindexed_documents = [
            rel for rel, _ in docs if rel.lower() not in indexed_targets
        ]
        duplicates = [
            {"normalized_title": k, "paths": v} for k, v in sorted(title_map.items()) if len(v) > 1
        ]

        empty_dirs: List[str] = []
        if self.root.is_dir():
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != ARCHIVE_DIR]
                cur = Path(dirpath)
                if os.path.normcase(str(cur.resolve())) == os.path.normcase(str(self.root.resolve())):
                    continue
                if not dirnames and not filenames:
                    empty_dirs.append(cur.relative_to(self.root).as_posix())

        # document_count comes from the canonical bundle_stats memo (same
        # _iter_docs set), so okf_audit and okf_bundles can never disagree.
        stats = self.bundle_stats()
        log_truncated = bool(stats.get("log_truncated")) or log_read_error
        with get_bundle_lock(self.bundle):
            log_state = self._audit_log_state(
                docs=docs,
                index_paths=index_paths,
                log_records=log_records,
                log_truncated=log_truncated,
                agent_name=agent_name or "audit",
                baseline_write=baseline_write,
            )
        return {
            "bundle": self.bundle.name,
            "document_count": stats["document_count"],
            "broken_links": broken_links,
            "stale_links_to_archive": stale_links,
            "orphans": orphans,
            "unindexed_documents": unindexed_documents,
            "index_missing_markers": sorted(index_missing_markers),
            "index_stale": sorted(index_stale),
            "frontmatter_issues": frontmatter_issues,
            "duplicate_titles": duplicates,
            "empty_dirs": sorted(empty_dirs),
            "stale_documents": stale_docs,
            "unlogged_changes": log_state["unlogged_changes"],
            "unlogged_audit_skipped": log_state["unlogged_audit_skipped"],
            "unlogged_audit_skipped_reason": log_state["unlogged_audit_skipped_reason"],
            "unlogged_baseline_written": log_state["unlogged_baseline_written"],
            "log_integrity": log_state["log_integrity"],
        }

    def _write_baseline(self, agent_name: str, paths: Sequence[str]) -> int:
        """Write one ``BASELINE`` log entry per path (one locked rewrite, #47).

        The entries record the current ``[size=N sha256=<hex>]`` of every live
        document and ``index.md`` so later out-of-band edits surface as
        ``hand_edited`` / ``reserved_file``.  Seq numbering continues from
        ``max(seq) + 1`` (a baseline never resets the counter); an empty bundle
        gets a single ``(empty bundle)`` entry so the baseline still exists.
        Returns the number of entries written.
        """
        summaries = list(paths) if paths else [EMPTY_BASELINE_SUMMARY]
        self._append_log_entries(
            agent_name,
            "BASELINE",
            summaries,
            fingerprint_paths=[p for p in paths] if paths else [None],
        )
        bump_bundle_generation(self.bundle)
        return len(summaries)

    def _audit_log_state(
        self,
        *,
        docs: Sequence[Tuple[str, Path]],
        index_paths: Sequence[str],
        log_records: Sequence[Dict[str, Any]],
        log_truncated: bool,
        agent_name: str,
        baseline_write: bool,
    ) -> Dict[str, Any]:
        """Compute ``log_integrity`` and ``unlogged_changes`` for ``audit`` (#47).

        Called with the bundle lock held.  ``unlogged_changes`` compares each
        live document's and ``index.md``'s disk ``content_fingerprint`` to the
        newest logged ``[size=N sha256=<hex>]`` fingerprint for that path (max
        ``seq`` wins).  No baseline in the retained log (or a truncated log)
        yields ``unlogged_changes: []`` with ``unlogged_audit_skipped: true``
        and a reason; with ``baseline_write`` the first run writes the baseline
        and reports ``baseline_initialized`` (or ``no_baseline_in_window`` when
        the retained window already starts above seq 1, i.e. an older baseline
        was rotated away).  ``log.md`` and ``_archive/`` are excluded by design.
        """
        integrity = _log_integrity(log_records, log_truncated=log_truncated)
        candidates = sorted(
            {str(rel) for rel, _full in docs} | {str(rel) for rel in index_paths},
            key=lambda rel: (rel.lower(), rel),
        )
        changes: List[Dict[str, str]] = []
        skipped = False
        reason: Optional[str] = None
        baseline_written = 0
        if log_truncated:
            skipped, reason = True, "log_truncated"
        elif not integrity["baseline_present"]:
            window_trimmed = int(integrity["window_min_seq"]) > 1
            skipped = True
            if baseline_write:
                baseline_written = self._write_baseline(agent_name, candidates)
                reason = "no_baseline_in_window" if window_trimmed else "baseline_initialized"
                try:
                    log_records = _parse_log_records(
                        self._read_text_limited(self._safe_abs("log.md"))
                    )
                    integrity = _log_integrity(log_records, log_truncated=log_truncated)
                except OKFError:
                    pass
            else:
                reason = "no_baseline_in_window" if window_trimmed else "no_baseline"
        else:
            newest: Dict[str, Tuple[int, Dict[str, Any]]] = {}
            for record in log_records:
                fingerprint = record.get("fingerprint")
                rel = record.get("path")
                if not fingerprint or not rel:
                    continue
                key = str(rel).lower()
                seq_num = int(record.get("seq") or 0)
                current = newest.get(key)
                if current is None or seq_num > current[0]:
                    newest[key] = (seq_num, fingerprint)
            window_trimmed = int(integrity["window_min_seq"]) > 1
            for rel in candidates:
                try:
                    abs_path = self._safe_abs(rel)
                except OKFError:
                    continue
                if not abs_path.is_file():
                    continue
                disk = content_fingerprint(abs_path)
                if disk[0] < 0:
                    continue
                hit = newest.get(rel.lower())
                if hit is None:
                    if window_trimmed:
                        # The retained window may have rotated this path's
                        # newest fingerprint away: do not guess.
                        continue
                    changes.append({"path": rel, "reason": "never_logged"})
                    continue
                if _content_fingerprint_matches(disk, hit[1]):
                    continue
                reserved = posixpath.basename(rel).lower() in RESERVED_FILENAMES
                changes.append(
                    {"path": rel, "reason": "reserved_file" if reserved else "hand_edited"}
                )
        return {
            "unlogged_changes": changes,
            "unlogged_audit_skipped": skipped,
            "unlogged_audit_skipped_reason": reason,
            "unlogged_baseline_written": baseline_written,
            "log_integrity": integrity,
        }

    # --- Public Write & Maintenance Operations ---

    def write(
        self,
        agent_name: str,
        *,
        title: str,
        content: str,
        doc_type: str = "note",
        scope: str = "",
        description: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        links: Optional[Sequence[str]] = None,
        resource: Optional[str] = None,
        slug: Optional[str] = None,
        overwrite: bool = False,
        dry_run: bool = False,
        status: Optional[str] = None,
        verified: Optional[Any] = None,
        stale_after: Optional[str] = None,
        superseded_by: Optional[str] = None,
        verify: bool = False,
    ) -> Dict[str, Any]:
        """Create (or overwrite) a document; updates the index.md chain and log.md.

        Lifecycle/provenance frontmatter (#48, OKF v0.3 §5): optional ``status``
        (``draft`` | ``stable`` | ``deprecated``), ``verified`` (one ``{by, at}``
        event or a list of them), ``stale_after`` (RFC 3339 timestamp or date),
        ``superseded_by`` (single path) and ``verify=True`` (appends a
        verification event from the caller identity + server clock). ``generated``
        is always set from the caller identity (``process:<agent>``) and the
        server clock. ``archived`` is rejected as a status value.

        With ``dry_run=True`` nothing is written (no file, index, or log change):
        validation (``exists`` / size / reserved paths) runs exactly as in a real
        call and the response carries the would-be ``path`` / ``action`` /
        ``etag`` / ``updated_at`` / ``index_updated`` with ``dry_run: true``.
        """
        clean_title = (title or "").strip()
        if not clean_title:
            raise OKFError("Title must not be empty.")
        if not isinstance(verify, bool):
            raise OKFError("Invalid verify: expected a boolean.")
        norm_status = _validate_status_input(status) if status is not None else ""
        norm_stale_after = _validate_stale_after_input(stale_after)
        norm_superseded_by = _validate_superseded_by_input(superseded_by)
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        if _is_archived_path(norm_scope):
            raise OKFSecurityError("Cannot write directly into _archive/.")

        file_stem = slugify(slug if slug else clean_title)
        filename = f"{file_stem}.md"
        if filename.lower() in RESERVED_NAMES:
            filename = f"{file_stem}-note.md"
        rel_path = filename if not norm_scope else f"{norm_scope}/{filename}"

        lock = get_bundle_lock(self.bundle)
        with lock:
            if not dry_run:
                self.root.mkdir(parents=True, exist_ok=True)
            abs_path = self._safe_abs(rel_path)
            existing = _resolve_existing_ci_collision(abs_path.parent, filename)
            if existing is not None and not overwrite:
                existing_rel = existing.relative_to(self.root).as_posix()
                raise OKFConflictError(
                    f"Document already exists at '{existing_rel}'. Use okf_update to modify it, pass overwrite=True, or specify a different slug."
                )

            now = _utc_now_iso()
            created_at = now
            if existing is not None and existing.is_file():
                old_parsed = parse_document(self._read_text_limited(existing))
                if old_parsed.frontmatter.get("created_at"):
                    created_at = str(old_parsed.frontmatter["created_at"])

            fm: Dict[str, Any] = {
                "type": normalize_type(doc_type),
                "title": clean_title,
            }
            if description:
                fm["description"] = description.strip()
            norm_tags = normalize_tags(tags)
            if norm_tags:
                fm["tags"] = norm_tags
            if resource:
                fm["resource"] = resource.strip()
            actor = _actor_from_agent(agent_name)
            verified_events = _normalize_verified_input(verified, default_at=now)
            if verify:
                verified_events.append({"by": actor, "at": now})
            server_fields: Dict[str, Any] = {
                "generated": {"by": actor, "at": now},
                "created_at": created_at,
                "updated_at": now,
            }
            if norm_status:
                server_fields["status"] = norm_status
            if verified_events:
                server_fields["verified"] = verified_events
            if norm_stale_after:
                server_fields["stale_after"] = norm_stale_after
            if norm_superseded_by:
                server_fields["superseded_by"] = norm_superseded_by
            fm.update(_server_owned_frontmatter(**server_fields))

            body = (content or "").replace("\r\n", "\n").replace("\r", "\n")
            if not body.lstrip().startswith("# "):
                body = f"# {clean_title}\n\n{body.lstrip()}"
            if links is not None:
                link_entries = self._build_link_entries(rel_path, links)
                body = _upsert_related_section(body, link_entries)

            rendered = dump_document(fm, body)
            self._check_write_size(rendered)
            action = "OVERWRITE" if existing is not None else "WRITE"
            if dry_run:
                overlay = _DryRunOverlay()
                overlay.add(rel_path, _index_row_meta(fm, body, rel_path))
                idx_result = self._predict_scope_chain_indexes(norm_scope, overlay)
            else:
                bump_bundle_generation(self.bundle)
                _atomic_write_text(abs_path, rendered)
                idx_result = self._update_scope_chain_indexes(norm_scope)
                self._append_operation_log(
                    agent_name,
                    action,
                    f"{rel_path} — {clean_title}",
                    fingerprint_path=rel_path,
                    index_changes=idx_result["index_files"],
                )

            return {
                "bundle": self.bundle.name,
                "dry_run": bool(dry_run),
                "path": rel_path,
                "action": action.lower(),
                "title": clean_title,
                "type": fm["type"],
                "etag": document_etag(rendered),
                "updated_at": now,
                "frontmatter": fm,
                **self._index_result_fields(
                    idx_result["index_updated"], idx_result["manual_indexes"]
                ),
            }

    def update(
        self,
        agent_name: str,
        *,
        rel_path: str,
        content: Optional[str] = None,
        mode: str = "replace",
        title: Optional[str] = None,
        description: Optional[str] = None,
        doc_type: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        links: Optional[Sequence[str]] = None,
        resource: Optional[str] = None,
        expected_etag: Optional[str] = None,
        expected_updated_at: Optional[str] = None,
        dry_run: bool = False,
        status: Optional[str] = None,
        verified: Optional[Any] = None,
        stale_after: Optional[str] = None,
        superseded_by: Optional[str] = None,
        verify: bool = False,
    ) -> Dict[str, Any]:
        """Update an existing document.

        Lifecycle/provenance frontmatter (#48, OKF v0.3 §5): ``status``
        (``draft`` | ``stable`` | ``deprecated``; ``""`` removes the key),
        ``verified`` (replaces the event list; one ``{by, at}`` mapping or a
        list), ``verify=True`` (appends an event from caller identity + server
        clock), ``stale_after`` (RFC 3339 timestamp or date; ``""`` clears) and
        ``superseded_by`` (single path; ``""`` clears). ``None`` leaves a field
        untouched. ``generated.at`` / ``generated.by`` are refreshed only when
        the body content meaningfully changed (whitespace-normalized compare);
        whitespace/format-only edits keep ``generated`` untouched.

        ``expected_etag`` / ``expected_updated_at`` (both optional, from a
        prior ``read()``) enable optimistic concurrency: if the stored document
        changed since then, ``OKFStaleVersionError`` is raised and nothing is
        written. Omitting them keeps the historical last-write-wins behaviour.
        The response carries the document's new ``etag`` / ``updated_at``.

        With ``dry_run=True`` nothing is written (no file, index, or log change):
        validation (``not_found`` / ``stale_version`` / reserved paths / size)
        runs exactly as in a real call and the response carries the would-be
        ``etag`` / ``updated_at`` / ``index_updated`` with ``dry_run: true``.
        """
        if mode not in ("replace", "append"):
            raise OKFError("Invalid mode: expected 'replace' or 'append'.")
        if not isinstance(verify, bool):
            raise OKFError("Invalid verify: expected a boolean.")
        status_given = status is not None
        norm_status = _validate_status_input(status) if status_given else ""
        stale_after_given = stale_after is not None
        norm_stale_after = _validate_stale_after_input(stale_after) if stale_after_given else ""
        superseded_by_given = superseded_by is not None
        norm_superseded_by = (
            _validate_superseded_by_input(superseded_by) if superseded_by_given else ""
        )
        verified_given = verified is not None
        norm_path = normalize_rel_path(rel_path)
        if _is_reserved_doc_path(norm_path):
            raise OKFSecurityError(f"Reserved path cannot be modified via okf_update: '{norm_path}'.")

        lock = get_bundle_lock(self.bundle)
        with lock:
            abs_path = self._safe_abs(norm_path)
            if not abs_path.is_file():
                raise OKFNotFoundError(f"Document '{norm_path}' not found in bundle '{self.bundle.name}'.")

            raw = self._read_text_limited(abs_path)
            self._check_expected_version(
                norm_path,
                abs_path,
                raw,
                expected_etag=expected_etag,
                expected_updated_at=expected_updated_at,
            )
            parsed = parse_document(raw)
            if parsed.fm_error:
                raise OKFError(f"Cannot update '{norm_path}': {parsed.fm_error}")

            fm = dict(parsed.frontmatter)
            new_title = title.strip() if title is not None else _extract_title(fm, parsed.body, norm_path)
            if title is not None:
                fm["title"] = new_title
            elif "title" not in fm:
                fm["title"] = new_title
            if doc_type is not None:
                fm["type"] = normalize_type(doc_type)
            elif "type" not in fm:
                fm["type"] = "note"
            if description is not None:
                if description.strip():
                    fm["description"] = description.strip()
                else:
                    fm.pop("description", None)
            if tags is not None:
                norm_tags = normalize_tags(tags)
                if norm_tags:
                    fm["tags"] = norm_tags
                else:
                    fm.pop("tags", None)
            if resource is not None:
                if resource.strip():
                    fm["resource"] = resource.strip()
                else:
                    fm.pop("resource", None)

            now = _utc_now_iso()
            actor = _actor_from_agent(agent_name)
            if status_given:
                if norm_status:
                    fm["status"] = norm_status
                else:
                    fm.pop("status", None)
            if verified_given or verify:
                events = (
                    _normalize_verified_input(verified, default_at=now)
                    if verified_given
                    else _existing_verified_events(fm.get("verified"))
                )
                if verify:
                    events.append({"by": actor, "at": now})
                if events:
                    fm["verified"] = events
                else:
                    fm.pop("verified", None)
            if stale_after_given:
                if norm_stale_after:
                    fm["stale_after"] = norm_stale_after
                else:
                    fm.pop("stale_after", None)
            if superseded_by_given:
                if norm_superseded_by:
                    fm["superseded_by"] = norm_superseded_by
                else:
                    fm.pop("superseded_by", None)

            body = parsed.body.replace("\r\n", "\n").replace("\r", "\n")
            if content is not None:
                new_chunk = content.replace("\r\n", "\n").replace("\r", "\n")
                if mode == "replace":
                    body = new_chunk
                    if not body.lstrip().startswith("# "):
                        body = f"# {new_title}\n\n{body.lstrip()}"
                else:
                    # Insert appended content before ## Related if one exists.
                    rel_re = re.compile(r"(?ms)^## Related[ \t]*\n.*?(?=^## |\Z)")
                    rel_match = rel_re.search(body)
                    if rel_match:
                        before = body[: rel_match.start()].rstrip()
                        after = body[rel_match.start():]
                        body = f"{before}\n\n{new_chunk.strip()}\n\n{after}"
                    else:
                        body = f"{body.rstrip()}\n\n{new_chunk.strip()}\n"

            if links is not None:
                link_entries = self._build_link_entries(norm_path, links)
                body = _upsert_related_section(body, link_entries)

            # §5.2: generated.at (and generated.by) move only on a meaningful
            # content change; whitespace/format-only edits keep them untouched.
            meaningful_body_change = _normalized_body_for_change(
                parsed.body
            ) != _normalized_body_for_change(body)
            server_fields: Dict[str, Any] = {"updated_at": now}
            if not str(fm.get("created_at") or "").strip():
                # Backfilled created_at for legacy documents: prefer the file's mtime
                # over the call time so old documents do not look freshly created.
                server_fields["created_at"] = _iso_from_mtime(abs_path) or now
            if meaningful_body_change:
                server_fields["generated"] = {"by": actor, "at": now}
            fm.update(_server_owned_frontmatter(**server_fields))

            rendered = dump_document(fm, body)
            self._check_write_size(rendered)
            scope_rel = posixpath.dirname(norm_path)

            # No-op guard (#49): a replace whose effective content (frontmatter
            # without server timestamps + body) equals the current document is a
            # true no-op: no snapshot, no log line, no updated_at bump, changed=false.
            _ignored_keys = ("updated_at", "created_at", "generated")

            def _effective_body(text: str) -> str:
                clean = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
                if clean and not clean.endswith("\n"):
                    clean += "\n"
                return clean

            current_effective = (
                {k: v for k, v in parsed.frontmatter.items() if k not in _ignored_keys},
                _effective_body(parsed.body),
            )
            new_effective = (
                {k: v for k, v in fm.items() if k not in _ignored_keys},
                _effective_body(body),
            )
            if current_effective == new_effective:
                current_version = self._document_version(abs_path, raw)
                return {
                    "bundle": self.bundle.name,
                    "dry_run": bool(dry_run),
                    "path": norm_path,
                    "title": new_title,
                    "mode": mode,
                    "changed": False,
                    "snapshot": None,
                    "etag": current_version["etag"],
                    "updated_at": current_version["updated_at"],
                    "frontmatter": parsed.frontmatter,
                    **self._index_result_fields(False, []),
                }

            snapshot_reason = "update-replace" if mode == "replace" else "update-append"
            snapshot: Optional[Dict[str, Any]] = None
            if dry_run:
                snapshot = self._plan_revision_snapshot(
                    agent_name, norm_path, raw, reason=snapshot_reason, ts=now
                )
                overlay = _DryRunOverlay()
                overlay.add(norm_path, _index_row_meta(fm, body, norm_path))
                idx_result = self._predict_scope_chain_indexes(scope_rel, overlay)
            else:
                bump_bundle_generation(self.bundle)
                snapshot = self._create_revision_snapshot(
                    agent_name, norm_path, raw, reason=snapshot_reason, ts=now
                )
                _atomic_write_text(abs_path, rendered)
                idx_result = self._update_scope_chain_indexes(scope_rel)
                self._append_operation_log(
                    agent_name,
                    "UPDATE",
                    f"{norm_path} ({mode})",
                    fingerprint_path=norm_path,
                    index_changes=idx_result["index_files"],
                )

            return {
                "bundle": self.bundle.name,
                "dry_run": bool(dry_run),
                "path": norm_path,
                "title": new_title,
                "mode": mode,
                "changed": True,
                "snapshot": snapshot,
                "etag": document_etag(rendered),
                "updated_at": now,
                "frontmatter": fm,
                **self._index_result_fields(
                    idx_result["index_updated"], idx_result["manual_indexes"]
                ),
            }

    def move(
        self,
        agent_name: str,
        *,
        from_path: str,
        to_path: str,
        prune_empty: bool = True,
        expected_etag: Optional[str] = None,
        expected_updated_at: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Move or rename a document inside the bundle.

        Optional ``expected_etag`` / ``expected_updated_at`` (from a prior
        ``read()`` of the source document) guard against moving a document
        that changed since it was read: a mismatch raises
        ``OKFStaleVersionError`` before any file, link, index, or log change.
        The response carries the moved document's new ``etag`` / ``updated_at``.

        With ``dry_run=True`` nothing is written (no file move, link rewrite,
        index, log, or directory pruning): validation runs exactly as in a real
        call and the response carries the would-be ``outgoing_links_rewritten``,
        ``incoming_files_updated``, ``pruned_dirs``, ``etag`` / ``updated_at``
        and ``index_updated`` with ``dry_run: true``.
        """
        src_rel = normalize_rel_path(from_path)
        dst_rel = normalize_rel_path(to_path, expect_md=True)
        if _is_reserved_doc_path(src_rel):
            raise OKFSecurityError(f"Reserved path cannot be moved: '{src_rel}'.")
        if _is_reserved_doc_path(dst_rel):
            raise OKFSecurityError(f"Cannot move document to reserved path: '{dst_rel}'.")

        lock = get_bundle_lock(self.bundle)
        with lock:
            src_abs = self._safe_abs(src_rel)
            dst_abs = self._safe_abs(dst_rel)
            if not src_abs.is_file():
                raise OKFNotFoundError(f"Document '{src_rel}' not found in bundle '{self.bundle.name}'.")
            if src_rel.lower() == dst_rel.lower():
                raise OKFError("Source and destination paths are identical.")

            collision = _resolve_existing_ci_collision(dst_abs.parent, dst_abs.name)
            if collision is not None:
                raise OKFConflictError(
                    f"Destination already exists: '{collision.relative_to(self.root).as_posix()}'."
                )

            # Precompute ALL file rewrites in memory before mutating disk.
            src_text = self._read_text_limited(src_abs)
            self._check_expected_version(
                src_rel,
                src_abs,
                src_text,
                expected_etag=expected_etag,
                expected_updated_at=expected_updated_at,
            )
            new_src_text, out_rewrites = rewrite_markdown_links(
                src_text, src_rel, dst_rel, {src_rel: dst_rel}
            )
            parsed = parse_document(new_src_text)
            moved_fm = parsed.frontmatter
            moved_updated_at = _version_updated_at(parsed.frontmatter, src_abs)
            if not parsed.fm_error:
                fm = dict(parsed.frontmatter)
                moved_updated_at = _utc_now_iso()
                fm.update(_server_owned_frontmatter(updated_at=moved_updated_at))
                new_src_text = dump_document(fm, parsed.body)
                moved_fm = fm
            moved_etag = document_etag(new_src_text)
            self._check_write_size(new_src_text)

            pending_updates: List[Tuple[Path, str, str]] = []
            for other_rel, other_abs in self._iter_docs(include_archived=False):
                if other_rel.lower() == src_rel.lower():
                    continue
                other_text = self._read_text_limited(other_abs)
                updated, cnt = rewrite_markdown_links(
                    other_text, other_rel, other_rel, {src_rel: dst_rel}
                )
                if cnt > 0:
                    self._check_write_size(updated)
                    pending_updates.append((other_abs, other_rel, updated))

            updated_files = [rel_str for _path_obj, rel_str, _text_val in pending_updates]
            index_updated = False
            manual_indexes: List[str] = []
            pruned_dirs: List[str] = []
            old_scope = posixpath.dirname(src_rel)

            if dry_run:
                overlay = _DryRunOverlay()
                overlay.add(dst_rel, _index_row_meta(moved_fm, parsed.body, dst_rel))
                overlay.remove(src_rel)
                if prune_empty:
                    pruned_dirs = self._predict_pruned_dirs(src_abs.parent, overlay)
                    for pruned_rel in pruned_dirs:
                        overlay.remove(pruned_rel)
                for sc in (old_scope, posixpath.dirname(dst_rel)):
                    idx_result = self._predict_scope_chain_indexes(sc, overlay)
                    index_updated = index_updated or idx_result["index_updated"]
                    manual_indexes.extend(idx_result["manual_indexes"])
            else:
                # Commit writes atomically.
                bump_bundle_generation(self.bundle)
                _atomic_write_text(dst_abs, new_src_text)
                src_abs.unlink()
                for path_obj, rel_str, text_val in pending_updates:
                    _atomic_write_text(path_obj, text_val)

                index_files: List[Tuple[str, str]] = []
                if prune_empty:
                    idx_result = self._update_scope_chain_indexes(old_scope)
                    index_updated = index_updated or idx_result["index_updated"]
                    manual_indexes.extend(idx_result["manual_indexes"])
                    index_files.extend(idx_result["index_files"])
                    pruned_dirs = self._prune_empty_dirs(src_abs.parent)

                for sc in (old_scope, posixpath.dirname(dst_rel)):
                    idx_result = self._update_scope_chain_indexes(sc)
                    index_updated = index_updated or idx_result["index_updated"]
                    manual_indexes.extend(idx_result["manual_indexes"])
                    index_files.extend(idx_result["index_files"])
                self._append_operation_log(
                    agent_name,
                    "MOVE",
                    f"{src_rel} -> {dst_rel}",
                    fingerprint_path=dst_rel,
                    index_changes=_dedupe_index_changes(index_files),
                    link_paths=updated_files,
                )

            return {
                "bundle": self.bundle.name,
                "dry_run": bool(dry_run),
                "from_path": src_rel,
                "to_path": dst_rel,
                "outgoing_links_rewritten": out_rewrites,
                "incoming_files_updated": updated_files,
                "pruned_dirs": pruned_dirs,
                "etag": moved_etag,
                "updated_at": moved_updated_at,
                **self._index_result_fields(index_updated, manual_indexes),
            }

    def delete(
        self,
        agent_name: str,
        *,
        rel_path: str,
        mode: str = "archive",
        reason: Optional[str] = None,
        replace_links_with: Optional[str] = None,
        rewrite_incoming: bool = True,
        prune_empty: bool = True,
        expected_etag: Optional[str] = None,
        expected_updated_at: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Archive (default) or permanently delete a document.

        Incoming relative Markdown links from live documents are always detected and reported
        in ``incoming_links``. With ``mode="archive"`` and ``rewrite_incoming=True`` (the
        default) those links are rewritten to point at the archived copy under ``_archive/``,
        which keeps ``okf_audit`` free of broken links (the links show up as
        ``stale_links_to_archive`` instead). ``replace_links_with`` takes precedence and
        redirects incoming links to that live document instead; links are also reported in
        ``incoming_files_updated`` when they were actually rewritten. With
        ``rewrite_incoming=False`` nothing is rewritten, only reported.

        Optional ``expected_etag`` / ``expected_updated_at`` (from a prior
        ``read()``) guard against deleting/archiving a document that changed
        since it was read: a mismatch raises ``OKFStaleVersionError`` before
        any file, link, index, or log change.

        With ``dry_run=True`` nothing is written (the document, link sources,
        ``index.md``, ``log.md`` and ``_archive/`` stay byte-identical): the
        response reports the would-be ``archived_to``, ``incoming_links``,
        ``incoming_files_updated``, ``pruned_dirs`` and ``index_updated`` with
        ``dry_run: true``, and validation runs exactly as in a real call.
        """
        if mode not in ("archive", "delete"):
            raise OKFError("Invalid mode: expected 'archive' or 'delete'.")
        norm_path = normalize_rel_path(rel_path)
        if _is_reserved_doc_path(norm_path):
            raise OKFSecurityError(f"Reserved path cannot be deleted/archived: '{norm_path}'.")

        redirect_rel: Optional[str] = None
        if replace_links_with:
            redirect_rel = normalize_rel_path(replace_links_with, expect_md=True)

        lock = get_bundle_lock(self.bundle)
        with lock:
            abs_path = self._safe_abs(norm_path)
            if not abs_path.is_file():
                raise OKFNotFoundError(f"Document '{norm_path}' not found in bundle '{self.bundle.name}'.")

            raw = self._read_text_limited(abs_path)
            self._check_expected_version(
                norm_path,
                abs_path,
                raw,
                expected_etag=expected_etag,
                expected_updated_at=expected_updated_at,
            )

            if redirect_rel is not None:
                if redirect_rel.lower() == norm_path.lower():
                    raise OKFError("replace_links_with cannot point to the document being removed.")
                redirect_abs = self._safe_abs(redirect_rel)
                if not redirect_abs.is_file():
                    raise OKFNotFoundError(
                        f"replace_links_with target '{redirect_rel}' does not exist."
                    )

            archive_rel: Optional[str] = None
            archive_abs: Optional[Path] = None
            if mode == "archive":
                archive_rel = f"{ARCHIVE_DIR}/{norm_path}"
                archive_abs = self._safe_abs(archive_rel)
                if archive_abs.exists():
                    ts_suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    stem, ext = posixpath.splitext(norm_path)
                    archive_rel = f"{ARCHIVE_DIR}/{stem}-{ts_suffix}{ext}"
                    archive_abs = self._safe_abs(archive_rel)

            # Effective target for incoming link rewrites: an explicit redirect wins, otherwise
            # archive mode points live links at the archived copy (unless rewrite_incoming=False).
            rewrite_target: Optional[str] = redirect_rel
            if rewrite_target is None and mode == "archive" and rewrite_incoming:
                rewrite_target = archive_rel

            # Precompute ALL link detection/rewrites in memory before mutating disk.
            incoming_links: List[str] = []
            pending_updates: List[Tuple[Path, str, str]] = []
            for other_rel, other_abs in self._iter_docs(include_archived=False):
                if other_rel.lower() == norm_path.lower():
                    continue
                other_text = self._read_text_limited(other_abs)
                links_target = any(
                    (_resolve_md_link(other_rel, raw_t) or "").lower() == norm_path.lower()
                    for _lt, raw_t in iter_markdown_links(other_text)
                )
                if links_target:
                    incoming_links.append(other_rel)
                if rewrite_target is not None:
                    updated, cnt = rewrite_markdown_links(
                        other_text, other_rel, other_rel, {norm_path: rewrite_target}
                    )
                    if cnt > 0:
                        self._check_write_size(updated)
                        pending_updates.append((other_abs, other_rel, updated))

            updated_files = [rel_str for _path_obj, rel_str, _text_val in pending_updates]
            archived_to: Optional[str] = None
            snapshot_meta: Optional[Dict[str, Any]] = None
            if mode == "archive":
                parsed = parse_document(raw)
                if not parsed.fm_error:
                    fm = dict(parsed.frontmatter)
                    now = _utc_now_iso()
                    prior_status = fm.get("status")
                    fm.pop(ARCHIVED_FROM_STATUS_KEY, None)
                    archive_fields: Dict[str, Any] = {
                        "status": "archived",
                        "archived_at": now,
                        "updated_at": now,
                    }
                    # Remember a status only when one was actually set (#48); an
                    # unset status is implicit stable and stays unset on restore.
                    if isinstance(prior_status, str):
                        prior_text = prior_status.strip()
                        if prior_text and prior_text != "archived":
                            archive_fields[ARCHIVED_FROM_STATUS_KEY] = prior_text
                    if reason:
                        archive_fields["archived_reason"] = reason.strip()
                    if redirect_rel:
                        archive_fields["replaced_by"] = redirect_rel
                    # Backfill a missing created_at from the file's mtime (not the archive
                    # call time). updated_at is always the archive timestamp set above (#9).
                    mtime_iso = _iso_from_mtime(abs_path)
                    if mtime_iso and not str(fm.get("created_at") or "").strip():
                        archive_fields["created_at"] = mtime_iso
                    fm.update(_server_owned_frontmatter(**archive_fields))
                    archived_text = dump_document(fm, parsed.body)
                else:
                    archived_text = raw
                assert archive_abs is not None and archive_rel is not None
                archived_to = archive_rel
                if not dry_run:
                    _atomic_write_text(archive_abs, archived_text)
                    abs_path.unlink()
            elif not dry_run:
                # Permanent delete destroys the document: snapshot it first (#49).
                snapshot_meta = self._create_revision_snapshot(
                    agent_name, norm_path, raw, reason="delete-permanent"
                )
                abs_path.unlink()

            index_updated = False
            manual_indexes: List[str] = []
            pruned_dirs: List[str] = []
            old_scope = posixpath.dirname(norm_path)
            if dry_run:
                if mode == "delete":
                    snapshot_meta = self._plan_revision_snapshot(
                        agent_name, norm_path, raw, reason="delete-permanent", ts=_utc_now_iso()
                    )
                overlay = _DryRunOverlay()
                overlay.remove(norm_path)
                if prune_empty:
                    pruned_dirs = self._predict_pruned_dirs(abs_path.parent, overlay)
                    for pruned_rel in pruned_dirs:
                        overlay.remove(pruned_rel)
                idx_result = self._predict_scope_chain_indexes(old_scope, overlay)
                index_updated = bool(idx_result["index_updated"])
                manual_indexes = list(idx_result["manual_indexes"])
            else:
                bump_bundle_generation(self.bundle)
                for path_obj, rel_str, text_val in pending_updates:
                    _atomic_write_text(path_obj, text_val)
                index_files: List[Tuple[str, str]] = []
                if prune_empty:
                    idx_result = self._update_scope_chain_indexes(old_scope)
                    index_updated = index_updated or idx_result["index_updated"]
                    manual_indexes.extend(idx_result["manual_indexes"])
                    index_files.extend(idx_result["index_files"])
                    pruned_dirs = self._prune_empty_dirs(abs_path.parent)

                idx_result = self._update_scope_chain_indexes(old_scope)
                index_updated = index_updated or idx_result["index_updated"]
                manual_indexes.extend(idx_result["manual_indexes"])
                index_files.extend(idx_result["index_files"])
                action = "ARCHIVE" if mode == "archive" else "DELETE"
                detail = norm_path
                if archived_to:
                    detail += f" -> {archived_to}"
                if reason:
                    detail += f" — {reason.strip()}"
                self._append_operation_log(
                    agent_name,
                    action,
                    detail,
                    # The live path is gone after ARCHIVE/DELETE, so the entry
                    # carries no fingerprint for it (#47: a fingerprint always
                    # describes the file at the entry's `path`).
                    fingerprint_path=None,
                    index_changes=_dedupe_index_changes(index_files),
                    link_paths=updated_files,
                )

            return {
                "bundle": self.bundle.name,
                "dry_run": bool(dry_run),
                "path": norm_path,
                "mode": mode,
                "archived_to": archived_to,
                "snapshot": snapshot_meta,
                "rewrite_incoming": bool(rewrite_incoming),
                "links_redirected_to": redirect_rel,
                "incoming_rewrite_target": rewrite_target,
                "incoming_links": incoming_links,
                "incoming_files_updated": updated_files,
                "pruned_dirs": pruned_dirs,
                **self._index_result_fields(index_updated, manual_indexes),
            }

    def restore(
        self,
        agent_name: str,
        *,
        path: str,
        to_path: Optional[str] = None,
        overwrite: bool = False,
        rewrite_incoming: bool = True,
        expected_etag: Optional[str] = None,
        expected_updated_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Restore an archived document from ``_archive/`` back into the live bundle.

        ``path`` must be a Markdown document under ``_archive/``.  By default the
        document returns to its original bundle-relative path (the archive path
        without the ``_archive/`` prefix); pass ``to_path`` to restore it to another
        live path.  If the destination already exists (case-insensitive) this raises
        ``OKFConflictError`` unless ``overwrite=True``; nothing is written on a
        conflict.  Frontmatter archive markers (the shared
        ``ARCHIVE_MARKER_FIELDS``: ``status``, ``archived_at``,
        ``archived_reason``, ``replaced_by``, plus ``archived_from_status``)
        are stripped, ``created_at`` is kept and ``updated_at`` is bumped to the
        restore time. A pre-archive ``status`` (``draft`` / ``stable`` /
        ``deprecated``) recorded in ``archived_from_status`` is restored (#48);
        when the document had no explicit status, the ``status`` key stays
        absent (implicit ``stable``).

        Live documents whose links still point at the archived path are reported in
        ``incoming_links``; with ``rewrite_incoming=True`` (default) those links are
        rewritten back to the restored live path and the modified files are listed in
        ``rewritten_back`` / ``incoming_files_updated``.  With
        ``rewrite_incoming=False`` the links are only reported.  Auto-managed
        ``index.md`` files for the destination scope are refreshed and a ``RESTORE``
        entry is appended to ``log.md`` under today's date heading.

        Optional ``expected_etag`` / ``expected_updated_at`` (from a prior ``read()``
        of the archived copy) guard against restoring a copy that changed since it
        was read: a mismatch raises ``OKFStaleVersionError`` before any file, link,
        index or log change.  The response carries the restored document's ``etag``
        and ``updated_at``.
        """
        src_rel = normalize_rel_path(path, expect_md=True)
        if not _is_archived_path(src_rel):
            raise OKFError(
                f"okf_restore requires a path under '{ARCHIVE_DIR}/': '{src_rel}'."
            )
        if _is_revision_path(src_rel):
            raise OKFError(
                "Revision snapshots under "
                f"'{REVISIONS_DIR}/' are restored with okf_restore(path=<live path>, revision=<id|latest>), "
                "not as archived documents."
            )
        rel_under_archive = src_rel[len(ARCHIVE_DIR) + 1 :]
        if not rel_under_archive:
            raise OKFSecurityError(f"Invalid archived path: '{src_rel}'.")
        dst_rel = (
            normalize_rel_path(to_path, expect_md=True)
            if to_path is not None
            else rel_under_archive
        )
        if _is_reserved_doc_path(dst_rel):
            raise OKFSecurityError(
                f"Cannot restore a document to reserved path: '{dst_rel}'."
            )

        lock = get_bundle_lock(self.bundle)
        with lock:
            src_abs = self._safe_abs(src_rel)
            dst_abs = self._safe_abs(dst_rel)
            if not src_abs.is_file():
                raise OKFNotFoundError(
                    f"Archived document '{src_rel}' not found in bundle '{self.bundle.name}'."
                )

            collision = _resolve_existing_ci_collision(dst_abs.parent, dst_abs.name)
            if collision is None and dst_abs.exists():
                collision = dst_abs
            if collision is not None:
                existing_rel = collision.relative_to(self.root).as_posix()
                if not overwrite:
                    raise OKFConflictError(
                        f"Destination already exists: '{existing_rel}'. "
                        "Pass overwrite=True to replace it."
                    )
                if not collision.is_file():
                    raise OKFConflictError(
                        f"Destination already exists and is not a document: '{existing_rel}'."
                    )

            raw = self._read_text_limited(src_abs)
            self._check_expected_version(
                src_rel,
                src_abs,
                raw,
                expected_etag=expected_etag,
                expected_updated_at=expected_updated_at,
            )

            # Archived copies keep their outgoing links relative to the original path,
            # so re-base them from rel_under_archive to the (possibly different) live path.
            new_src_text, _out_count = rewrite_markdown_links(
                raw, rel_under_archive, dst_rel, {}
            )
            parsed = parse_document(new_src_text)
            now = _utc_now_iso()
            restored_fm: Dict[str, Any] = parsed.frontmatter
            if not parsed.fm_error:
                fm = dict(parsed.frontmatter)
                prior_status = fm.get(ARCHIVED_FROM_STATUS_KEY)
                for archived_key in ARCHIVE_MARKER_FIELDS:
                    fm.pop(archived_key, None)
                fm.pop(ARCHIVED_FROM_STATUS_KEY, None)
                # Restore the pre-archive status (#48). An unset prior status
                # stays unset (implicit stable): never write status: stable.
                if isinstance(prior_status, str):
                    prior_text = prior_status.strip()
                    if prior_text and prior_text != "archived":
                        fm["status"] = prior_text
                fm.update(_server_owned_frontmatter(updated_at=now))
                restored_fm = fm
                new_src_text = dump_document(fm, parsed.body)
            restored_etag = document_etag(new_src_text)
            self._check_write_size(new_src_text)

            # Precompute ALL incoming link rewrites in memory before mutating disk.
            incoming_links: List[str] = []
            rewritten_back: List[str] = []
            pending_updates: List[Tuple[Path, str, str]] = []
            for other_rel, other_abs in self._iter_docs(include_archived=False):
                if other_rel.lower() == dst_rel.lower():
                    continue
                other_text = self._read_text_limited(other_abs)
                links_archive = any(
                    (_resolve_md_link(other_rel, raw_t) or "").lower() == src_rel.lower()
                    for _lt, raw_t in iter_markdown_links(other_text)
                )
                if not links_archive:
                    continue
                incoming_links.append(other_rel)
                if rewrite_incoming:
                    updated, cnt = rewrite_markdown_links(
                        other_text, other_rel, other_rel, {src_rel: dst_rel}
                    )
                    if cnt > 0:
                        self._check_write_size(updated)
                        pending_updates.append((other_abs, other_rel, updated))
                        rewritten_back.append(other_rel)

            # Commit writes atomically: restore the file, drop the archived copy,
            # then apply the incoming link rewrites.
            bump_bundle_generation(self.bundle)
            _atomic_write_text(dst_abs, new_src_text)
            src_abs.unlink()
            updated_files: List[str] = []
            for path_obj, rel_str, text_val in pending_updates:
                _atomic_write_text(path_obj, text_val)
                updated_files.append(rel_str)

            idx_result = self._update_scope_chain_indexes(posixpath.dirname(dst_rel))
            self._append_operation_log(
                agent_name,
                "RESTORE",
                f"{src_rel} -> {dst_rel}",
                fingerprint_path=dst_rel,
                index_changes=idx_result["index_files"],
                link_paths=updated_files,
            )

            return {
                "bundle": self.bundle.name,
                "from_path": src_rel,
                "path": dst_rel,
                "to_path": dst_rel,
                "overwritten": collision is not None,
                "rewrite_incoming": bool(rewrite_incoming),
                "incoming_rewrite_target": dst_rel if rewrite_incoming else None,
                "incoming_links": incoming_links,
                "rewritten_back": rewritten_back,
                "incoming_files_updated": updated_files,
                "etag": restored_etag,
                "updated_at": now,
                "status": restored_fm.get("status", DEFAULT_STATUS),
                "frontmatter": restored_fm,
                **self._index_result_fields(
                    idx_result["index_updated"], idx_result["manual_indexes"]
                ),
            }

    def restore_revision(
        self,
        agent_name: str,
        *,
        rel_path: str,
        revision: str,
        overwrite: bool = False,
        expected_etag: Optional[str] = None,
        expected_updated_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Write a revision snapshot back as the live document (#49).

        ``revision`` is a revision id, a ``revision_path`` or ``"latest"``. The
        snapshot bytes are restored with #30 restore semantics: archive marker
        frontmatter fields are stripped, ``created_at`` is kept and ``updated_at``
        is bumped to the restore time. The current live content is snapshotted
        first (reason ``restore-overwrite``) when the document exists.

        Replacing an existing document requires an explicit guard: either
        ``overwrite=True`` or ``expected_etag`` / ``expected_updated_at`` matching
        the current live document. Without either, an existing destination raises
        ``OKFConflictError`` (code ``conflict``); a stale expectation raises
        ``OKFStaleVersionError`` (code ``stale_version``) and nothing is written.
        Auto-index files are refreshed and a ``RESTORE`` log entry carrying
        ``[size=... sha256=...]`` of the restored document is appended.
        """
        norm_path = normalize_rel_path(rel_path)
        if _is_archived_path(norm_path) or _is_revision_path(norm_path):
            raise OKFError(
                "okf_restore(revision=...) expects a live document path; archived "
                "documents are restored without 'revision'."
            )
        if _is_reserved_doc_path(norm_path):
            raise OKFSecurityError(
                f"Reserved path cannot be restored from a revision: '{norm_path}'."
            )

        lock = get_bundle_lock(self.bundle)
        with lock:
            rev_item = self._find_revision(norm_path, revision)
            rev_id = str(rev_item["revision"])
            rev_rel = str(rev_item["revision_path"])
            snap_abs = self._safe_abs(rev_rel)
            if not snap_abs.is_file():
                raise OKFNotFoundError(
                    f"Revision snapshot '{rev_rel}' not found in bundle '{self.bundle.name}'."
                )
            try:
                raw = snap_abs.read_bytes().decode("utf-8")
            except OSError as exc:
                raise OKFError(f"Revision snapshot could not be read: {exc}") from None
            except UnicodeDecodeError:
                raise OKFError(
                    f"Revision snapshot '{rev_rel}' is not valid UTF-8."
                ) from None

            dst_abs = self._safe_abs(norm_path)
            exists = dst_abs.is_file()
            current_raw: Optional[str] = None
            if exists:
                current_raw = self._read_text_limited(dst_abs)
                has_guard = bool(
                    (expected_etag or "").strip() or (expected_updated_at or "").strip()
                )
                if has_guard:
                    self._check_expected_version(
                        norm_path,
                        dst_abs,
                        current_raw,
                        expected_etag=expected_etag,
                        expected_updated_at=expected_updated_at,
                    )
                elif not overwrite:
                    raise OKFConflictError(
                        f"Destination already exists: '{norm_path}'. Pass overwrite=True or "
                        "expected_etag / expected_updated_at to replace it with a revision snapshot."
                    )
            elif (expected_etag or "").strip() or (expected_updated_at or "").strip():
                # The document is gone: an expectation cannot be satisfied.
                raise OKFStaleVersionError(
                    f"Stale version for '{norm_path}': document does not exist, so "
                    "expected_etag / expected_updated_at cannot match."
                )

            parsed = parse_document(raw)
            now = _utc_now_iso()
            if not parsed.fm_error:
                fm = dict(parsed.frontmatter)
                for archived_key in ARCHIVE_MARKER_FIELDS:
                    # A live document's own status value is restored with the
                    # snapshot (#48); archive markers (status: archived etc.) are not.
                    if archived_key == "status" and fm.get("status") in LIFECYCLE_STATUS_VALUES:
                        continue
                    fm.pop(archived_key, None)
                fm.pop(ARCHIVED_FROM_STATUS_KEY, None)
                fm.update(_server_owned_frontmatter(updated_at=now))
                restored_text = dump_document(fm, parsed.body)
            else:
                restored_text = raw
            self._check_write_size(restored_text)
            restored_etag = document_etag(restored_text)
            restored_size, restored_sha = _text_fingerprint(restored_text)

            # Snapshot the content being overwritten before writing (#49).
            snapshot_meta: Optional[Dict[str, Any]] = None
            if exists and current_raw:
                snapshot_meta = self._create_revision_snapshot(
                    agent_name,
                    norm_path,
                    current_raw,
                    reason="restore-overwrite",
                    ts=now,
                )

            bump_bundle_generation(self.bundle)
            _atomic_write_text(dst_abs, restored_text)
            idx_result = self._update_scope_chain_indexes(posixpath.dirname(norm_path))
            # The fingerprint suffix is carried inline by the RESTORE summary (#49);
            # index rewrites are logged as INDEX entries so the #47 audit keeps
            # tracking the rewritten index.md files.
            self._append_operation_log(
                agent_name,
                "RESTORE",
                f"{rev_rel} -> {norm_path} — revision {rev_id} "
                f"[size={restored_size} sha256={restored_sha}]",
                fingerprint_path=None,
                index_changes=idx_result["index_files"],
            )

            return {
                "bundle": self.bundle.name,
                "action": "restore_revision",
                "path": norm_path,
                "to_path": norm_path,
                "from_path": rev_rel,
                "revision": rev_id,
                "revision_path": rev_rel,
                "revision_etag": rev_item.get("etag"),
                "revision_sha256": rev_item.get("sha256"),
                "overwritten": exists,
                "snapshot": snapshot_meta,
                "etag": restored_etag,
                "updated_at": now,
                "size": restored_size,
                "sha256": restored_sha,
                **self._index_result_fields(
                    idx_result["index_updated"], idx_result["manual_indexes"]
                ),
            }

    def reindex(
        self,
        agent_name: str,
        *,
        dry_run: bool = True,
        add_markers: bool = False,
        prune_empty: bool = True,
    ) -> Dict[str, Any]:
        lock = get_bundle_lock(self.bundle)
        with lock:
            if not self.root.is_dir():
                return {
                    "bundle": self.bundle.name,
                    "dry_run": dry_run,
                    "exists": False,
                    "actions": [],
                    "pruned_dirs": [],
                }

            scopes: set[str] = {""}
            for rel, _full in self._iter_docs(include_archived=False):
                cur = posixpath.dirname(rel)
                while True:
                    scopes.add(cur)
                    if not cur:
                        break
                    cur = posixpath.dirname(cur)

            actions: List[Dict[str, Any]] = []
            pruned_dirs: List[str] = []

            if dry_run:
                for sc in sorted(scopes):
                    idx_rel = "index.md" if not sc else f"{sc}/index.md"
                    idx_path = self._safe_abs(idx_rel)
                    if not idx_path.is_file():
                        new_block = self._render_dir_index_block(sc)
                        actions.append(
                            {
                                "path": idx_rel,
                                "status": "would_create",
                                "would_add": _index_block_entries(new_block),
                                "would_remove": [],
                            }
                        )
                    else:
                        txt = self._read_text_limited(idx_path)
                        base = txt
                        has_fm = False
                        if sc:
                            base, has_fm = _strip_frontmatter(txt)
                        if AUTO_START in base and AUTO_END in base:
                            new_block = self._render_dir_index_block(sc)
                            new_txt = _AUTO_BLOCK_RE.sub(lambda _: new_block, base, count=1)
                            if has_fm or new_txt != txt:
                                old_match = _AUTO_BLOCK_RE.search(base)
                                added, removed = _diff_index_block_entries(
                                    old_match.group(0) if old_match else None, new_block
                                )
                                actions.append(
                                    {
                                        "path": idx_rel,
                                        "status": "would_update",
                                        "would_add": added,
                                        "would_remove": removed,
                                    }
                                )
                            else:
                                actions.append({"path": idx_rel, "status": "unchanged"})
                        elif add_markers:
                            new_block = self._render_dir_index_block(sc)
                            marker_rows = _index_block_entries(new_block)
                            actions.append(
                                {
                                    "path": idx_rel,
                                    "status": "would_append_markers",
                                    "would_add": marker_rows,
                                    "would_remove": [],
                                    # #47: deliberate opt-in to server ownership —
                                    # the appended marker block's rows plus the
                                    # manual rows that would become duplicates.
                                    "would_add_markers": marker_rows,
                                    "would_remove_manual": _manual_index_rows_to_remove(
                                        base, marker_rows
                                    ),
                                }
                            )
                        elif has_fm:
                            actions.append(
                                {
                                    "path": idx_rel,
                                    "status": "would_update",
                                    "would_add": [],
                                    "would_remove": [],
                                }
                            )
                        else:
                            actions.append({"path": idx_rel, "status": "would_skip_manual_index"})
                if prune_empty:
                    for dirpath, dirnames, filenames in os.walk(self.root):
                        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != ARCHIVE_DIR]
                        cur = Path(dirpath)
                        if os.path.normcase(str(cur.resolve())) == os.path.normcase(str(self.root.resolve())):
                            continue
                        if not dirnames and not filenames:
                            pruned_dirs.append(cur.relative_to(self.root).as_posix())
            else:
                bump_bundle_generation(self.bundle)
                if prune_empty:
                    for dirpath, dirnames, filenames in os.walk(self.root, topdown=False):
                        cur = Path(dirpath)
                        if os.path.normcase(str(cur.resolve())) == os.path.normcase(str(self.root.resolve())):
                            continue
                        rel = cur.relative_to(self.root).as_posix()
                        if any(part.startswith(".") for part in cur.relative_to(self.root).parts) or _is_archived_path(rel):
                            continue
                        if not any(cur.iterdir()):
                            cur.rmdir()
                            pruned_dirs.append(rel)

                for sc in sorted(scopes):
                    if sc and not self._safe_abs(sc).is_dir():
                        continue
                    idx_rel = "index.md" if not sc else f"{sc}/index.md"
                    _changed, status = self._update_index_for_scope(sc, allow_add_markers=add_markers)
                    actions.append({"path": idx_rel, "status": status})

                index_changes = [
                    (a["path"], a["status"])
                    for a in actions
                    if a["status"] in INDEX_WRITE_STATUSES
                ]
                summary = (
                    f"{len(index_changes)} index(es) updated, "
                    f"{len(pruned_dirs)} dir(s) pruned"
                )
                self._append_log_entries(
                    agent_name,
                    "REINDEX",
                    [f"{rel} ({st})" for rel, st in index_changes] + [summary],
                    actions=["INDEX"] * len(index_changes) + ["REINDEX"],
                    fingerprint_paths=[rel for rel, _st in index_changes] + [None],
                )

            return {
                "bundle": self.bundle.name,
                "dry_run": dry_run,
                "actions": actions,
                "pruned_dirs": sorted(pruned_dirs),
            }

    # --- Bulk Import ---

    def _resolve_import_source(
        self, source_dir: str, allowed_roots: Sequence[Path]
    ) -> Path:
        """Resolve an import source folder inside the bundle root or an allowed import root.

        Relative paths are resolved against the bundle root. Absolute paths must
        resolve inside the bundle root or one of ``allowed_roots`` (configured via
        ``server.import_roots``); anything else raises ``OKFSecurityError`` after
        the same symlink/escape checks used everywhere else.
        """
        raw = (source_dir or "").strip()
        if not raw:
            return self.root.resolve()
        candidate = Path(os.path.expanduser(raw))
        if candidate.is_absolute() or re.match(r"^[a-zA-Z]:", raw):
            try:
                resolved = _assert_inside_root(self.root, candidate)
            except OKFSecurityError:
                resolved = None
            if resolved is not None:
                rel = resolved.relative_to(self.root.resolve()).as_posix()
                if rel != "." and _is_reserved_doc_path(rel):
                    raise OKFSecurityError(f"Cannot import from reserved path: '{rel}'.")
                return resolved
            for allowed in allowed_roots:
                try:
                    return _assert_inside_root(Path(allowed), candidate)
                except OKFSecurityError:
                    continue
            raise OKFSecurityError(
                f"Import source '{source_dir}' is outside the bundle root and not in an allowed import root."
            )
        norm_rel = normalize_rel_path(raw, allow_empty=True)
        if _is_reserved_doc_path(norm_rel):
            raise OKFSecurityError(f"Cannot import from reserved path: '{norm_rel}'.")
        return self._safe_abs(norm_rel)

    def _scan_import_source(self, source_root: Path) -> List[Tuple[str, Path]]:
        """List Markdown files under a source folder deterministically.

        Hidden folders (``.obsidian``, ``.git``), ``_archive/``, non-Markdown
        files and symlinks are skipped. Remaining files are sorted by POSIX path
        (case-insensitive, then exact) so an import plan is stable across runs.
        """
        files: List[Tuple[str, Path]] = []
        for dirpath, dirnames, filenames in os.walk(source_root):
            cur = Path(dirpath)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if not d.startswith(".") and d != ARCHIVE_DIR and not (cur / d).is_symlink()
            )
            for fname in sorted(filenames):
                if fname.startswith(".") or not fname.lower().endswith(".md"):
                    continue
                full = cur / fname
                if full.is_symlink():
                    continue  # symlinked notes are not imported
                try:
                    resolved = _assert_inside_root(source_root, full)
                except OKFSecurityError:
                    continue  # symlink escaping the source root
                rel_src = full.relative_to(source_root).as_posix()
                files.append((rel_src, resolved))
        files.sort(key=lambda pair: (pair[0].lower(), pair[0]))
        return files

    def import_markdown_folder(
        self,
        agent_name: str,
        *,
        source_dir: str = "",
        scope: str = "",
        doc_type: str = "note",
        overwrite: bool = False,
        dry_run: bool = True,
        import_id: Optional[str] = None,
        allowed_roots: Sequence[Path] = (),
    ) -> Dict[str, Any]:
        """Bulk-import a plain Markdown folder into the bundle as OKF documents.

        One import call plans the whole tree first and only then writes, so the
        dry run, validation errors and the real run all see the same plan:

        * Per Markdown file: ``title`` from the first H1 or the filename,
          ``type`` from ``doc_type`` (default ``note``) unless already set,
          ``description`` from the first prose paragraph, and
          ``created_at``/``updated_at`` from the file's mtime (UTC ISO-8601).
          ``generated`` is set by the server from the caller identity
          (``process:<agent>``) — new documents use the file mtime (or the import
          time), overwrites keep an existing ``generated`` block only when the
          body did not meaningfully change. Source frontmatter is parsed with
          ``yaml.safe_load``; ordinary keys (``tags``, ``aliases``, custom
          fields) are preserved, while ``SERVER_OWNED_FRONTMATTER_KEYS`` and
          identity/ACL/lifecycle-looking keys are stripped (reported in
          ``stripped_keys``).
        * Hidden folders (``.obsidian``, ``.git``), ``_archive/``, symlinks,
          non-Markdown files and reserved names (``RESERVED_NAMES``) are never
          imported. Destination paths mirror the source tree under ``scope``.
        * Existing destination documents are never overwritten unless
          ``overwrite=True``. Any conflict (existing path, duplicate target,
          blocked path) rejects the **whole batch** with
          ``OKFImportConflictError`` (error code ``conflict``) and writes
          nothing; the error details carry the same response shape as the dry
          run (``would_create`` / ``would_overwrite`` / ``would_skip`` /
          ``conflicts``). With ``overwrite=True`` the existing ``created_at`` is
          kept and ``updated_at`` is bumped to the import time.
        * Files are processed in deterministic path order and the batch is
          identified by ``import_id`` (validated when supplied, generated
          otherwise). ``content_hash`` is the SHA-256 over the sorted
          ``path + source SHA-256`` manifest lines, so identical input yields
          the same hash. A real run stores the batch manifest under
          ``_archive/imports/<import_id>.json`` (with pre-import backups for
          overwritten files) so ``revert_import`` can undo the whole batch.

        ``dry_run=True`` (default) returns the same response shape as a real
        run (``would_*`` plus empty ``created`` / ``overwritten`` / ``skipped``
        and ``manifest_path: None``) and writes nothing. Validation and
        conflict errors surface identically in dry run and real run.
        """
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        if norm_scope and _is_reserved_doc_path(norm_scope):
            raise OKFSecurityError(
                f"Reserved path cannot be used as an import scope: '{norm_scope}'."
            )
        norm_type = normalize_type(doc_type)
        if import_id is None:
            import_id = (
                f"imp-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
                f"{uuid.uuid4().hex[:8]}"
            )
        else:
            import_id = str(import_id).strip()
            if not IMPORT_ID_RE.match(import_id):
                raise OKFError(
                    "Invalid import_id: use 1-64 letters, digits, '_' or '-', starting with a letter or digit."
                )
        source_root = self._resolve_import_source(source_dir, allowed_roots)
        if not source_root.is_dir():
            raise OKFNotFoundError(
                f"Import source directory not found in bundle '{self.bundle.name}': '{source_dir or '.'}'."
            )

        try:
            display_source = source_root.relative_to(self.root.resolve()).as_posix()
            if display_source == ".":
                display_source = ""
        except ValueError:
            display_source = str(source_root)

        lock = get_bundle_lock(self.bundle)
        with lock:
            source_files = self._scan_import_source(source_root)
            plan_create: List[Dict[str, Any]] = []
            plan_overwrite: List[Dict[str, Any]] = []
            plan_skip: List[Dict[str, str]] = []
            conflicts: List[Dict[str, str]] = []
            writes: List[Dict[str, Any]] = []
            planned_targets: set[str] = set()
            hash_lines: List[str] = []
            root_resolved = self.root.resolve()
            now = _utc_now_iso()

            for rel_src, src_abs in source_files:
                try:
                    rel_target = normalize_rel_path(
                        f"{norm_scope}/{rel_src}" if norm_scope else rel_src,
                        expect_md=True,
                    )
                except OKFSecurityError as exc:
                    plan_skip.append(
                        {"source": rel_src, "path": rel_src, "reason": f"invalid_path: {exc}"}
                    )
                    continue
                if _is_reserved_doc_path(rel_target):
                    plan_skip.append(
                        {"source": rel_src, "path": rel_target, "reason": "reserved_name"}
                    )
                    continue
                target_key = rel_target.lower()
                if target_key in planned_targets:
                    conflicts.append(
                        {"source": rel_src, "path": rel_target, "reason": "duplicate_target"}
                    )
                    continue
                abs_target = self._safe_abs(rel_target)
                blocked = None
                probe = abs_target.parent
                while probe != root_resolved and probe != probe.parent:
                    if probe.exists() and not probe.is_dir():
                        blocked = probe
                        break
                    probe = probe.parent
                if blocked is not None:
                    conflicts.append(
                        {"source": rel_src, "path": rel_target, "reason": "path_blocked"}
                    )
                    continue
                existing = _resolve_existing_ci_collision(
                    abs_target.parent, posixpath.basename(rel_target)
                )
                if existing is None and abs_target.exists():
                    existing = abs_target
                if existing is not None and not existing.is_file():
                    conflicts.append(
                        {
                            "source": rel_src,
                            "path": rel_target,
                            "reason": "destination_not_file",
                        }
                    )
                    continue
                if existing is not None and not overwrite:
                    conflicts.append({"source": rel_src, "path": rel_target, "reason": "exists"})
                    continue

                try:
                    raw = self._read_text_limited(src_abs)
                except OKFError as exc:
                    plan_skip.append(
                        {"source": rel_src, "path": rel_target, "reason": f"unreadable: {exc}"}
                    )
                    continue
                parsed = parse_document(raw)
                if parsed.fm_error:
                    plan_skip.append(
                        {
                            "source": rel_src,
                            "path": rel_target,
                            "reason": f"invalid_frontmatter: {parsed.fm_error}",
                        }
                    )
                    continue

                body = parsed.body.replace("\r\n", "\n").replace("\r", "\n")
                clean_fm, stripped_keys = _sanitize_import_frontmatter(parsed.frontmatter)
                title = _extract_title(clean_fm, body, rel_src)
                source_mtime = _iso_from_mtime(src_abs)

                existing_fm: Dict[str, Any] = {}
                existing_body = ""
                if existing is not None and existing.is_file():
                    try:
                        ex_parsed = parse_document(self._read_text_limited(existing))
                        if not ex_parsed.fm_error:
                            existing_fm = ex_parsed.frontmatter
                            existing_body = ex_parsed.body
                    except OKFError:
                        existing_fm = {}

                fm: Dict[str, Any] = dict(clean_fm)
                if not str(fm.get("type") or "").strip():
                    fm["type"] = norm_type
                elif isinstance(fm.get("type"), str):
                    fm["type"] = normalize_type(fm["type"])
                if not str(fm.get("title") or "").strip():
                    fm["title"] = title
                if not str(fm.get("description") or "").strip():
                    desc = _extract_first_paragraph(body)
                    if desc:
                        fm["description"] = desc

                if existing is not None:
                    created_at = (
                        str(existing_fm.get("created_at") or "").strip()
                        or source_mtime
                        or now
                    )
                    updated_at = now
                else:
                    created_at = source_mtime or now
                    updated_at = source_mtime or now
                # Provenance (#48): imported documents carry a server-set
                # generated block; an overwrite keeps the old generated block
                # only when the imported body did not meaningfully change.
                actor = _actor_from_agent(agent_name)
                old_generated = existing_fm.get("generated")
                keep_old_generated = (
                    existing is not None
                    and isinstance(old_generated, dict)
                    and isinstance(old_generated.get("by"), str)
                    and bool(old_generated.get("by", "").strip())
                    and isinstance(old_generated.get("at"), str)
                    and bool(old_generated.get("at", "").strip())
                    and _normalized_body_for_change(existing_body)
                    == _normalized_body_for_change(body)
                )
                if keep_old_generated:
                    generated = dict(old_generated)  # type: ignore[arg-type]
                elif existing is not None:
                    generated = {"by": actor, "at": now}
                else:
                    generated = {"by": actor, "at": source_mtime or now}
                fm.update(
                    _server_owned_frontmatter(
                        created_at=created_at,
                        updated_at=updated_at,
                        import_id=import_id,
                        generated=generated,
                    )
                )

                rendered = dump_document(fm, body)
                try:
                    self._check_write_size(rendered)
                except OKFError as exc:
                    plan_skip.append(
                        {"source": rel_src, "path": rel_target, "reason": f"too_large: {exc}"}
                    )
                    continue

                src_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                hash_lines.append(f"{target_key}\t{src_hash}\n")
                entry: Dict[str, Any] = {
                    "source": rel_src,
                    "path": rel_target,
                    "title": title,
                    "sha256": src_hash,
                }
                if stripped_keys:
                    entry["stripped_keys"] = stripped_keys
                if existing is not None:
                    plan_overwrite.append(entry)
                else:
                    plan_create.append(entry)
                planned_targets.add(target_key)
                writes.append(
                    {
                        "rel_target": rel_target,
                        "abs_target": abs_target,
                        "rendered": rendered,
                        "rendered_hash": hashlib.sha256(
                            rendered.encode("utf-8")
                        ).hexdigest(),
                        "entry": entry,
                        "existing": existing,
                        "source_hash": src_hash,
                        "is_overwrite": existing is not None,
                    }
                )

            content_hash = (
                hashlib.sha256("".join(sorted(hash_lines)).encode("utf-8")).hexdigest()
                if hash_lines
                else None
            )
            manifest_rel = f"{ARCHIVE_DIR}/imports/{import_id}.json"
            manifest_abs = self._safe_abs(manifest_rel)
            if writes and manifest_abs.is_file():
                try:
                    old_manifest = json.loads(manifest_abs.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    old_manifest = {}
                if not (isinstance(old_manifest, dict) and old_manifest.get("reverted_at")):
                    conflicts.append(
                        {
                            "source": display_source,
                            "path": manifest_rel,
                            "reason": "import_id_exists",
                        }
                    )

            def _response(
                *,
                created: Optional[List[Dict[str, Any]]] = None,
                overwritten: Optional[List[Dict[str, Any]]] = None,
                skipped: Optional[List[Dict[str, str]]] = None,
                rejected: bool = False,
                manifest_path: Optional[str] = None,
                index_updated: bool = False,
                index_warning: Optional[str] = None,
                log_entries: int = 0,
            ) -> Dict[str, Any]:
                return {
                    "bundle": self.bundle.name,
                    "source_dir": display_source,
                    "scope": norm_scope,
                    "doc_type": norm_type,
                    "dry_run": bool(dry_run),
                    "overwrite": bool(overwrite),
                    "import_id": import_id,
                    "content_hash": content_hash,
                    "would_create": plan_create,
                    "would_overwrite": plan_overwrite,
                    "would_skip": plan_skip,
                    "conflicts": conflicts,
                    "created": created if created is not None else [],
                    "overwritten": overwritten if overwritten is not None else [],
                    "skipped": skipped if skipped is not None else [],
                    "rejected": rejected,
                    "manifest_path": manifest_path,
                    "index_updated": index_updated,
                    "index_warning": index_warning,
                    "log_entries": log_entries,
                }

            if conflicts:
                conflict_paths = ", ".join(sorted({c["path"] for c in conflicts}))
                raise OKFImportConflictError(
                    f"Import conflict: {len(conflicts)} destination path(s) conflict "
                    f"({conflict_paths}). Nothing was written; resolve the conflicts or "
                    "pass overwrite=True to replace existing documents.",
                    details=_response(rejected=True),
                )

            if dry_run:
                return _response()

            created: List[Dict[str, Any]] = []
            overwritten: List[Dict[str, Any]] = []
            skipped: List[Dict[str, str]] = [dict(entry) for entry in plan_skip]
            touched_targets: List[str] = []
            log_summaries: List[str] = []
            log_fp_paths: List[str] = []
            manifest_files: List[Dict[str, Any]] = []
            manifest_path: Optional[str] = None

            if writes:
                for item in writes:
                    rel_target = item["rel_target"]
                    entry = dict(item["entry"])
                    abs_target = item["abs_target"]
                    existing = item["existing"]
                    if item["is_overwrite"]:
                        backup_rel = f"{ARCHIVE_DIR}/imports/{import_id}/{rel_target}"
                        backup_abs = self._safe_abs(backup_rel)
                        original_text = self._read_text_limited(existing)
                        previous_hash = hashlib.sha256(
                            original_text.encode("utf-8")
                        ).hexdigest()
                        _atomic_write_text(backup_abs, original_text)
                        manifest_files.append(
                            {
                                "path": rel_target,
                                "action": "overwritten",
                                "sha256": item["rendered_hash"],
                                "previous_sha256": previous_hash,
                                "backup": backup_rel,
                            }
                        )
                    else:
                        manifest_files.append(
                            {
                                "path": rel_target,
                                "action": "created",
                                "sha256": item["rendered_hash"],
                            }
                        )
                    _atomic_write_text(abs_target, item["rendered"])
                    touched_targets.append(rel_target)
                    if item["is_overwrite"]:
                        overwritten.append(entry)
                        log_summaries.append(f"{rel_target} — {entry['title']} (overwrite)")
                    else:
                        created.append(entry)
                        log_summaries.append(f"{rel_target} — {entry['title']}")
                    log_fp_paths.append(rel_target)

                bump_bundle_generation(self.bundle)

                manifest = {
                    "import_id": import_id,
                    "agent": agent_name,
                    "bundle": self.bundle.name,
                    "created_at": now,
                    "source_dir": display_source,
                    "scope": norm_scope,
                    "content_hash": content_hash,
                    "files": manifest_files,
                    "reverted_at": None,
                }
                _atomic_write_text(
                    manifest_abs,
                    json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                )
                manifest_path = manifest_rel

            index_updated = False
            manual_indexes: List[str] = []
            log_appended = 0
            if touched_targets:
                scopes: set[str] = set()
                for rel_target in touched_targets:
                    cur = posixpath.dirname(rel_target)
                    while True:
                        scopes.add(cur)
                        if not cur:
                            break
                        cur = posixpath.dirname(cur)
                index_files: List[Tuple[str, str]] = []
                for sc in sorted(scopes, key=lambda s: (s.count("/"), s)):
                    if sc and not self._safe_abs(sc).is_dir():
                        continue
                    changed, status = self._update_index_for_scope(
                        sc, allow_add_markers=False
                    )
                    if changed:
                        index_updated = True
                        index_files.append(
                            ("index.md" if not sc else f"{sc}/index.md", status)
                        )
                    if status == "skipped_manual_index":
                        manual_indexes.append("index.md" if not sc else f"{sc}/index.md")
                self._append_log_entries(
                    agent_name,
                    "IMPORT",
                    log_summaries + [f"{rel} ({st})" for rel, st in index_files],
                    actions=["IMPORT"] * len(log_summaries) + ["INDEX"] * len(index_files),
                    fingerprint_paths=log_fp_paths + [rel for rel, _st in index_files],
                )
                log_appended = len(log_summaries)

            return _response(
                created=created,
                overwritten=overwritten,
                skipped=skipped,
                manifest_path=manifest_path,
                index_updated=index_updated,
                index_warning=self._index_manual_warning(manual_indexes),
                log_entries=log_appended,
            )

    def revert_import(
        self,
        agent_name: str,
        *,
        import_id: str,
        dry_run: bool = True,
    ) -> Dict[str, Any]:
        """Revert an import batch recorded under ``_archive/imports/<import_id>.json``.

        Documents created by the batch are archived to ``_archive/<path>`` with
        the usual archive markers (recoverable via ``okf_restore``); documents
        overwritten by the batch are replaced by their pre-import backups.
        Files that were modified or removed since the import are skipped
        (``modified_since_import`` / ``missing``) instead of being clobbered.
        ``dry_run=True`` (default) reports ``would_restore`` / ``would_archive``
        / ``would_skip`` and writes nothing. A batch can only be reverted once.
        """
        clean_id = (import_id or "").strip()
        if not IMPORT_ID_RE.match(clean_id):
            raise OKFError(
                "Invalid import_id: use 1-64 letters, digits, '_' or '-', starting with a letter or digit."
            )
        manifest_rel = f"{ARCHIVE_DIR}/imports/{clean_id}.json"
        lock = get_bundle_lock(self.bundle)
        with lock:
            manifest_abs = self._safe_abs(manifest_rel)
            if not manifest_abs.is_file():
                raise OKFNotFoundError(
                    f"Import batch '{clean_id}' not found in bundle '{self.bundle.name}'."
                )
            try:
                manifest = json.loads(manifest_abs.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise OKFError(f"Unreadable import manifest for '{clean_id}': {exc}")
            if not isinstance(manifest, dict):
                raise OKFError(f"Invalid import manifest for '{clean_id}'.")
            if manifest.get("reverted_at"):
                raise OKFError(
                    f"Import batch '{clean_id}' was already reverted at {manifest['reverted_at']}."
                )

            would_restore: List[Dict[str, str]] = []
            would_archive: List[Dict[str, str]] = []
            would_skip: List[Dict[str, str]] = []
            actions: List[Dict[str, Any]] = []
            for raw_item in manifest.get("files") or []:
                if not isinstance(raw_item, dict):
                    continue
                item_path = str(raw_item.get("path") or "")
                try:
                    rel_path = normalize_rel_path(item_path, expect_md=True)
                except OKFSecurityError as exc:
                    would_skip.append(
                        {
                            "path": item_path,
                            "action": "unknown",
                            "reason": f"invalid_path: {exc}",
                        }
                    )
                    continue
                if _is_reserved_doc_path(rel_path):
                    would_skip.append(
                        {"path": rel_path, "action": "unknown", "reason": "reserved_name"}
                    )
                    continue
                action = str(raw_item.get("action") or "")
                abs_path = self._safe_abs(rel_path)
                if not abs_path.is_file():
                    would_skip.append(
                        {"path": rel_path, "action": action, "reason": "missing"}
                    )
                    continue
                current_text = self._read_text_limited(abs_path)
                current_hash = hashlib.sha256(current_text.encode("utf-8")).hexdigest()
                expected_hash = str(raw_item.get("sha256") or "")
                if expected_hash and current_hash != expected_hash:
                    would_skip.append(
                        {
                            "path": rel_path,
                            "action": action,
                            "reason": "modified_since_import",
                        }
                    )
                    continue
                if action == "created":
                    would_archive.append(
                        {"path": rel_path, "archive_to": f"{ARCHIVE_DIR}/{rel_path}"}
                    )
                    actions.append(
                        {
                            "action": "archive",
                            "path": rel_path,
                            "abs": abs_path,
                            "text": current_text,
                        }
                    )
                elif action == "overwritten":
                    backup_rel = str(raw_item.get("backup") or "").strip()
                    if not backup_rel:
                        would_skip.append(
                            {"path": rel_path, "action": action, "reason": "backup_missing"}
                        )
                        continue
                    backup_abs = self._safe_abs(backup_rel)
                    if not backup_abs.is_file():
                        would_skip.append(
                            {"path": rel_path, "action": action, "reason": "backup_missing"}
                        )
                        continue
                    original_text = self._read_text_limited(backup_abs)
                    would_restore.append({"path": rel_path, "backup": backup_rel})
                    actions.append(
                        {
                            "action": "restore",
                            "path": rel_path,
                            "abs": abs_path,
                            "backup_abs": backup_abs,
                            "backup_rel": backup_rel,
                            "text": original_text,
                        }
                    )
                else:
                    would_skip.append(
                        {
                            "path": rel_path,
                            "action": action or "unknown",
                            "reason": "unknown_action",
                        }
                    )

            now = _utc_now_iso()
            restored: List[Dict[str, str]] = []
            archived: List[Dict[str, str]] = []
            skipped: List[Dict[str, str]] = [dict(entry) for entry in would_skip]
            index_updated = False
            manual_indexes: List[str] = []
            log_appended = 0
            if not dry_run and actions:
                touched_paths: List[str] = []
                prune_dirs: List[Path] = []
                for act in actions:
                    rel_path = act["path"]
                    abs_path = act["abs"]
                    if act["action"] == "restore":
                        _atomic_write_text(abs_path, act["text"])
                        act["backup_abs"].unlink()
                        restored.append({"path": rel_path, "backup": act["backup_rel"]})
                        touched_paths.append(rel_path)
                    else:
                        archive_rel = f"{ARCHIVE_DIR}/{rel_path}"
                        archive_abs = self._safe_abs(archive_rel)
                        if archive_abs.exists():
                            ts_suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                            stem, ext = posixpath.splitext(rel_path)
                            archive_rel = f"{ARCHIVE_DIR}/{stem}-{ts_suffix}{ext}"
                            archive_abs = self._safe_abs(archive_rel)
                        parsed = parse_document(act["text"])
                        if not parsed.fm_error:
                            fm = dict(parsed.frontmatter)
                            fm.update(
                                _server_owned_frontmatter(
                                    status="archived",
                                    archived_at=now,
                                    archived_reason=f"import {clean_id} reverted",
                                    updated_at=now,
                                )
                            )
                            archived_text = dump_document(fm, parsed.body)
                        else:
                            archived_text = act["text"]
                        _atomic_write_text(archive_abs, archived_text)
                        abs_path.unlink()
                        archived.append({"path": rel_path, "archive_to": archive_rel})
                        touched_paths.append(rel_path)
                        prune_dirs.append(abs_path.parent)

                scopes: set[str] = set()
                for rel_path in touched_paths:
                    cur = posixpath.dirname(rel_path)
                    while True:
                        scopes.add(cur)
                        if not cur:
                            break
                        cur = posixpath.dirname(cur)
                index_files: List[Tuple[str, str]] = []
                for sc in sorted(scopes, key=lambda s: (s.count("/"), s)):
                    if sc and not self._safe_abs(sc).is_dir():
                        continue
                    changed, status = self._update_index_for_scope(
                        sc, allow_add_markers=False
                    )
                    if changed:
                        index_updated = True
                        index_files.append(
                            ("index.md" if not sc else f"{sc}/index.md", status)
                        )
                    if status == "skipped_manual_index":
                        manual_indexes.append("index.md" if not sc else f"{sc}/index.md")
                for d in prune_dirs:
                    self._prune_empty_dirs(d)
                bump_bundle_generation(self.bundle)

                manifest["reverted_at"] = now
                manifest["reverted_by"] = agent_name
                manifest["reverted_paths"] = sorted(touched_paths)
                _atomic_write_text(
                    manifest_abs,
                    json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                )
                restored_paths = [str(item["path"]) for item in restored]
                log_summaries = [f"{p} — import {clean_id} revert" for p in restored_paths]
                log_actions = ["OVERWRITE"] * len(restored_paths)
                log_fps: List[Optional[str]] = list(restored_paths)
                for rel, st in index_files:
                    if not self._rel_is_file(rel):
                        continue
                    log_summaries.append(f"{rel} ({st})")
                    log_actions.append("INDEX")
                    log_fps.append(rel)
                log_summaries.append(
                    f"{clean_id}: {len(restored)} restored, {len(archived)} archived"
                )
                log_actions.append("REVERT_IMPORT")
                log_fps.append(None)
                self._append_log_entries(
                    agent_name,
                    "REVERT_IMPORT",
                    log_summaries,
                    actions=log_actions,
                    fingerprint_paths=log_fps,
                )
                log_appended = 1

            return {
                "bundle": self.bundle.name,
                "import_id": clean_id,
                "dry_run": bool(dry_run),
                "would_restore": would_restore,
                "would_archive": would_archive,
                "would_skip": would_skip,
                "restored": restored,
                "archived": archived,
                "skipped": skipped,
                "index_updated": index_updated,
                "index_warning": self._index_manual_warning(manual_indexes),
                "log_entries": log_appended,
            }


def _search_hit_sort_key(hit: Dict[str, Any]) -> Tuple[int, int, str]:
    """Rank hits: exact-only documents first, then score, then update time."""
    return (
        1 if hit.get("match") == "exact" else 0,
        int(hit.get("score", 0)),
        str(hit.get("updated_at", "")),
    )


def paginate_search_hits(
    hits: Sequence[Dict[str, Any]],
    *,
    limit: int = 15,
    offset: int = 0,
) -> Dict[str, Any]:
    """Slice an already-ranked hit list into a page plus pagination metadata.

    ``limit`` is clamped to 1..50 (as before) and ``offset`` to >= 0.
    ``has_more`` tells whether more hits follow the returned page and
    ``next_offset`` is the ``offset`` for the next call (``None`` on the last
    page).
    """
    start = max(0, int(offset))
    clamped_limit = max(1, min(int(limit), SEARCH_LIMIT_MAX))
    total = len(hits)
    page = list(hits[start : start + clamped_limit])
    end = start + len(page)
    has_more = end < total
    return {
        "results": page,
        "count": len(page),
        "total": total,
        "limit": clamped_limit,
        "offset": start,
        "has_more": has_more,
        "next_offset": end if has_more else None,
    }


def _index_words_by_first_char(text: str) -> Dict[str, Sequence[str]]:
    """Group the lowercase words of ``text`` by their first character."""
    buckets: Dict[str, List[str]] = {}
    for word in set(_SEARCH_WORD_RE.findall(text)):
        buckets.setdefault(word[0], []).append(word)
    return buckets


def _fuzzy_token_match(tok: str, words_by_first: Dict[str, Sequence[str]]) -> bool:
    """Lightweight inflection/typo match for one query token.

    Matches when a document word starts with the token's first 6 characters
    (shared stem, e.g. ``työkaluja`` vs ``työkalut``; tokens of >= 5 chars) or
    when a word is within edit distance <= 2 (tokens of >= 7 chars). Only words
    sharing the token's first character are considered.
    """
    if not tok:
        return False
    bucket = words_by_first.get(tok[0])
    if not bucket:
        return False
    if len(tok) >= FUZZY_MIN_PREFIX_TOKEN_LEN:
        stem = tok[:FUZZY_PREFIX_LEN]
        if any(word.startswith(stem) for word in bucket):
            return True
    if len(tok) >= FUZZY_MIN_EDIT_TOKEN_LEN:
        low = len(tok) - FUZZY_MAX_EDIT_DISTANCE
        high = len(tok) + FUZZY_MAX_EDIT_DISTANCE
        for word in bucket:
            if low <= len(word) <= high and _levenshtein_within(
                tok, word, FUZZY_MAX_EDIT_DISTANCE
            ):
                return True
    return False


def _levenshtein_within(a: str, b: str, max_dist: int) -> bool:
    """Return True when the Levenshtein distance of ``a`` and ``b`` is <= max_dist."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return False
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        row_min = i
        ca = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ca == b[j - 1] else 1
            val = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return False
        prev = cur
    return prev[lb] <= max_dist


def _make_snippet(body: str, tokens: Sequence[str], max_len: int = 200) -> str:
    clean = re.sub(r"\s+", " ", body).strip()
    if not clean:
        return ""
    if not tokens:
        return clean[:max_len] + ("…" if len(clean) > max_len else "")
    lower = clean.lower()
    positions = [lower.find(t) for t in tokens if t in lower]
    if not positions:
        # Fuzzy (prefix/typo) hits: anchor the snippet on the shared stem instead.
        stems = [
            t[:FUZZY_PREFIX_LEN]
            for t in tokens
            if len(t) >= FUZZY_MIN_EDIT_TOKEN_LEN and t[:FUZZY_PREFIX_LEN] in lower
        ]
        positions = [lower.find(s) for s in stems]
    idx = min(positions, default=0)
    start = max(0, idx - 50)
    end = min(len(clean), start + max_len)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(clean) else ""
    return f"{prefix}{clean[start:end].strip()}{suffix}"
