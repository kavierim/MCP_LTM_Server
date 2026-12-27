from __future__ import annotations

import hashlib
import os
import posixpath
import re
import tempfile
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, unquote

import yaml

from config import BundleConfig

OKF_VERSION = "0.3"
ARCHIVE_DIR = "_archive"
AUTO_START = "<!-- okf:auto-index:start -->"
AUTO_END = "<!-- okf:auto-index:end -->"
RELATED_HEADING = "## Related"
RESERVED_FILENAMES = frozenset({"index.md", "log.md"})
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


class OKFSecurityError(OKFError):
    """Raised on path traversal, symlink escape, or reserved-path misuse."""


_BUNDLE_LOCKS_GUARD = threading.Lock()
_BUNDLE_LOCKS: Dict[str, threading.Lock] = {}


def get_bundle_lock(bundle: BundleConfig) -> threading.Lock:
    """Return a re-usable lock keyed by normalized resolved directory path."""
    key = bundle.normalized_root
    with _BUNDLE_LOCKS_GUARD:
        lock = _BUNDLE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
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
    return norm == ARCHIVE_DIR or norm.startswith(f"{ARCHIVE_DIR}/")


def _is_reserved_doc_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/").lower()
    if norm == ARCHIVE_DIR or norm.startswith(f"{ARCHIVE_DIR}/"):
        return True
    name = posixpath.basename(norm)
    return name in RESERVED_FILENAMES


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


def _extract_title(frontmatter: Dict[str, Any], body: str, rel_path: str) -> str:
    if isinstance(frontmatter.get("title"), str) and frontmatter["title"].strip():
        return frontmatter["title"].strip()
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    stem = posixpath.basename(rel_path).rsplit(".", 1)[0]
    return stem.replace("-", " ").replace("_", " ").strip() or rel_path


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
    """Filesystem-backed Open Knowledge Format (v0.3) engine."""

    def __init__(self, bundle: BundleConfig, max_file_bytes: int = 512 * 1024):
        self.bundle = bundle
        self.root = bundle.path.resolve()
        self.max_file_bytes = max_file_bytes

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

    def _append_log(self, agent_name: str, action: str, summary: str) -> None:
        """Append an entry to ``log.md`` under its ISO date heading (OKF v0.3 §9).

        ``log.md`` carries no frontmatter; entries sit under ``## YYYY-MM-DD``
        headings with newest dates first.  Legacy files are appended to in place.
        """
        log_path = self._safe_abs("log.md")
        ts = _utc_now_iso()
        today = ts[:10]
        entry = f"- {ts} [{agent_name}] {action} {summary}".rstrip()
        if not log_path.is_file():
            _atomic_write_text(log_path, f"# Change Log\n\n## {today}\n\n{entry}\n")
            return

        existing = self._read_text_limited(log_path)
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

    def _render_dir_index_block(self, scope_rel: str) -> str:
        """Render the auto-managed index block for a given scope ('' = bundle root)."""
        scope_dir = self.root if not scope_rel else self._safe_abs(scope_rel)
        if not scope_dir.is_dir():
            return f"{AUTO_START}\n_Empty scope._\n{AUTO_END}"

        subdirs: List[str] = []
        files: List[Tuple[str, str, str]] = []  # (title, link_href, meta)

        for entry in sorted(scope_dir.iterdir(), key=lambda p: p.name.lower()):
            if entry.name.startswith("."):
                continue
            try:
                _assert_inside_root(self.root, entry)
            except OKFSecurityError:
                continue
            if entry.is_dir():
                if entry.name == ARCHIVE_DIR:
                    continue
                # Include directory only if it contains at least one non-reserved .md file.
                has_md = any(
                    not p.name.startswith(".")
                    and p.name.lower().endswith(".md")
                    and p.name.lower() not in RESERVED_FILENAMES
                    for p in entry.rglob("*.md")
                    if ARCHIVE_DIR not in p.relative_to(self.root).parts[:-1]
                    and not any(part.startswith(".") for part in p.relative_to(self.root).parts)
                )
                if has_md:
                    subdirs.append(entry.name)
            elif entry.is_file() and entry.name.lower().endswith(".md"):
                if entry.name.lower() in RESERVED_FILENAMES:
                    continue
                rel = entry.relative_to(self.root).as_posix()
                try:
                    parsed = parse_document(self._read_text_limited(entry))
                    title = _extract_title(parsed.frontmatter, parsed.body, rel)
                    doc_type = str(parsed.frontmatter.get("type", "note")).strip()
                    desc = str(parsed.frontmatter.get("description", "")).strip()
                except OKFError:
                    title = entry.stem
                    doc_type = "note"
                    desc = ""
                meta = f" (`{doc_type}`)" if doc_type else ""
                if desc:
                    meta += f" — {desc}"
                files.append((title, quote(entry.name, safe="-._~()"), meta))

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

    def _update_index_for_scope(self, scope_rel: str, *, allow_add_markers: bool = False) -> Tuple[bool, str]:
        """
        Update index.md for a single scope.
        If index.md exists WITHOUT auto-index markers, leave it untouched unless allow_add_markers=True.
        Subdirectory index.md files never carry frontmatter (OKF v0.3 §8); existing
        frontmatter on subdirectory indexes is stripped during update.
        Returns (changed, action_status).
        """
        idx_rel = "index.md" if not scope_rel else f"{scope_rel}/index.md"
        idx_path = self._safe_abs(idx_rel)
        new_block = self._render_dir_index_block(scope_rel)

        if idx_path.is_file():
            existing = self._read_text_limited(idx_path)
            base = existing
            if scope_rel:
                base, _stripped = _strip_frontmatter(existing)
            if AUTO_START in base and AUTO_END in base:
                pattern = re.compile(
                    re.escape(AUTO_START) + r".*?" + re.escape(AUTO_END),
                    re.DOTALL,
                )
                updated = pattern.sub(lambda _: new_block, base, count=1)
                if updated != existing:
                    _atomic_write_text(idx_path, updated)
                    return True, "updated"
                return False, "unchanged"
            if not allow_add_markers:
                if base != existing:
                    _atomic_write_text(idx_path, base)
                    return True, "updated"
                return False, "skipped_manual_index"
            sep = "\n\n"
            updated = base.rstrip() + sep + new_block + "\n"
            _atomic_write_text(idx_path, updated)
            return True, "markers_appended"

        title = self.bundle.name if not scope_rel else posixpath.basename(scope_rel)
        body = f"# {title}\n\n{new_block}\n"
        if not scope_rel:
            fm: Dict[str, Any] = {"okf_version": OKF_VERSION, "title": title}
            if self.bundle.description:
                fm["description"] = self.bundle.description
            _atomic_write_text(idx_path, dump_document(fm, body))
        else:
            _atomic_write_text(idx_path, body)
        return True, "created"

    def _update_scope_chain_indexes(self, scope_rel: str) -> Dict[str, Any]:
        """Update index.md for scope_rel and all parent scopes up to root.

        Returns {"index_updated": bool, "manual_indexes": [rel, ...]} where
        manual_indexes lists hand-written index.md files that were left untouched.
        """
        index_updated = False
        manual_indexes: List[str] = []
        cur = scope_rel.strip("/")
        while True:
            scope_dir = self.root if not cur else self._safe_abs(cur)
            if not cur or scope_dir.is_dir():
                changed, status = self._update_index_for_scope(cur, allow_add_markers=False)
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

    # --- Public Read Operations ---

    def browse(self, scope: str = "") -> Dict[str, Any]:
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        if _is_archived_path(norm_scope):
            raise OKFSecurityError("Use okf_search(include_archived=True) to inspect _archive.")
        target_dir = self.root if not norm_scope else self._safe_abs(norm_scope)
        if not target_dir.is_dir():
            if not norm_scope:
                return {
                    "bundle": self.bundle.name,
                    "scope": "",
                    "exists": False,
                    "index": "_Bundle directory does not exist yet (will be created on first write)._",
                    "folders": [],
                    "documents": [],
                    "unindexed_documents": [],
                }
            raise OKFNotFoundError(f"Scope '{norm_scope}' not found in bundle '{self.bundle.name}'.")

        idx_path = target_dir / "index.md"
        index_text = self._read_text_limited(idx_path) if idx_path.is_file() else None
        idx_rel = "index.md" if not norm_scope else f"{norm_scope}/index.md"

        folders: List[str] = []
        documents: List[Dict[str, str]] = []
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
                try:
                    parsed = parse_document(self._read_text_limited(entry))
                    title = _extract_title(parsed.frontmatter, parsed.body, rel)
                    doc_type = str(parsed.frontmatter.get("type", "note"))
                    desc = str(parsed.frontmatter.get("description", ""))
                except OKFError:
                    title, doc_type, desc = entry.stem, "note", ""
                documents.append({"path": rel, "type": doc_type, "title": title, "description": desc})

        indexed: set[str] = set()
        if index_text is not None:
            for _lt, raw_t in iter_markdown_links(parse_document(index_text).body):
                res = _resolve_md_link(idx_rel, raw_t)
                if res:
                    indexed.add(res.lower())
        unindexed_documents = [
            doc["path"] for doc in documents if doc["path"].lower() not in indexed
        ]

        return {
            "bundle": self.bundle.name,
            "scope": norm_scope,
            "exists": True,
            "has_index": index_text is not None,
            "index": index_text if index_text is not None else "",
            "folders": folders,
            "documents": documents,
            "unindexed_documents": unindexed_documents,
        }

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

    def search_all(
        self,
        query: str,
        *,
        scope: str = "",
        doc_type: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        include_archived: bool = False,
        fuzzy: bool = True,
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
        """
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        q = (query or "").strip().lower()
        q_tokens = [tok for tok in q.split() if tok]
        wanted_type = normalize_type(doc_type) if doc_type else None
        wanted_tags = {t.lower() for t in normalize_tags(tags)}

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
    ) -> List[Dict[str, Any]]:
        """Search documents and return one page of ranked hits.

        ``limit`` is clamped to 1..50 (unchanged) and ``offset`` skips that many
        top-ranked hits so results past 50 can be reached. See ``search_all`` for
        the matching rules (``fuzzy`` toggles prefix/edit-distance matching).
        """
        hits = self.search_all(
            query,
            scope=scope,
            doc_type=doc_type,
            tags=tags,
            include_archived=include_archived,
            fuzzy=fuzzy,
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
    ) -> Dict[str, Any]:
        """Like ``search`` but returns a page dict with pagination metadata."""
        hits = self.search_all(
            query,
            scope=scope,
            doc_type=doc_type,
            tags=tags,
            include_archived=include_archived,
            fuzzy=fuzzy,
        )
        return paginate_search_hits(hits, limit=limit, offset=offset)

    def read_log(self, limit: int = 20) -> List[str]:
        """Return log entries newest first, across bullet styles and date headings."""
        clamped = max(1, min(int(limit), 100))
        log_path = self._safe_abs("log.md")
        if not log_path.is_file():
            return []
        raw = self._read_text_limited(log_path)
        body, _ = _strip_frontmatter(raw)
        entries: List[Tuple[str, int, str]] = []
        current_date = ""
        seq = 0
        for line in body.splitlines():
            stripped = line.strip()
            date_heading = re.match(r"^##[ \t]+(\d{4}-\d{2}-\d{2})[ \t]*$", stripped)
            if date_heading:
                current_date = date_heading.group(1)
                continue
            if re.match(r"^#{1,2}[ \t]", stripped):
                current_date = ""
                continue
            if stripped.startswith(("- ", "* ", "+ ")):
                ts_match = re.match(
                    r"^[-*+][ \t]+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", stripped
                )
                sort_key = ts_match.group(1) if ts_match else current_date
                seq += 1
                entries.append((sort_key, seq, stripped))
        entries.sort(key=lambda item: (item[0], item[1]))
        return [entry for _k, _s, entry in reversed(entries[-clamped:])]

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
        if log_path.is_file():
            try:
                log_txt = self._read_text_limited(log_path)
            except OKFError:
                log_txt = ""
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
    ) -> Dict[str, Any]:
        clean_title = (title or "").strip()
        if not clean_title:
            raise OKFError("Title must not be empty.")
        norm_scope = normalize_rel_path(scope, allow_empty=True)
        if _is_archived_path(norm_scope):
            raise OKFSecurityError("Cannot write directly into _archive/.")

        file_stem = slugify(slug if slug else clean_title)
        filename = f"{file_stem}.md"
        if filename.lower() in RESERVED_FILENAMES:
            filename = f"{file_stem}-note.md"
        rel_path = filename if not norm_scope else f"{norm_scope}/{filename}"

        lock = get_bundle_lock(self.bundle)
        with lock:
            bump_bundle_generation(self.bundle)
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
            fm["created_at"] = created_at
            fm["updated_at"] = now

            body = (content or "").replace("\r\n", "\n").replace("\r", "\n")
            if not body.lstrip().startswith("# "):
                body = f"# {clean_title}\n\n{body.lstrip()}"
            if links is not None:
                link_entries = self._build_link_entries(rel_path, links)
                body = _upsert_related_section(body, link_entries)

            rendered = dump_document(fm, body)
            self._check_write_size(rendered)
            _atomic_write_text(abs_path, rendered)
            idx_result = self._update_scope_chain_indexes(norm_scope)
            action = "OVERWRITE" if existing is not None else "WRITE"
            self._append_log(agent_name, action, f"{rel_path} — {clean_title}")

            return {
                "bundle": self.bundle.name,
                "path": rel_path,
                "action": action.lower(),
                "title": clean_title,
                "type": fm["type"],
                "etag": document_etag(rendered),
                "updated_at": now,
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
    ) -> Dict[str, Any]:
        """Update an existing document.

        ``expected_etag`` / ``expected_updated_at`` (both optional, from a
        prior ``read()``) enable optimistic concurrency: if the stored document
        changed since then, ``OKFStaleVersionError`` is raised and nothing is
        written. Omitting them keeps the historical last-write-wins behaviour.
        The response carries the document's new ``etag`` / ``updated_at``.
        """
        if mode not in ("replace", "append"):
            raise OKFError("Invalid mode: expected 'replace' or 'append'.")
        norm_path = normalize_rel_path(rel_path)
        if _is_reserved_doc_path(norm_path):
            raise OKFSecurityError(f"Reserved path cannot be modified via okf_update: '{norm_path}'.")

        lock = get_bundle_lock(self.bundle)
        with lock:
            bump_bundle_generation(self.bundle)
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
            if not str(fm.get("created_at") or "").strip():
                # Backfilled created_at for legacy documents: prefer the file's mtime
                # over the call time so old documents do not look freshly created.
                fm["created_at"] = _iso_from_mtime(abs_path) or now
            fm["updated_at"] = now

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

            rendered = dump_document(fm, body)
            self._check_write_size(rendered)
            _atomic_write_text(abs_path, rendered)
            scope_rel = posixpath.dirname(norm_path)
            idx_result = self._update_scope_chain_indexes(scope_rel)
            self._append_log(agent_name, "UPDATE", f"{norm_path} ({mode})")

            return {
                "bundle": self.bundle.name,
                "path": norm_path,
                "title": new_title,
                "mode": mode,
                "etag": document_etag(rendered),
                "updated_at": now,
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
    ) -> Dict[str, Any]:
        """Move or rename a document inside the bundle.

        Optional ``expected_etag`` / ``expected_updated_at`` (from a prior
        ``read()`` of the source document) guard against moving a document
        that changed since it was read: a mismatch raises
        ``OKFStaleVersionError`` before any file, link, index, or log change.
        The response carries the moved document's new ``etag`` / ``updated_at``.
        """
        src_rel = normalize_rel_path(from_path)
        dst_rel = normalize_rel_path(to_path, expect_md=True)
        if _is_reserved_doc_path(src_rel):
            raise OKFSecurityError(f"Reserved path cannot be moved: '{src_rel}'.")
        if _is_reserved_doc_path(dst_rel):
            raise OKFSecurityError(f"Cannot move document to reserved path: '{dst_rel}'.")

        lock = get_bundle_lock(self.bundle)
        with lock:
            bump_bundle_generation(self.bundle)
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
            moved_etag = document_etag(new_src_text)
            moved_updated_at = _version_updated_at(parsed.frontmatter, src_abs)
            if not parsed.fm_error:
                fm = dict(parsed.frontmatter)
                moved_updated_at = _utc_now_iso()
                fm["updated_at"] = moved_updated_at
                new_src_text = dump_document(fm, parsed.body)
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

            # Commit writes atomically.
            _atomic_write_text(dst_abs, new_src_text)
            src_abs.unlink()
            updated_files: List[str] = []
            for path_obj, rel_str, text_val in pending_updates:
                _atomic_write_text(path_obj, text_val)
                updated_files.append(rel_str)

            index_updated = False
            manual_indexes: List[str] = []

            pruned_dirs: List[str] = []
            old_scope = posixpath.dirname(src_rel)
            if prune_empty:
                idx_result = self._update_scope_chain_indexes(old_scope)
                index_updated = index_updated or idx_result["index_updated"]
                manual_indexes.extend(idx_result["manual_indexes"])
                pruned_dirs = self._prune_empty_dirs(src_abs.parent)

            for sc in (old_scope, posixpath.dirname(dst_rel)):
                idx_result = self._update_scope_chain_indexes(sc)
                index_updated = index_updated or idx_result["index_updated"]
                manual_indexes.extend(idx_result["manual_indexes"])
            self._append_log(agent_name, "MOVE", f"{src_rel} -> {dst_rel}")

            return {
                "bundle": self.bundle.name,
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
            bump_bundle_generation(self.bundle)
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

            archived_to: Optional[str] = None
            if mode == "archive":
                parsed = parse_document(raw)
                if not parsed.fm_error:
                    fm = dict(parsed.frontmatter)
                    now = _utc_now_iso()
                    fm["status"] = "archived"
                    fm["archived_at"] = now
                    fm["updated_at"] = now
                    if reason:
                        fm["archived_reason"] = reason.strip()
                    if redirect_rel:
                        fm["replaced_by"] = redirect_rel
                    # Backfill a missing created_at from the file's mtime (not the archive
                    # call time). updated_at is always the archive timestamp set above (#9).
                    mtime_iso = _iso_from_mtime(abs_path)
                    if mtime_iso and not str(fm.get("created_at") or "").strip():
                        fm["created_at"] = mtime_iso
                    archived_text = dump_document(fm, parsed.body)
                else:
                    archived_text = raw
                assert archive_abs is not None and archive_rel is not None
                _atomic_write_text(archive_abs, archived_text)
                abs_path.unlink()
                archived_to = archive_rel
            else:
                abs_path.unlink()

            updated_files: List[str] = []
            for path_obj, rel_str, text_val in pending_updates:
                _atomic_write_text(path_obj, text_val)
                updated_files.append(rel_str)

            index_updated = False
            manual_indexes: List[str] = []
            pruned_dirs: List[str] = []
            old_scope = posixpath.dirname(norm_path)
            if prune_empty:
                idx_result = self._update_scope_chain_indexes(old_scope)
                index_updated = index_updated or idx_result["index_updated"]
                manual_indexes.extend(idx_result["manual_indexes"])
                pruned_dirs = self._prune_empty_dirs(abs_path.parent)

            idx_result = self._update_scope_chain_indexes(old_scope)
            index_updated = index_updated or idx_result["index_updated"]
            manual_indexes.extend(idx_result["manual_indexes"])
            action = "ARCHIVE" if mode == "archive" else "DELETE"
            detail = norm_path
            if archived_to:
                detail += f" -> {archived_to}"
            if reason:
                detail += f" — {reason.strip()}"
            self._append_log(agent_name, action, detail)

            return {
                "bundle": self.bundle.name,
                "path": norm_path,
                "mode": mode,
                "archived_to": archived_to,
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
        conflict.  Frontmatter archive markers (``status``, ``archived_at``,
        ``archived_reason``) are stripped, ``created_at`` is kept and ``updated_at``
        is bumped to the restore time.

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
            bump_bundle_generation(self.bundle)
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
            if not parsed.fm_error:
                fm = dict(parsed.frontmatter)
                for archived_key in ("status", "archived_at", "archived_reason"):
                    fm.pop(archived_key, None)
                fm["updated_at"] = now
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
            _atomic_write_text(dst_abs, new_src_text)
            src_abs.unlink()
            updated_files: List[str] = []
            for path_obj, rel_str, text_val in pending_updates:
                _atomic_write_text(path_obj, text_val)
                updated_files.append(rel_str)

            idx_result = self._update_scope_chain_indexes(posixpath.dirname(dst_rel))
            self._append_log(agent_name, "RESTORE", f"{src_rel} -> {dst_rel}")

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
                            actions.append(
                                {
                                    "path": idx_rel,
                                    "status": "would_append_markers",
                                    "would_add": _index_block_entries(new_block),
                                    "would_remove": [],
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

                self._append_log(
                    agent_name,
                    "REINDEX",
                    f"{sum(1 for a in actions if a['status'] in ('created','updated','markers_appended'))} index(es) updated, {len(pruned_dirs)} dir(s) pruned",
                )

            return {
                "bundle": self.bundle.name,
                "dry_run": dry_run,
                "actions": actions,
                "pruned_dirs": sorted(pruned_dirs),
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
