# MCP OKF Memory Server

A single-user, multi-bundle **Model Context Protocol (MCP)** memory server backed by plain **Open Knowledge Format (OKF v0.3)** Markdown directories.

Every bundle is just a folder of Markdown files with YAML frontmatter, `index.md`, `log.md`, and **relative Markdown links**—immediately readable and editable in **Obsidian**, **VS Code / Cursor**, **Git**, or any other AI tool.

**Quick links:** [First 5 minutes](#first-5-minutes-quickstart) · [Offline validation](#validating-a-bundle-offline) · [Troubleshooting & error codes](#troubleshooting--error-codes) · [Deploying safely](#deploying-safely) · [OKF v0.3 quick reference](docs/quick-reference.md)

## Key Features

- **Multiple Named OKF Bundles:** Point each bundle to any directory on disk (e.g., inside an Obsidian vault or a repository `docs/` folder).
- **Per-Agent `ro` / `rw` Access Control:** Each agent connects with its own Bearer token and sees only the bundles granted to it—with explicit read-only (`ro`) or read-write (`rw`) permissions.
- **Relative Markdown Links Everywhere:** No `[[wikilinks]]`, no absolute disk paths. Links are POSIX-relative (`../global/note.md`) so code editors, GitHub, and Obsidian graph view all work seamlessly.
- **Optimistic Concurrency:** `okf_read` (and every write response) returns a version handle — `etag` (content hash) and `updated_at`. `okf_update`, `okf_move`, `okf_delete` and `okf_restore` accept optional `expected_etag` / `expected_updated_at` and fail with error code `stale_version` (writing nothing) instead of silently overwriting a document another agent changed.
- **Preview Before Writing (`dry_run`):** `okf_write`, `okf_update`, `okf_move` and `okf_delete` accept `dry_run=true` and return the same payload a real call would (`dry_run: true` plus the predicted `path`/`etag`/`updated_at`/`index_updated`/`incoming_links`/`incoming_files_updated`/`pruned_dirs`/`archived_to`/`outgoing_links_rewritten`) without writing a single byte; validation and `stale_version` preconditions behave exactly like a real call. See [Dry-run previews](#dry-run-previews-dry_run).
- **Safe Reorganization & Cleanup:** `okf_move` rewrites both incoming and outgoing relative links (skipping code blocks), `okf_delete` archives safely under `_archive/` by default (rewriting incoming links to the archived path by default, with optional `replace_links_with` for merging, and always reporting affected sources), `okf_restore` undoes an archive (moves the file back, clears archive frontmatter markers and rewrites links back to the live path), and `okf_audit` reports broken links, stale links to `_archive/`, orphans, duplicates, missing frontmatter, empty directories, and stale docs.
- **Zero Database Runtime:** Pure filesystem storage with atomic writes (`temp` + `os.replace`) and per-directory locking keyed by normalized resolved path.
- **Security Hardening:** Rejects overlapping/nested bundle roots, blocks path traversal and symlink escapes, uses constant-time token comparison (`hmac.compare_digest`), and rejects unresolved `${ENV_VAR}` or duplicate tokens.

## Bundle Layout

```text
<bundle-root>/
├── index.md              # OKF root index (okf_version: "0.3")
├── log.md                # Append-only change log with [agent-name]
├── _archive/             # Safely archived notes (excluded from default search/audit)
├── decisions/
│   ├── index.md
│   └── verilator-5.md
└── note.md
```

Managed sections in `index.md` sit between `<!-- okf:auto-index:start -->` and `<!-- okf:auto-index:end -->`, so human-written intro prose outside those markers is always preserved.

**Index write rule:** every document present in a scope must also be listed in that scope's `index.md`. When an `index.md` has the auto-index marker block, `okf_write`, `okf_update`, `okf_move`, `okf_delete` and `okf_restore` update the block automatically and their responses report `index_updated: true`. A hand-written `index.md` without markers is never modified automatically: those calls return `index_updated: false` plus an `index_warning` telling you to add the entry or run `okf_reindex(add_markers=true)`, and `okf_browse` / `okf_audit` report documents missing from an index under `unindexed_documents`.

**Converting a hand-written index:** run `okf_reindex(add_markers=true, dry_run=true)` first to preview the entries it would add (`would_add`) and remove (`would_remove`) per action — plus `would_add_markers` (the rows the appended marker block will contain) and `would_remove_manual` (hand-written rows that would become duplicates) — then `okf_reindex(add_markers=true, dry_run=false)` to append the marker block. The block is appended **after** existing content, so any old hand-written list remains behind (as duplicates) — remove it, or replace the manual list with the marker block by hand, since `index.md` is a reserved path and cannot be edited via `okf_update`. `okf_audit` reports `index_missing_markers` and `index_stale` so a missing or hand-broken marker block is never silent.

Hidden folders (`.obsidian/`, `.git/`, `.trash/`) are always ignored.

## MCP Tools (16)

| Tool | Access | Purpose |
| :--- | :---: | :--- |
| `okf_bundles` | `ro` | List bundles visible to this agent (`name`, `access`, `default`, `description`) plus per-bundle stats: `document_count` (live documents, same count as `okf_audit`), `archived_count` (documents under `_archive/`), `last_updated` (newest timestamp in the bundle log; `null` when none, never a file-mtime guess) and `log_truncated` (true when the log scan hit its byte budget). Stats come from one memoized, ACL-scoped `bundle_stats()` shared with `okf_audit` |
| `okf_browse` | `ro` | Read `index.md`, list folders/documents, and flag `unindexed_documents` for a bundle scope; `include_body=true` adds each document's `body` and `etag` (see [Batch reads](#batch-reads-okf_read_many-and-okf_browseinclude_bodytrue)) |
| `okf_search` | `ro` | Search across title, tags, description, path, and body (all accessible bundles if `bundle` is omitted); supports Finnish inflection/typo matching, `offset` pagination, and lifecycle/recency filters (`status`, `current`, `updated_since`, `updated_before`). Every hit has a non-empty `updated_at` and an `updated_at_source` (`frontmatter` or `mtime`), so recency sorting always works; hits also carry the raw `status` (null when absent) and `superseded_by` |
| `okf_read` | `ro` | Read full YAML frontmatter, Markdown body, and relative links of a document, plus its version handle (`etag`, `updated_at`) |
| `okf_read_many` | `ro` | Batch `okf_read`: read up to 50 documents from one bundle in a single call; same item shape as `okf_read`, per-path `errors`, `truncated` flag and 1 MiB cap |
| `okf_log` | `ro` | Read `log.md` newest first: legacy raw `entries` plus structured `items` (`seq`, `ts`, `agent`, `action`, `path`, `from_path`, `to_path`, `reason`, `fingerprint`, `raw`); filters `since` / `until` (ISO-8601), `since_seq` (stable cursor), `path_prefix` (matches either side of a move), `action` (incl. `RESTORE`, `INDEX`, `LINKS`, `IMPORT`, `REVERT_IMPORT`, `BASELINE`); `offset` paging with `total`, `has_more`, `next_offset`, `log_truncated` + `resync_required` (true only when a `since_seq` cursor is older than retained log history) |
| `okf_audit` | `ro` | Report broken links, stale links to `_archive/` (`stale_links_to_archive`), orphans, `unindexed_documents`, index marker/staleness issues, frontmatter issues (incl. `missing_created_at`, `missing_updated_at`, `non_canonical_doc_type`, and the archive-marker warnings `archived_status_on_live_document` / `archived_from_status_on_live_document`; opt out of the timestamp/type warnings with `strict_frontmatter=False`), duplicate titles, empty dirs, stale docs, plus out-of-band edit detection (`unlogged_changes` from logged `[size=N sha256=…]` fingerprints) and `log_integrity`. On an `rw` bundle the first audit writes one `BASELINE` entry per path; an `ro` agent never writes |
| `okf_write` | `rw` | Create (or overwrite) a document; updates `index.md` chain and `log.md` (`index_updated` / `index_warning`); returns the new `etag` / `updated_at` and the stored `frontmatter`; accepts lifecycle/provenance `status`, `verified`, `verify`, `stale_after`, `superseded_by` and sets `generated` from the caller; `dry_run=true` previews without writing |
| `okf_update` | `rw` | Replace or append body and/or update frontmatter & `## Related` links (preserves unknown keys; reports `index_updated` / `index_warning`); accepts `status`, `verified`, `verify`, `stale_after`, `superseded_by`; `generated.at` bumps only on a meaningful body change (`updated_at` always bumps); destructive writes snapshot the previous content first (`snapshot` in the response, see [Revision snapshots](#revision-snapshots-okf_history-and-okf_restorerevision)) and an identical replace is a no-op (`changed: false`, no snapshot/log/`updated_at` bump); optional `expected_etag` / `expected_updated_at` guard (`stale_version` on mismatch); returns the new `etag` / `updated_at` and stored `frontmatter`; `dry_run=true` previews without writing |
| `okf_move` | `rw` | Move/rename a document, rewriting incoming **and** outgoing relative links, updating indexes & pruning empty dirs (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard for the source document; returns the moved document's `etag` / `updated_at`; `dry_run=true` previews the rewrites without moving anything |
| `okf_delete` | `rw` | Archive under `_archive/` (default) or hard delete (permanent delete snapshots the removed content first, `snapshot` in the response); archiving records an explicit prior `status` as `archived_from_status`; always reports `incoming_links`; by default (`rewrite_incoming=True`) rewrites incoming links to the archived path, `replace_links_with` redirects them to a live doc instead (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard; `dry_run=true` previews `archived_to`, `incoming_links` and the would-be rewrites without writing |
| `okf_restore` | `rw` | Restore an archived document from `_archive/<path>` back to its original path (or `to_path`); removes `status` / `archived_at` / `archived_reason` / `replaced_by` / `archived_from_status`, restores the prior explicit `status` (and leaves `status` absent when none was set), keeps `created_at`, bumps `updated_at`; reports effective `status` + stored `frontmatter`; existing destination → `conflict` unless `overwrite=true`; rewrites incoming links back (`rewritten_back`) unless `rewrite_incoming=false` (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard. With `revision=<id|revision_path|"latest">` and `path` = a live document, writes that revision snapshot back instead (see [Revision snapshots](#revision-snapshots-okf_history-and-okf_restorerevision)) |
| `okf_history` | `ro` | List a document's revision snapshots newest first: `revisions[]` with `revision`, `revision_path`, `ts`, `size`, `sha256`, `etag`, `agent`, `reason` (`update-replace` / `update-append` / `delete-permanent` / `restore-overwrite`); `limit` clamped 1..100; empty list for a never-updated document; snapshots are not documents and stay out of counts/search/audit |
| `okf_reindex` | `rw` | Rebuild auto-index blocks (dry-run lists `would_add` / `would_remove` entries, and `would_add_markers` / `would_remove_manual` for `add_markers=true`) and prune empty dirs (`dry_run=True` by default) |
| `okf_import` | `rw` | Bulk-import a plain Markdown folder (Obsidian vault, `docs/`) into a scope: adds OKF frontmatter (title from first H1/filename, type, description from first paragraph, timestamps from mtime, server-set `generated` block) while preserving ordinary keys and stripping server-owned/ACL-like keys; whole-batch conflict rejection; refreshes auto-index blocks and `log.md`; dry-run by default with the same response shape (`would_create` / `would_skip` / `conflicts`); returns `import_id`, `manifest_path`, `content_hash` |
| `okf_import_revert` | `rw` | Revert a previous import batch by `import_id`: created documents are archived to `_archive/<path>` (restorable with `okf_restore`), overwritten documents are restored from pre-import backups, files changed since import are skipped; dry-run by default |

Recommended `doc_type` values (canonical lowercase): `concept`, `decision`, `preference`, `howto`, `reference`, `note`, `todo`. See [docs/quick-reference.md](docs/quick-reference.md) for the OKF v0.3 document format: frontmatter fields, reserved files, `_archive/`, auto-index markers, and relative-link rules.

### Archiving and incoming links

- `okf_delete(mode="archive")` always detects live documents that link to the removed path and returns them in `incoming_links` (empty only when no live document linked to it).
- The default `rewrite_incoming=True` rewrites those relative links to the archived copy (`../_archive/<path>`), so they keep resolving and `okf_audit` stays free of `broken_links`; the rewritten files are listed in `incoming_files_updated`. Pass `rewrite_incoming=False` to leave the links untouched (they are still reported in `incoming_links`).
- `replace_links_with="global/new-doc.md"` takes precedence over `rewrite_incoming` and points incoming links at that live document instead (useful when merging notes).
- `okf_audit` classifies any link whose target only exists under `_archive/` — either rewritten to `_archive/...` or still pointing at the old active path — in `stale_links_to_archive` (`source`, `target`, `archived_path`) rather than `broken_links`, so post-archive links are distinguishable from genuine typos.
- `okf_restore(path="_archive/<original-path>")` undoes an archive: the file returns to its original path (or `to_path`), archive frontmatter markers are cleared and live links that point at `_archive/<path>` are rewritten back to the restored path (`rewritten_back`, `incoming_files_updated`), so `stale_links_to_archive` shrinks. Pass `rewrite_incoming=False` to only report `incoming_links`. A destination that already exists (case-insensitive) returns `conflict` and writes nothing unless `overwrite=true`. A `RESTORE` entry is appended to `log.md` under today's date heading.

### Revision snapshots (`okf_history` and `okf_restore(revision=…)`)

`okf_update(mode="replace" | "append")`, `okf_delete(mode="delete")` and an `okf_restore(revision=…)` overwrite snapshot the previous content **before** the write, inside the same bundle lock:

- **Layout:** `_archive/revisions/<path>/<ts>_<sha8>.snapshot` holds the raw previous document bytes, with a sidecar `<ts>_<sha8>.json` `{path, ts, size, sha256, agent, etag, reason}` (`reason` is `update-replace`, `update-append`, `delete-permanent` or `restore-overwrite`). `<sha8>` is the first 8 hex chars of the content SHA-256, so the name is content-addressed and collision-free even within one second.
- **Not documents:** snapshots use `.snapshot` / `.json`, so they never appear in `document_count`, `archived_count`, `okf_search` (with or without `include_archived`), `okf_browse` or `okf_audit` — no extra exclusion rule is needed.
- **No-op guard:** an `okf_update` whose effective content (frontmatter without server timestamps + body) equals the current document writes nothing at all — no snapshot, no log line, no `updated_at` bump — and returns `"changed": false`. Otherwise `"changed": true` and `"snapshot"` carries the new snapshot's metadata (`revision`, `revision_path`, `ts`, `size`, `sha256`, `etag`, `agent`, `reason`); dry-run previews report the same would-be `snapshot` without writing it.
- **Retention:** the newest `server.revisions_keep` snapshots per path are kept (default `5`; `0` disables snapshots). In addition a bundle-level cap prunes the oldest snapshots across paths by sidecar `ts`: at most 500 snapshots / 100 MB per bundle. Pruning runs in the same locked write path and removes both the `.snapshot` and its `.json`.
- **`okf_history(path, bundle=None, limit=20)`** reads the sidecars newest first (the response also carries `count`, `total`, `limit`). A never-updated document returns `revisions: []`. It is read-only: `ro` bundles may call it. If a sidecar is missing or unreadable the snapshot is still listed with its real `size` / `sha256` and a `ts` derived from the filename.
- **`okf_restore(path, revision=<id|revision_path|"latest">, ...)`** writes the snapshot bytes back as the live document using the archive-restore semantics: archive marker frontmatter fields are stripped, `created_at` is kept and `updated_at` is bumped. The current live content is snapshotted first (`reason: "restore-overwrite"`). Replacing an existing document needs an explicit guard: pass `overwrite=true` or an `expected_etag` / `expected_updated_at` matching the live document; without either the call fails with `conflict`, and a stale expectation fails with `stale_version` (nothing is written in both cases). Auto-index files are refreshed and a `RESTORE` log entry is appended as `<revision_path> -> <path> — revision <id> [size=N sha256=<hex>]` (fingerprint of the written document).
- **Log:** each snapshot appends a `SNAPSHOT` entry as `<path> -> <revision_path> — <reason> [size=N sha256=<hex>]` (fingerprint of the snapshot bytes). Both `SNAPSHOT` and the revision `RESTORE` line support `okf_log`'s `action` / `path_prefix` filters.
- **Not snapshotted:** `okf_delete(mode="archive")` (the archive copy is the backup), `okf_write(overwrite=true)` and `okf_move` — their existing recovery paths are unchanged.

### Dry-run previews (`dry_run`)

`okf_write`, `okf_update`, `okf_move` and `okf_delete` accept `dry_run: bool = false` (default `false`, so existing callers are unchanged). With `dry_run=true` the call does everything a real call does — validation, path resolution, link-graph scan, index/prune computation, `etag` / `updated_at` — but writes nothing: no document, `index.md`, `log.md`, `_archive/` copy, directory pruning or link rewrite. The response has the **same keys** as the real call plus `"dry_run": true` (real responses carry `"dry_run": false`), so a preview and the real call that follows are directly comparable:

| Tool | Would-be fields returned in dry-run |
| :--- | :--- |
| `okf_write` | `path`, `action` (`write` / `overwrite`), `title`, `type`, `etag`, `updated_at`, `index_updated`, `index_warning` |
| `okf_update` | `path`, `title`, `mode`, `etag`, `updated_at`, `index_updated`, `index_warning` |
| `okf_move` | `from_path`, `to_path`, `outgoing_links_rewritten`, `incoming_files_updated`, `pruned_dirs`, `etag`, `updated_at`, `index_updated`, `index_warning` |
| `okf_delete` | `path`, `mode`, `archived_to`, `rewrite_incoming`, `links_redirected_to`, `incoming_rewrite_target`, `incoming_links`, `incoming_files_updated`, `pruned_dirs`, `index_updated`, `index_warning` |

- Preconditions and errors behave exactly like a real call: `exists` (`okf_write` duplicate without `overwrite`), `conflict` (`okf_move` destination), `not_found`, `stale_version` (`expected_etag` / `expected_updated_at` are checked against the stored document), `access_denied` / reserved paths and size limits are returned identically, and nothing is written on failure. A preview that succeeds therefore predicts what the real call will do when the flag is dropped.
- `index_updated` / `index_warning` are predicted from the would-be document set (auto-index refresh for the affected scope chain and parents; a hand-written `index.md` is still skipped with its warning), `pruned_dirs` lists the empty directories the call would remove, `archived_to` is the archive target `okf_delete` would use (including a timestamp suffix when that archive path is already occupied), and `etag` / `updated_at` are the version handle the real call would return.
- Example — what happens if I archive this note?

  ```json
  {"bundle": "notes", "dry_run": true, "path": "decisions/old.md", "mode": "archive",
   "archived_to": "_archive/decisions/old.md", "rewrite_incoming": true,
   "links_redirected_to": null, "incoming_rewrite_target": "_archive/decisions/old.md",
   "incoming_links": ["decisions/new.md"], "incoming_files_updated": ["decisions/new.md"],
   "pruned_dirs": [], "index_updated": true, "index_warning": null}
  ```

  Nothing on disk changed: run the same call without `dry_run` (or with `dry_run=false`) to apply it.
- `okf_reindex` keeps its own convention (`dry_run=true` by default, `actions` with `would_add` / `would_remove`). `okf_restore` does not accept `dry_run` yet.

### Optimistic concurrency (`expected_etag` / `expected_updated_at`)

Multiple agents may write to the same `rw` bundle. Without a precondition, `okf_update` / `okf_move` / `okf_delete` / `okf_restore` are last-write-wins. To detect that another agent changed a document since you read it, `okf_read` returns a **version handle** (also included in `okf_write` / `okf_update` / `okf_move` / `okf_restore` responses):

| Field | Format | Meaning |
| :--- | :--- | :--- |
| `etag` | `sha256:<16 hex>` | SHA-256 (first 16 hex chars) of the stored file text (frontmatter + body). Changes on **any** edit, including two writes inside the same second — the preferred precondition. |
| `updated_at` | `YYYY-MM-DDTHH:MM:SSZ` | Effective version timestamp: frontmatter `updated_at`, else `created_at`, else the file's mtime. 1-second resolution, so it cannot see two writes within one second. |

- Pass `expected_etag=<doc.etag>` and/or `expected_updated_at=<doc.updated_at>` to `okf_update`, `okf_move` (source document), `okf_delete` or `okf_restore` (archived copy). When both are given, both must match.
- A mismatch returns an MCP error (`isError: true`) and **writes nothing at all** — no document, `index.md`, or `log.md` change:

  ```json
  {"error": {"code": "stale_version", "message": "Stale version for 'notes/plan.md': expected_etag 'sha256:…' != current etag 'sha256:…'. The document changed since it was read: re-read it (okf_read) and retry with the current 'etag' / 'updated_at'."}}
  ```

  Re-read the document and retry with the fresh handle. (Other error codes: `access_denied`, `not_found`, `exists`, `conflict`, `validation`.)
- Omitting both parameters — or passing `null`/blank — keeps the previous last-write-wins behaviour, so existing callers are unchanged.
- `okf_write` is unchanged: it still refuses to replace an existing document unless `overwrite=true`.

### Search (`okf_search`)

Each query token must match (AND); matching is per field with exact substring hits first (weights: title 8, tags 6, description 4, path 3, body 2).

- **Finnish inflection / typos (`fuzzy=True`, default):** a token with *no* exact hit may still match when a document word starts with the token's first 6 characters (e.g. `työkaluja` → `Työkalut`, tokens of ≥ 5 chars) or when a word is within Levenshtein distance ≤ 2 (tokens of ≥ 7 chars). Fuzzy hits use clearly lower weights (4/3/2/1/1) and are flagged with `"match": "fuzzy"`; documents that matched every token exactly always rank first and keep their previous scores. Pass `fuzzy=False` for exact-substring-only matching.
- **Pagination:** `limit` is clamped to 1..50. The response carries `count`, `total`, `offset`, `limit`, `has_more` and `next_offset`; call again with `offset=<next_offset>` while `has_more` is true to reach results past 50.
- **Lifecycle filter (`status`, `current`):** `status` matches the **effective** status per OKF v0.3 §5.4 — an absent (or blank) `status` key means `stable`, so `status="stable"` matches both explicit `stable` and no-status documents. A comma-separated list is a union (`status="draft,stable"`); valid values are `draft`, `stable`, `deprecated` and `archived`, anything else is a `validation` error. Unknown stored values (e.g. a hand-written `status: Reference`) are **not** `stable` and never match `stable`; archived documents (under `_archive/` or carrying `status: archived`) are `archived` and only match `status="archived"` with `include_archived=true`. `current=true` is the "current knowledge" shortcut: only effective `stable` documents (excludes `draft`, `deprecated`, unknown values and archived) and it never substitutes a `superseded_by` replacement. Both are opt-in — without them the result set is unchanged.
- **Recency filter (`updated_since`, `updated_before`):** inclusive ISO-8601 date or datetime bounds (UTC) compared against each document's effective `updated_at` — the same value the hit returns (frontmatter `updated_at` → `created_at` → file `mtime` fallback, see `updated_at_source`), so documents without frontmatter timestamps are comparable too. A date-only value resolves to `00:00:00Z` of that day (`updated_since="2026-11-10"` keeps everything from `2026-11-10T00:00:00Z` onwards; `updated_before="2026-11-10"` keeps everything up to and including `2026-11-10T00:00:00Z`). Invalid values are a `validation` error. All filters combine (AND) and are applied before paging, so `total` / `has_more` reflect the filtered set.
- **Hit fields:** each hit carries the raw stored `status` (`null` when absent — display it per §11.2) and the raw `superseded_by` (or `null`) alongside the existing fields (`bundle`, `path`, `type`, `title`, `description`, `tags`, `updated_at`, `updated_at_source`, `archived`, `snippet`, `score`, `match`).

### Change log (`okf_log`)

`okf_log(bundle, limit=20, offset=0, since=None, until=None, since_seq=None, path_prefix=None, action=None)` reads `log.md` newest first.

- **Raw + structured:** `entries` is the legacy list of raw lines; `items` adds structured dicts `{seq, ts, agent, action, path, from_path, to_path, reason, fingerprint, raw}` (missing parts are `null`).
- **Fingerprints:** every new line that names a file on disk ends with `[size=N sha256=<hex>] [seq=N]` — the file's exact byte size and SHA-256 of the file bytes at the time the entry was written (the suffix sits directly before `[seq=N]`; legacy lines have no suffix and parse with `fingerprint: null`). `fingerprint` in `items` is `{size, sha256}`. `ARCHIVE`/`DELETE` entries carry no fingerprint (the live file is gone). The server logs an `INDEX <path> (<status>)` entry for every `index.md` it rewrites and a `LINKS <path>` entry for every document whose links it rewrote, so every server-side write is fingerprinted per path. A `SNAPSHOT` entry's fingerprint is the snapshot bytes (the pre-write content of its `path`), and the destructive write that follows always logs the live file's new fingerprint with a higher `seq`, so the newest fingerprint for a path is always the current server-written content.
- **`seq` cursor:** each new log line ends with `[seq=N]`, a per-bundle monotonic counter derived under the bundle lock from the existing log, so it survives restarts. `since_seq=N` returns only entries with `seq > N` — reliable even when several entries share the same second-resolution timestamp. Legacy lines without `[seq=N]` get sequential numbers derived from their chronological position.
- **Filters:** `since` / `until` are inclusive ISO-8601 date or datetime bounds compared against the entry timestamp (falling back to its `## YYYY-MM-DD` heading date; a date-only `until` covers the whole day). `path_prefix` matches `path`, `from_path` or `to_path`, so both sides of a `MOVE`/`RESTORE` match and a moved document keeps its provenance. `action` is case-insensitive (`WRITE`, `OVERWRITE`, `UPDATE`, `MOVE`, `ARCHIVE`, `DELETE`, `RESTORE`, `SNAPSHOT`, `REINDEX`, `INDEX`, `LINKS`, `IMPORT`, `REVERT_IMPORT`, `BASELINE`).
- **Paging and truncation:** `limit` is clamped to 1..100 and applied after filters along with `offset`. The response carries `total` (matched entries), `count`, `offset`, `limit`, `has_more`, `next_offset`, `log_truncated` and `resync_required`. `has_more` / `next_offset` simply mean another page exists — even with more pages `log_truncated` and `resync_required` are `false`. They become `true` only when `since_seq` is explicitly given and earlier entries are no longer present (the log's retained window starts above seq 1 and `since_seq` is below `min_retained_seq - 1`, i.e. history was trimmed, or no seqs are parseable); the caller should then reload without `since_seq`.

### Out-of-band edits and log integrity (`okf_audit`)

`okf_audit` reports edits made outside the server (a text editor, git, rsync) without any mtime heuristics — it compares each live document's and `index.md`'s disk fingerprint (`size` + SHA-256 of the file bytes) with the newest fingerprint logged for that path:

| Field | Meaning |
| :--- | :--- |
| `unlogged_changes` | List of `{path, reason}`. `hand_edited` — a document whose disk fingerprint differs from its newest logged one; `reserved_file` — the same for a reserved `index.md`; `never_logged` — a file that exists on disk but has no logged fingerprint at all (dropped in by hand). `log.md` itself is excluded (an entry cannot fingerprint the file it is appended to) and so is `_archive/`. |
| `unlogged_audit_skipped` / `unlogged_audit_skipped_reason` | `true` + reason when no comparison is made: `baseline_initialized` (first audit wrote the baseline), `no_baseline` (read-only agent, no baseline to write), `no_baseline_in_window` (retained log window starts above seq 1 and has no `BASELINE` entry), `log_truncated` (log scan hit its byte budget or the log is unreadable). `unlogged_changes` is `[]` in those cases. |
| `unlogged_baseline_written` | Number of `BASELINE` entries written by this call (`0` when none). On an `rw` bundle the first audit writes one `BASELINE <path>` entry per live document and `index.md` in a single locked append, continuing `max(seq)+1` (never resetting seq); later hand edits then surface as `hand_edited` / `reserved_file`. |
| `log_integrity` | Structural view of `log.md`: `total_records`, `explicit_seq_count` (lines that really carry `[seq=N]`; legacy lines get synthetic seqs per parse), `max_seq`, `window_min_seq`, `seq_gaps` (missing numbers inside `window_min_seq..max_seq`; `seq_gaps_truncated` when the span is absurdly large), `seq_missing_count`, `duplicate_seq`, `malformed` (lines with `[seq=` that do not parse), `hand_edited` (bullets with an inline timestamp but no `[agent] ACTION`), `log_truncated`, `baseline_present`. |

Deletion signal in `log_integrity`: on a fully explicit log both `seq_gaps` and `max_seq > total_records` catch a removed line; on a **mixed** log (legacy lines without `[seq=N]` next to explicit ones) synthetic numbers refill the lowest free slots, so the reliable signal is `max_seq > total_records` (equivalently `seq_missing_count > 0`). Deleting only the newest line(s) is not detectable from the log alone. Numbers below `window_min_seq` are treated as rotated away, not as deletions. Log retention/rotation must keep `BASELINE` lines; if it drops them, audit falls back to `unlogged_audit_skipped: true` + `no_baseline_in_window` instead of flagging every path as `never_logged`.

Reconciling an out-of-band edit: either accept the new content (a normal `okf_update` logs it, or re-baseline by deleting the `BASELINE` lines in a controlled way and auditing again) or revert the file from git. A hand-edited `index.md` that was converted to server ownership is repaired by `okf_reindex(dry_run=false)` — the rewrite logs an `INDEX` entry with the new fingerprint, so the next audit is clean.

### Batch reads (`okf_read_many` and `okf_browse(include_body=true)`)

`okf_browse` returns document metadata only, so loading a whole bundle used to cost one `okf_read` call per document. Two backward-compatible shortcuts load everything in one round-trip:

- **`okf_read_many(bundle, paths=[...], max_bytes=1048576)`** — batch `okf_read`. `items` holds one entry per readable path, in request order, with the exact same shape as an `okf_read` result (`bundle`, `path`, `title`, `frontmatter`, `frontmatter_error`, `body`, `links`, `etag`, `updated_at`), so a 17-document bundle is one call instead of 17. Duplicate paths are read once (first occurrence wins). A missing, denied, reserved or unreadable path never fails the call: it produces an entry in `errors` — `{"path": ..., "code": "not_found" | "access_denied" | "validation", "message": ...}` — while the other items are still returned.
- **`okf_browse(bundle, scope="", include_body=true, max_bytes=1048576)`** — each `documents` entry gains `body` (the Markdown body) and `etag` (the same version handle as `okf_read`), so browse + read collapses into one call. An entry whose body did not fit the cap keeps its metadata and `etag` but carries `"body": null`; the response then adds `"truncated": true`. With `include_body=false` (the default) the response is unchanged.

Guards (both tools):

| Limit | Value | Behaviour on overflow |
| :--- | :--- | :--- |
| Paths per call | 50 (`okf_read_many`) | only the first 50 paths are processed; extras appear in `errors` with code `limit_exceeded`; `truncated: true` |
| Serialized payload | `max_bytes`, default and hard cap `1048576` (1 MiB); values are clamped to `1..1048576` | whole items that do not fit are skipped and reported in `errors` with code `truncated` (for `okf_browse`: `body: null`); `truncated: true`; the subset is deterministic for the same request |

Both tools are read-only with the same ACL as `okf_read` (bundle must be granted to the agent; `ro` is enough; ungranted bundle → top-level `not_found` error), apply the same per-path rules as `okf_read` (normalization, traversal/bundle-escape rejection, reserved names, `_archive/` visibility, per-file size limit), and write nothing — no `log.md` or `index.md` entry. `okf_read_many` also reports `count` and `limits` (`{max_paths, max_bytes}`).

Example:

```json
okf_read_many(bundle="notes", paths=["deployment-checklist.md", "global/use-uv.md", "missing.md"])
{
  "bundle": "notes",
  "count": 2,
  "items": [{"path": "deployment-checklist.md", "...": "same fields as okf_read"}, {"path": "global/use-uv.md", "...": "..."}],
  "errors": [{"path": "missing.md", "code": "not_found", "message": "Document 'missing.md' not found in bundle 'notes'."}],
  "truncated": false,
  "limits": {"max_paths": 50, "max_bytes": 1048576}
}
```

### Bulk import (`okf_import`)

`okf_import(source_dir, bundle=None, scope="", doc_type="note", overwrite=False, dry_run=True, import_id=None)` converts an existing Markdown tree (Obsidian vault, `docs/` folder) into OKF documents in one call:

- **Source path:** relative paths resolve inside the bundle root (`""` = the bundle root itself). An absolute path must resolve inside the bundle root or inside one of the directories listed in `server.import_roots` in `config.yaml`; anything else fails with `access_denied`. Hidden folders (`.obsidian/`, `.git/`), `_archive/`, reserved names (`index.md`, `log.md`), non-Markdown files, and all symlinks are never imported.
- **Destination:** the source folder structure is mirrored under `scope` (e.g. `scope="notes"` + `vault/daily/2026-01-01.md` → `notes/daily/2026-01-01.md`). Destination paths go through the same path/reserved/`_archive/`/symlink checks as the write tools.
- **Per file:** ordinary frontmatter keys (tags, aliases, custom fields) are preserved; server-owned keys (`status`, `archived_at`, `archived_reason`, `replaced_by`, `archived_from_status`, `generated`, `created_at`, `updated_at`, `import_id`, `verified`, `stale_after`, `superseded_by`) and identity/ACL/lifecycle-like keys are stripped (listed per file in `stripped_keys`). Missing fields are derived — `title` from the first H1 or the filename, `type` from `doc_type` (default `note`, existing types normalized to canonical lowercase), `description` from the first prose paragraph, `created_at` / `updated_at` from the file's mtime in UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) — and a server-set `generated` block (`{by: "process:<agent>", at: <file mtime or import time>}`) is added. The body is kept verbatim. Source YAML is parsed with `yaml.safe_load`; files with invalid frontmatter are skipped (`invalid_frontmatter`).
- **Conflicts (hard rule):** an existing destination is never overwritten without `overwrite=True`. Any conflict — existing path, case-insensitive duplicate target, or a blocked path — rejects the **whole batch** with error code `conflict` and writes nothing; the error `details` carry the same response shape as the dry run (`would_create` / `would_overwrite` / `would_skip` / `conflicts`). With `overwrite=True` the existing document's `created_at` is kept and `updated_at` is bumped to the import time.
- **Determinism and batch identity:** files are planned in deterministic path order (case-insensitive). `content_hash` is the SHA-256 of the sorted `path + source SHA-256` lines, so the same input always produces the same hash. `import_id` names the batch (1–64 letters, digits, `_` or `-`); when omitted it is generated. A real run stores `_archive/imports/<import_id>.json` (returned as `manifest_path`) with per-file hashes and pre-import backups for overwritten files.
- **Dry run (default):** returns the same response shape as a real run — `would_create` / `would_overwrite` / `would_skip` / `conflicts` plus empty `created` / `overwritten` / `skipped` — writes nothing, and surfaces validation/conflict/`access_denied` errors exactly like a real run. A real run (`dry_run=False`) returns `created` / `overwritten` / `skipped`, refreshes the auto-index block of every touched folder (and parent scopes), and appends one `IMPORT` entry per document to `log.md` (`log_entries`).
- **Undo:** `okf_import_revert(import_id, bundle=None, dry_run=True)` reverts a batch: created documents move to `_archive/<path>` (archive markers added, recoverable with `okf_restore`), overwritten documents return from their pre-import backups, and files changed since the import are skipped (`modified_since_import`) rather than clobbered. A batch can be reverted once; indexes are refreshed and a `REVERT_IMPORT` entry is logged.
- **Typical onboarding:** put the vault path in `server.import_roots`, run `okf_import(source_dir="<vault>", scope="", dry_run=True)`, review the plan (and any `would_skip` / `stripped_keys`), then call it again with `dry_run=False` and the same `import_id`. The resulting bundle has indexed documents, timestamps, and no `okf_audit` frontmatter/timestamp warnings.

### Lifecycle and provenance frontmatter (#48)

OKF v0.3 §5 lifecycle/provenance fields are writable through the normal write tools instead of hand edits:

- **`okf_write` / `okf_update` parameters:** `status` (`draft` | `stable` | `deprecated`; `archived` is rejected — `okf_delete(mode="archive")` owns it; absent means implicit `stable`), `verified` (one `{by, at}` mapping or a list; `by` is an OKF §7 actor string such as `human:<id>` / `team:<id>` / `process:<id>` / `<producer>/<version>`, `at` is an RFC 3339 timestamp and defaults to the server clock), `verify=true` (appends one event `{by: "process:<agent>", at: <server clock>}` from caller identity + server clock; the client cannot choose its `at`), `stale_after` (RFC 3339 timestamp or date) and `superseded_by` (single concept path). On `okf_update`, `""` clears `status` / `stale_after` / `superseded_by` and `verified=[]` clears `verified`; omitted (`None`) fields are left untouched; `verified` replaces the stored list while `verify=true` appends to it.
- **`generated` is server-owned:** on create (`okf_write`, `okf_import`) the server writes `generated: {by: "process:<agent>", at: <server clock>}`; `generated` is not a tool parameter and is never taken from client frontmatter (import strips it). On `okf_update` it bumps `generated.at`/`generated.by` **only when the body content meaningfully changed** (whitespace-normalized comparison) — whitespace-, format- or metadata-only edits keep `generated.at` so existing verification events stay current (§5.2/§5.3), while `updated_at` still bumps on every real write.
- **Archive remembers the prior status:** `okf_delete(mode="archive")` stores `archived_from_status` only when the live document actually carried a `status`; `okf_restore` restores that value, and when the prior state was unset (implicit `stable`) it removes the `status` key entirely rather than writing `status: stable`. `okf_audit` warns `archived_status_on_live_document` / `archived_from_status_on_live_document` when archive markers survive on a live document.
- **Responses:** `okf_write`, `okf_update` and `okf_restore` echo the stored frontmatter under `frontmatter`; `okf_restore` also reports the effective `status`. See [docs/quick-reference.md](docs/quick-reference.md) for the full field table.

## Setup

1. Create a virtual environment and install dependencies:

   **Linux / macOS**
   ```bash
   uv venv
   source .venv/bin/activate
   uv pip install -r requirements.txt
   ```

   **Windows (PowerShell)**
   ```powershell
   uv venv
   .\.venv\Scripts\Activate.ps1
   uv pip install -r requirements.txt
   ```

   `pyproject.toml` (`[project]`) is the single source of truth for the version, `requires-python` (`>=3.11`) and dependencies. `requirements.txt` is kept in sync as a compatibility file for the commands above; a unit test parses both files and fails if their dependency sets drift. `[tool.uv] package = false` means `uv run ...` works directly from the checkout without building or installing the project.

2. Copy `.env.example` → `.env` and `config.example.yaml` → `config.yaml`.

3. Define strong random tokens in `.env` and configure your bundle paths & per-agent `ro`/`rw` grants in `config.yaml`. Changes to `config.yaml` hot-reload automatically on the next request; `.env` values are read at server startup, so restart the server after changing tokens.

4. Start the server:
   ```bash
   uv run uvicorn server:app --host 0.0.0.0 --port 8765
   ```
   Use `--host 127.0.0.1` for local-only access (see [Deploying safely](#deploying-safely)). `uv run python server.py` uses `server.host` / `server.port` from `config.yaml` instead of these command-line values.

   Verify it is up with the unauthenticated health endpoint:
   ```bash
   curl http://127.0.0.1:8765/health
   ```
   ```json
   {"status":"online","transport":"streamable-http","storage":"okf","okf_version":"0.3","server_version":"0.4.0","started_at":"2026-12-27T15:00:00Z","schema_hash":"sha256:d87dd79a6e7d76d6","contract_hash":"sha256:e2c7eba053673e5d"}
   ```
   `GET /health` stays unauthenticated and returns only server-level scalars/ids (no bundle paths or document names). The four historical keys keep their exact values; the new fields are:
   - `server_version` — public release number read from `pyproject.toml` (`[project].version`) at startup; also sent as the MCP `initialize` `serverInfo.version`.
   - `started_at` — process start time, ISO 8601 UTC (one startup boundary shared with the hashes).
   - `schema_hash` — `sha256:` + first 16 hex of the canonical JSON (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, UTF-8) of the sorted `tools/list` entries projected to `{name, description, inputSchema}`. Compute the same hash from your cached `tools/list` and compare it with one call to detect a stale client tool cache.
   - `contract_hash` — the same canonical form on `{name, inputSchema}` only: a breaking-change signal that ignores description edits.

   Both hashes are computed once at startup (values change whenever the tool list changes; the example shows the 12-tool server). Set `HEALTH_DETAIL=full` to additionally return `git_sha`, `git_branch` and `build_date`; by default those build details are omitted.

5. Connect your MCP client (the server speaks **Streamable HTTP** at `/mcp` with Bearer token auth; the legacy SSE transport has been removed):
   ```json
   {
     "servers": {
       "okf-memory": {
         "type": "http",
         "url": "http://127.0.0.1:8765/mcp",
         "headers": {
           "Authorization": "Bearer YOUR_AGENT_TOKEN"
         }
       }
     }
   }
   ```

   For Hermes Agent, add the server under `mcp_servers` in `~/.hermes/config.yaml` (or via `hermes mcp add`):
   ```yaml
   mcp_servers:
     okf-memory:
       url: "http://<host>:8765/mcp"
       headers:
         Authorization: "Bearer ${OKF_TOKEN_AGENT_A}"
   ```

   Quick `curl` check (initialize returns an `Mcp-Session-Id` response header used by later requests):
   ```bash
   curl -i -X POST http://127.0.0.1:8765/mcp \
     -H "Authorization: Bearer <TOKEN>" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'
   ```

   `POST /mcp` carries JSON-RPC requests and notifications, `GET /mcp` opens the optional server-to-client event stream, and `DELETE /mcp` terminates the session. The old SSE endpoint (`/mcp/sse`) no longer exists.

## First 5 minutes (Quickstart)

A minimal one-bundle, one-agent path from an empty checkout to the first document.

1. Put one token in `.env` (copied from `.env.example`):
   ```dotenv
   OKF_CONFIG_PATH=config.yaml
   OKF_TOKEN_AGENT_A=YOUR_AGENT_TOKEN
   ```
   Replace `YOUR_AGENT_TOKEN` with a long random secret (for example from a password manager or `openssl rand -hex 32`); never commit `.env`.

2. Put this minimal `config.yaml` in the project root:
   ```yaml
   server:
     host: "127.0.0.1"
     port: 8765
   bundles:
     notes:
       path: "./vault/notes"
       description: "Personal notes and decisions"
   agents:
     agent-a:
       token: "${OKF_TOKEN_AGENT_A}"
       default_bundle: "notes"
       bundles:
         notes: "rw"
   ```
   `./vault/notes` does not have to exist yet: the bundle directory is created on the first write, together with the root `index.md` and `log.md`. Before that, `okf_browse` returns `exists: false` with an explanatory `index` note instead of an error.

3. Start the server and check health:
   ```bash
   uv run uvicorn server:app --host 127.0.0.1 --port 8765
   ```
   ```bash
   curl http://127.0.0.1:8765/health
   # {"status":"online","transport":"streamable-http","storage":"okf","okf_version":"0.3","server_version":"0.4.0","started_at":"2026-12-27T15:00:00Z","schema_hash":"sha256:d87dd79a6e7d76d6","contract_hash":"sha256:e2c7eba053673e5d"}
   ```
   The health payload is documented in [Setup](#setup); `schema_hash`/`contract_hash` let a client tell whether its cached tool list is stale without a full `tools/list` round-trip.

4. Connect your MCP client to `http://127.0.0.1:8765/mcp` with your token:
   ```json
   {
     "servers": {
       "okf-memory": {
         "type": "http",
         "url": "http://127.0.0.1:8765/mcp",
         "headers": {
           "Authorization": "Bearer YOUR_AGENT_TOKEN"
         }
       }
     }
   }
   ```
   Other client formats (including Hermes Agent) are shown in [Setup](#setup).

5. Exercise the core calls. `bundle` can be omitted for `okf_write` and `okf_audit` here because `agent-a` has `default_bundle: "notes"`; `okf_read` takes `bundle` explicitly.

   Write a document:
   ```
   okf_write(title="Deployment checklist", content="1. Pull\n2. Run tests", doc_type="howto", tags=["ops"])
   ```
   ```json
   {
     "bundle": "notes",
     "path": "deployment-checklist.md",
     "action": "write",
     "title": "Deployment checklist",
     "type": "howto",
     "etag": "sha256:0123456789abcdef",
     "updated_at": "2026-01-01T12:00:00Z",
     "index_updated": true,
     "index_warning": null
   }
   ```
   `path` is derived from `title` (or `slug`). `index_updated: true` means the auto-index block in `index.md` was created/refreshed; `index_warning` names hand-written indexes that were skipped. Keep `etag` / `updated_at` as the version handle for `expected_etag` / `expected_updated_at` on later concurrent edits.

   Read it back:
   ```
   okf_read(bundle="notes", path="deployment-checklist.md")
   ```
   Expect `frontmatter` (`type`, `title`, `tags`, `created_at`, `updated_at`), `body` (containing the `# Deployment checklist` heading), `links`, and the same `etag` / `updated_at`.

   Audit the bundle:
   ```
   okf_audit()
   ```
   Expect `document_count: 1` and empty finding lists (`broken_links`, `stale_links_to_archive`, `orphans`, `unindexed_documents`, `index_missing_markers`, `index_stale`, `frontmatter_issues`, `duplicate_titles`, `empty_dirs`, `stale_documents`).

## Testing

With the project virtual environment active (or via `uv run`):

```bash
uv run python -m unittest discover -s test -v
```

Directly from the virtual environment:

```bash
.venv/bin/python -m unittest discover -s test -v        # Linux / macOS
.venv\Scripts\python -m unittest discover -s test -v    # Windows (PowerShell or cmd)
```

Protocol-level end-to-end smoke test: boots an isolated `uvicorn server:app` on a random `127.0.0.1` port with a temporary config, temporary bundles and placeholder tokens, then exercises HTTP/auth, ACLs (`ro`/`rw`/guest), CRUD, move/archive links, indexes, audit, search (fuzzy/pagination), ETag concurrency and the change log over real Streamable HTTP MCP. Exits non-zero on any failure.

```bash
.venv/bin/python scripts/e2e_smoke.py
```

## Validating a bundle offline

`scripts/validate_okf.py` is a standalone OKF v0.3 format linter (Python standard library + PyYAML, no server imports) for hand-edited or generated bundles. It checks that every frontmatter block is a YAML mapping, validates `generated`/`verified`/`stale_after`/`superseded_by` shapes and the §8/§9 rules for root `index.md`, subdirectory `index.md`, and `log.md`, and reports broken or escaping in-bundle links as warnings (links inside fenced code blocks and inline code are ignored). Documents under `_archive/` are skipped by default because archived notes carry `status: archived` and may omit `description`; pass `--archive` to include them.

```bash
.venv/bin/python scripts/validate_okf.py                 # validates ./vault
.venv/bin/python scripts/validate_okf.py path/to/bundle  # explicit bundle root
.venv/bin/python scripts/validate_okf.py path/to/bundle --archive
```

It prints `concepts`, `errors`, and `warnings` counts plus one line per finding, and exits `0` when there are no errors, `1` when any error is found, and `2` if the bundle root does not exist. Unlike `okf_audit` (server-side maintenance report: orphans, stale docs, index markers), this script is a pure format linter and runs without a running server.

## Troubleshooting & error codes

### HTTP (transport) errors

| Status | Response `detail` | Cause | Fix |
| :--- | :--- | :--- | :--- |
| `401` | `Missing Bearer token`, `Invalid Authorization scheme`, `Token missing`, `Invalid header encoding` | `/mcp` request without a usable `Authorization: Bearer <token>` header | Send `Authorization: Bearer YOUR_AGENT_TOKEN`; check header spelling and that the token is not blank. |
| `403` | `Invalid credentials` | Bearer token does not match any active agent profile | Check the token in `.env` and in the client. After editing `.env`, restart the server (`.env` is read at startup). Check server logs for `Agent '...' skipped` (unresolved `${VAR}` reference or empty token). |
| `404` | (FastAPI default) | Unknown path, including the removed legacy SSE endpoint `/mcp/sse` | Use Streamable HTTP at `POST /mcp` (plus `GET`/`DELETE /mcp`); there is no SSE transport anymore. |
| `503` | `Server configuration error` | `config.yaml` is missing or invalid when an authenticated request arrives | Fix `config.yaml` or restore the previous version; the server log contains the `ConfigError` message. `/health` still returns 200. |

### MCP tool errors

When a tool fails it returns an MCP error result (`isError: true`) whose payload is `{"error": {"code": "...", "message": "..."}}`:

| Code | Typical cause | Fix |
| :--- | :--- | :--- |
| `access_denied` | Write-class tool (`okf_write`, `okf_update`, `okf_move`, `okf_delete`, `okf_restore`, `okf_reindex`, `okf_import`, `okf_import_revert`) on a bundle granted `ro`; targeting reserved paths (`index.md`, `log.md`, anything under `_archive/` — `okf_restore` accepts an `_archive/...` source path but no tool may write to or move a document to `_archive/`), including `okf_browse` on `_archive/`; path traversal, absolute path, hidden path segment, Windows-reserved name, or symlink escaping the bundle; `okf_import` source outside the bundle root and not in `server.import_roots` | Use a bundle granted `rw`, or ask for `rw` in `config.yaml`. Never target reserved paths. Pass bundle-relative POSIX paths (no leading `/`, no `..`, no `.hidden` segments). For `okf_import`, pass a relative path inside the bundle root or add the vault directory to `server.import_roots`. Use `okf_search(include_archived=True)` to inspect archived notes, `okf_restore` to bring one back, and `okf_reindex` to manage indexes. |
| `not_found` | Unknown bundle name, or a bundle not granted to this agent; document, scope, or `replace_links_with` target does not exist | Call `okf_bundles` to list granted bundles and access modes. Check the path in `okf_browse`/`okf_search`; remember `.md` extension and case-insensitive filenames. Archived documents can still be read at `_archive/<original-path>`. |
| `exists` | `okf_write` target filename (from `title` or `slug`, case-insensitive) already exists and `overwrite` is false | Use `okf_update` to modify the existing document, pass `overwrite=true` to replace it, or choose a different `slug`/title. |
| `conflict` | `okf_move` or `okf_restore` destination already exists (case-insensitive) — including `okf_restore(path=…, revision=…)` over an existing document without `overwrite=true` or `expected_etag` / `expected_updated_at`; `okf_import` has one or more destination conflicts (existing path, duplicate target, blocked path) and rejects the whole batch (error `details` carry the dry-run plan) | Choose a different `to_path`, pass `overwrite=true` (restore, import) or an up-to-date `expected_etag` (revision restore), or move/delete the existing destination first. |
| `validation` | Invalid arguments: `mode` not `replace`/`append` (update) or `archive`/`delete` (delete); empty title; identical source/destination in `okf_move`; `replace_links_with` pointing at the document being removed; invalid `import_id`; unreadable YAML frontmatter in the document being updated; content or file over `server.max_file_bytes` (`Content exceeds size limit ...`, default 512 KB); omitting `bundle` when the agent has no `default_bundle` and cannot infer one; invalid lifecycle/provenance values (`status` not draft/stable/deprecated or `archived`, malformed `verified` event or non-§7 actor, malformed `stale_after` timestamp/date, non-string or escaping `superseded_by`, non-boolean `verify`) | Fix the argument. Split large documents or raise `server.max_file_bytes` in `config.yaml`. Repair broken YAML by hand (tools refuse to update unreadable frontmatter). Set `default_bundle` on the agent or pass `bundle` explicitly. |
| `stale_version` | `expected_etag` and/or `expected_updated_at` passed to `okf_update`, `okf_move`, `okf_delete`, or `okf_restore` (archived copy or live document for a revision restore) no longer matches the stored document (another agent changed it) | Nothing was written. Re-read with `okf_read` and retry with the fresh `etag` / `updated_at` (or omit both parameters to return to last-write-wins). |

### Recovering from `okf_audit` findings

| Finding | Meaning | Fix |
| :--- | :--- | :--- |
| `index_stale` | An `index.md` auto-index marker block no longer matches the folder's contents | Preview with `okf_reindex(dry_run=true)` (`would_add` / `would_remove`), then apply with `okf_reindex(dry_run=false)`. Any write to that scope also refreshes the block. |
| `unindexed_documents` | Documents in a scope are missing from that scope's `index.md` | If the index has markers, `okf_reindex(dry_run=false)` (or any write in that scope) updates it. If it is hand-written, add the entry by hand or convert it with `okf_reindex(add_markers=true)`; `index.md` is reserved and cannot be edited with `okf_update`. |
| `index_missing_markers` | An `index.md` lacks the `<!-- okf:auto-index:start -->` / `<!-- okf:auto-index:end -->` block (or markers are out of order) | Preview with `okf_reindex(add_markers=true, dry_run=true)`, then apply with `okf_reindex(add_markers=true, dry_run=false)`. The block is appended after existing content, so remove any leftover manual list by hand. |
| `broken_links` | Relative link target does not exist and there is no `_archive/` copy | Fix or replace the link (for `## Related`, `okf_update(links=[...])` rewrites it) or create/restore the target. |
| `stale_links_to_archive` | Link points at a document that now lives only under `_archive/` | Expected after archiving the target. Restore the target with `okf_restore` (rewrites the links back) or repoint the link if you want a clean audit; links are reported with `source`, `target`, and `archived_path`. |
| `orphans` | Live document with no incoming relative links | Link to it from another document or from its `index.md` entry. |
| `frontmatter_issues` | `severity: "error"` means unreadable document or invalid YAML frontmatter; `severity: "warning"` covers missing `title`/`type`/`created_at`/`updated_at`, `non_canonical_doc_type`, archive markers on a live document (`archived_status_on_live_document`, `archived_from_status_on_live_document`), frontmatter on `log.md` or a subdirectory `index.md`, and `log.md` entries outside `## YYYY-MM-DD` headings | Fix errors first (repair YAML by hand). Repair archive-marker findings with `okf_delete(mode="archive")` / `okf_restore`, or remove the stray keys by hand. Update metadata via `okf_update` (`title`, `doc_type`, `description`, `tags`, `status`, `verified`, `stale_after`, `superseded_by`) or by hand; `okf_reindex` never rewrites document frontmatter. Pass `strict_frontmatter=false` to hide only the timestamp and canonical-type warnings. |
| `duplicate_titles` / `empty_dirs` / `stale_documents` | Same normalized title used by several documents; empty subdirectories; documents older than `older_than_days` | Rename or merge duplicate titles. Preview pruning with `okf_reindex(prune_empty=true, dry_run=true)` then apply (`okf_move`/`okf_delete` also prune empty dirs). Refresh or archive stale notes. |
| `unlogged_changes` | `{path, reason}` for files changed outside the server, judged by `(size, sha256)` against the newest logged fingerprint — no mtime heuristics: `hand_edited` (document), `reserved_file` (`index.md`), `never_logged` (file with no logged fingerprint). `log.md` and `_archive/` are excluded | If the edit was intentional, write it through `okf_update` (re-logged) or revert the file from git. For a hand-edited `index.md`, `okf_reindex(dry_run=false)` rewrites and re-logs it. To accept the whole disk state as the new truth, remove the `BASELINE` lines from `log.md` in a controlled way and run `okf_audit` again (it re-baselines). |
| `unlogged_audit_skipped` | No comparison was made: `baseline_initialized` (this call wrote the baseline — run the audit again), `no_baseline` (bundle is read-only for this agent; ask for `rw` or re-run as an `rw` agent), `no_baseline_in_window` (the retained log window starts above seq 1 without a `BASELINE` entry), `log_truncated` (log scan hit its byte budget / log unreadable) | Run `okf_audit` again after the baseline (or after rotation with an `rw` agent); trim/rotate `log.md` if it exceeded the 256 KB scan budget (keeping the `BASELINE` lines). |
| `log_integrity` | `seq_gaps` / `seq_missing_count` / `max_seq > total_records` suggest deleted log lines; `duplicate_seq` two entries share a seq; `malformed` lines carry `[seq=` but do not parse; `hand_edited` lines look like server lines but lack `[agent] ACTION` | Treat a gap/duplicate as evidence the log was edited outside the server: restore `log.md` from backup/git. For a mixed legacy log the reliable deletion signal is `max_seq > total_records` (synthetic seqs refill lower gaps). Numbers below `window_min_seq` are rotated history, not gaps. |

## Deploying safely

- **Bind address and port.** `server.host` defaults to `0.0.0.0` when omitted (code fallback `MCP_HOST`, then `0.0.0.0`) and `server.port` falls back to `MCP_PORT` or `8000`; `config.example.yaml` sets `host: "0.0.0.0"` and `port: 8765` to match the examples above. `python server.py` uses the config values while `uvicorn server:app --host ... --port ...` overrides them on the command line. Bind `127.0.0.1` for local-only use; `0.0.0.0` exposes every network interface.
- **Authentication, no built-in TLS.** `/mcp` requires a per-agent Bearer token (`Authorization: Bearer <token>`); tokens are the only auth and the server itself speaks plain HTTP. `/health` is unauthenticated by design (startup checks, reverse-proxy probes) and reports only server-level scalars/ids — status, versions, `started_at` and the tool-schema hashes, never bundle paths or document names. Set `HEALTH_DETAIL=full` to include git build details. Token comparison is constant-time; duplicate tokens fail config validation, and unresolved `${VAR}` references skip the agent with a warning in the logs.
- **Network exposure.** For LAN or remote use, restrict the port with a host firewall (e.g. `ufw` on Linux or macOS firewall rules) and connect over a VPN/mesh network (Tailscale, WireGuard) or an SSH tunnel. If clients connect over the internet, put a TLS-terminating reverse proxy (nginx, Caddy, ...) in front of it that forwards `/mcp` and the `Authorization` header. Never expose `0.0.0.0` directly to the public internet.
- **Secrets stay out of Git.** `.env`, `config.yaml`, `vault/`, `*.db*` and `user_tokens.json` are already in `.gitignore`. Commit only `.env.example`, `config.example.yaml`, and documentation; generate long random tokens and keep them in `.env`, referenced from `config.yaml` as `${ENV_VAR}`.
- **Config hot-reload vs. token rotation.** Edits to `config.yaml` (bundles, per-agent `ro`/`rw` grants, `${VAR}` references, `max_file_bytes`, `revisions_keep`, `import_roots`) hot-reload on the next request; an invalid `config.yaml` makes authenticated requests fail with HTTP 503 until fixed. `.env` is loaded into the process environment at startup, so changing token values or adding a variable in `.env` requires a restart. Changes to `server.host`/`server.port` also take effect only after a restart.
- **Rollback.** Keep bundle directories in Git (or another versioned backup) so notes can be diffed and rolled back alongside configuration.

## Notes

- **Documentation:** [docs/quick-reference.md](docs/quick-reference.md) covers the OKF v0.3 document format this server writes and expects (frontmatter, canonical `doc_type` values, reserved files, auto-index markers, link rules). [docs/spec.md](docs/spec.md) is the original architecture blueprint kept for background only — it is **historical / outdated** (SSE transport, SQLite storage) and does not describe the current server.
- **Timestamps:** Documents written via MCP always carry `created_at`/`updated_at`. For legacy or hand-written documents without them, `okf_search` falls back to the file's `mtime` (and reports which via `updated_at_source`), `okf_update` backfills a missing `created_at` from the file's `mtime` rather than the call time, and `okf_delete(mode="archive")` backfills a missing `created_at` from `mtime` and sets `updated_at` to the archive time (`archived_at`). `okf_reindex` never rewrites document frontmatter — use `okf_audit` to find documents that still need timestamps.
- **Rollback / Backup:** Keep your OKF bundle directories in Git for full version history and easy diffs/rollbacks.
- **Legacy SQLite:** The previous SQLite-backed implementation has been replaced; `ltm_store.db` is ignored by Git and unused by the OKF server. The tracked `user_tokens.json` file is a leftover placeholder from the SQLite era and is not read by the server.
- **License:** MIT (see [LICENSE](LICENSE)).
