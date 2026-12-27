# OKF v0.3 Quick Reference

A practical reference for the documents and bundles this MCP server reads and writes. For installation, tools, concurrency, search, and archiving behavior see [README.md](../README.md). The original architecture blueprint in [spec.md](spec.md) is **historical / outdated** (SSE transport, SQLite storage) and is not a format reference.

## Bundle layout

```text
<bundle-root>/
├── index.md              # root index (okf_version: "0.3", auto-index block)
├── log.md                # append-only change log, no frontmatter
├── _archive/             # archived documents (hidden from default search/audit/index)
│   └── decisions/old-choice.md
├── decisions/
│   ├── index.md          # folder index, no frontmatter
│   └── new-choice.md
└── note.md
```

- Bundle files are plain UTF-8 Markdown with LF line endings (written atomically via temp file + replace).
- Hidden files and directories (leading `.`, e.g. `.obsidian/`, `.git/`, `.trash/`) are ignored everywhere and rejected as path segments.
- `index.md`, `log.md`, and `_archive/` are reserved and cannot be created, updated, moved, or deleted through the write tools (see [Reserved files and directories](#reserved-files-and-directories)).
- Bundle-relative POSIX paths only: no absolute paths, no `..`, no drive letters, no characters `< > : " / \ | ? *` or control characters, no trailing dot/space, and no Windows reserved device names (`con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`).

## Frontmatter fields

Every non-reserved Markdown document starts with a YAML mapping delimited by `---` lines. The server writes and expects these keys:

| Field | Written by the server | Notes |
| :--- | :--- | :--- |
| `type` | Always (`doc_type` argument, default `note`) | Normalized to lowercase ASCII kebab-case (max 40 chars). Recommended/canonical values: `concept`, `decision`, `preference`, `howto`, `reference`, `note`, `todo`. Custom types are allowed, but `okf_audit` warns with `non_canonical_doc_type` when the stored value is not already lowercase normalized (e.g. `Decision` or `Release Notes`). |
| `title` | Always | Required and non-empty on `okf_write`; used as the fallback for the `# Title` heading and the filename slug. `okf_audit` warns if missing; `okf_update` fills it from the H1 or filename when absent. |
| `description` | When provided | One-line summary; also shown in auto-index entries. Passing `description=""` to `okf_update` removes it. |
| `tags` | When non-empty | YAML list of strings. Leading `#` is stripped and duplicates are removed case-insensitively (first spelling kept). |
| `resource` | When provided | Optional URI identifying the underlying asset. Passing `resource=""` to `okf_update` removes it. |
| `created_at` | Always on create | UTC RFC 3339 timestamp `YYYY-MM-DDTHH:MM:SSZ`. Preserved on update; for legacy documents missing it, `okf_update` and archive backfill it from the file's mtime instead of the call time. |
| `updated_at` | Always | Refreshed on every `okf_update`, `okf_move`, archive, and `okf_restore`. Used as the version timestamp returned by `okf_read` / `okf_search` when present. |
| `generated` | Server, on create | `{by, at}`: `by` is the caller's OKF §7 actor string (`process:<agent name>`), `at` the server clock. On `okf_update` it moves **only** when the body content meaningfully changed (whitespace-normalized compare); format/whitespace-only edits keep `generated.at` so existing verification events stay current (§5.2/§5.3). `generated` is never a tool parameter. |
| `status` | Optional (`status=`) | `draft` \| `stable` \| `deprecated` (§5.4). Absent means `stable`; `archived` is rejected (use `okf_delete(mode="archive")`). Writing `status: stable` stores it explicitly (a semantic no-op with the absent default). `okf_update(status="")` removes the key. |
| `verified` | Optional (`verified=`, `verify=true`) | List of `{by, at}` verification events (§5.2); a single mapping is normalized to a one-element list. `by` is an OKF §7 actor (`human:<id>`, `team:<id>`, `process:<id>`, `<producer>/<version>`); `at` is an RFC 3339 timestamp (defaults to the server clock when omitted). `verify=true` appends an event from the caller identity + server clock (the client cannot choose its `at`); `verified=[]` clears the key. |
| `stale_after` | Optional (`stale_after=`) | RFC 3339 timestamp or date (§5.5); the document is stale at or after it. `okf_update(stale_after="")` removes it. |
| `superseded_by` | Optional (`superseded_by=`) | Single concept path (§6.2, e.g. `notes/newer.md`); meaningful with `status: deprecated`. `okf_update(superseded_by="")` removes it. |
| unknown keys | Preserved untouched | `okf_update` only modifies the keys above (plus archive keys below); all other frontmatter keys are round-tripped, including `sources`, custom `x-` extension keys, and any unknown metadata. The server-owned lifecycle/provenance keys (`status`, `generated`, `verified`, `stale_after`, `superseded_by`, timestamps, archive markers) are written only through the validated tool parameters above (or server events like archiving). |

Archive-specific keys set by `okf_delete(mode="archive")` (removed again by `okf_restore`, which keeps `created_at` and clears `replaced_by` along with the other archive markers):

| Field | Value |
| :--- | :--- |
| `status` | `archived` |
| `archived_from_status` | The prior explicit `status` (`draft` \| `stable` \| `deprecated`), added **only when the live document had a `status` key**; omitted for documents with implicit `stable`. |
| `archived_at` | Archive timestamp (UTC RFC 3339) |
| `updated_at` | Same as `archived_at` |
| `archived_reason` | Added only when a `reason` argument is passed |
| `replaced_by` | Added only when `replace_links_with` redirects incoming links to another live document |
| `created_at` | Backfilled from the file's mtime if it was missing |

Bundle-root `index.md` frontmatter is the only index frontmatter allowed: `okf_version: "0.3"`, `title` (bundle name), and `description` (bundle description, when configured). Subdirectory `index.md` files and `log.md` carry no frontmatter.

Timestamps are UTC with one-second resolution (`2026-01-01T12:00:00Z`). Document version handles are separate: `etag` is `sha256:<16 hex>` over the stored file text (frontmatter + body), and `updated_at` is the effective version timestamp (frontmatter `updated_at`, then `created_at`, then file mtime).

### Example document

```markdown
---
type: decision
title: Use OKF bundles for agent memory
description: Chosen storage format for shared long-term notes
tags:
  - architecture
  - memory
resource: https://example.com/adr/001
created_at: 2026-01-01T12:00:00Z
updated_at: 2026-01-02T08:30:00Z
---

# Use OKF bundles for agent memory

Body in Markdown.

## Related

- [Deployment checklist](../ops/deployment-checklist.md)
```

`okf_write` and `okf_update` prepend `# <title>` to the body when it does not already start with an H1. Passing `links` (or `okf_update(links=[...])`) replaces or creates the `## Related` section with a bullet list of relative links; `okf_update` with `links=None` leaves it alone, and `links=[]` removes the section. There is no `links` frontmatter key: links live in the Markdown body, and `okf_read` returns them parsed under `links`. Unknown hand-written frontmatter keys are ignored by link auditing and preserved on update.

### Lifecycle and provenance (`#48`)

`okf_write` / `okf_update` accept the OKF v0.3 §5 lifecycle and provenance fields directly instead of leaving them to hand edits:

| Parameter | Values | Notes |
| :--- | :--- | :--- |
| `status` | `draft` \| `stable` \| `deprecated` | `archived` is rejected with a validation error (`okf_delete(mode="archive")` owns that value). `okf_update(status="")` removes the key (implicit `stable`). |
| `verified` | `{by, at}` or a list of them | `by` is a §7 actor (`human:<id>`, `team:<id>`, `process:<id>`, `<producer>/<version>`); `at` is an RFC 3339 timestamp and defaults to the server clock. Replaces the stored list; `verified=[]` clears it. |
| `verify` | `true` / `false` | Convenience flag: appends one event `{by: "process:<agent>", at: <server clock>}` (caller identity + server clock; the client cannot pick `at`). `okf_update(verify=true)` keeps earlier events. |
| `stale_after` | RFC 3339 timestamp or `YYYY-MM-DD` | `okf_update(stale_after="")` removes it. |
| `superseded_by` | single path (e.g. `notes/newer.md`) | `okf_update(superseded_by="")` removes it. |

`generated` is not a parameter: the server sets `generated: {by: "process:<agent>", at: <server clock>}` on `okf_write` and `okf_import`, and on `okf_update` it bumps `generated.at`/`generated.by` **only when the body content meaningfully changed** (whitespace-normalized comparison). Whitespace-, format- or metadata-only updates keep `generated` untouched (so existing verification events stay current, §5.3) while `updated_at` still bumps. Responses of `okf_write` / `okf_update` / `okf_restore` echo the stored frontmatter under `frontmatter` (update also reports `changed`).

`okf_audit` flags two invalid live-document states as warnings — `archived_status_on_live_document` (`status: archived` outside `_archive/`) and `archived_from_status_on_live_document` — and reports nothing for valid lifecycle/provenance values. `okf_import` keeps stripping all server-owned keys from source frontmatter (client `status`, `generated`, `verified`, `stale_after`, `superseded_by` etc. are dropped and listed in `stripped_keys`) and then writes its own `generated` block.

### Searching by lifecycle and recency (`#50`)

`okf_search` accepts four opt-in filters on top of `scope` / `doc_type` / `tags` / `fuzzy` / `include_archived` / paging (unchanged when omitted):

| Parameter | Values | Matches |
| :--- | :--- | :--- |
| `status` | comma-separated `draft`, `stable`, `deprecated`, `archived` | the **effective** status: an absent `status` key counts as `stable` (so `status="stable"` also returns no-status documents); an unknown stored value is never `stable`; archived documents (under `_archive/` or `status: archived`) only match `"archived"` with `include_archived=true`. Anything else is a `validation` error. |
| `current` | `true` / `false` (default `false`) | "current knowledge": effective `stable` only — excludes `draft`, `deprecated`, unknown values and archived; never swaps in a `superseded_by` replacement. |
| `updated_since` / `updated_before` | ISO-8601 date or datetime (UTC), inclusive | the hit's effective `updated_at` (frontmatter `updated_at` → `created_at` → file `mtime` fallback, see `updated_at_source`). A date-only value means `00:00:00Z` of that day. |

Hits now carry the raw stored `status` (`null` when absent) and raw `superseded_by` (or `null`) in addition to the existing fields. The other filters and paging apply after these, so `total` / `has_more` describe the filtered result set. Example — draft notes untouched since October: `okf_search(status="draft", updated_before="2026-11-01")`.

## Canonical `doc_type` values

Use lowercase values (the server normalizes with `slugify`, so `Decision` is stored as `decision` and flagged by `okf_audit`):

| Value | Use for |
| :--- | :--- |
| `concept` | Definitions, mental models, domain concepts |
| `decision` | Architecture/design decisions and rationale |
| `preference` | User/team conventions and preferences |
| `howto` | Step-by-step procedures |
| `reference` | Lookup tables, API notes, specifications |
| `note` | General notes (default when `doc_type` is omitted) |
| `todo` | Tasks and follow-ups |

Custom lowercase kebab-case types are accepted; the list above is what `okf_write` recommends and what audit treats as canonical.

## Reserved files and directories

| Path | Rules |
| :--- | :--- |
| `index.md` (bundle root) | May carry frontmatter with `okf_version`, `title`, `description`. Its auto-index block lists folders/documents and is maintained by the server inside the markers. |
| `<folder>/index.md` | Must **not** have frontmatter (audit warns `subdirectory_index_has_frontmatter`; the server strips it when updating). Created automatically when a document is written in a new folder. |
| `log.md` | No frontmatter. Format: `# Change Log`, then `## YYYY-MM-DD` headings (newest date first) with entries `- <ISO timestamp> [<agent>] <ACTION> <summary>`. The server appends entries for writes, updates, moves, deletes/archives, restores, and reindexing. Audit warns `log_has_frontmatter` and `log_entries_outside_date_heading`. |
| `_archive/` | Reserved directory holding archived documents at `_archive/<original-path>`. Excluded from default `okf_search`, `okf_audit`, `okf_browse`, and auto-index entries; pass `include_archived=True` to `okf_search` to search it. Never write into `_archive/` directly; bring documents back with `okf_restore`. Revision snapshots live under `_archive/revisions/<path>/<ts>_<sha8>.snapshot` (+ `.json` sidecar) and are not documents (`okf_history` lists them; `okf_restore(path=…, revision=…)` restores one). |
| `index.md`, `log.md` in general | Reserved: `okf_update`, `okf_move`, and `okf_delete` reject them; `okf_write` avoids the names by renaming the slug to `<slug>-note.md`; `_archive/...` targets are rejected too (`okf_restore` only reads its source there, never writes into it). Edit them by hand or use `okf_reindex`. |

Hidden directories and files (leading `.`) are ignored, never indexed, and rejected in tool paths.

## Auto-index markers and `okf_reindex`

Each `index.md` may contain one managed block delimited by these exact HTML comments:

```markdown
<!-- okf:auto-index:start -->
## Folders

- [decisions/](decisions/index.md)

## Documents

- [Use OKF bundles for agent memory](decisions/use-okf-bundles.md) (`decision`) — Chosen storage format
<!-- okf:auto-index:end -->
```

- The block is regenerated from the folder's current contents (subfolders with documents, plus non-reserved documents with their title, type, and description). Content outside the markers is preserved.
- Every successful `okf_write`, `okf_update`, `okf_move`, `okf_delete`, `okf_restore`, `okf_import`, and `okf_import_revert` updates the index chain for the affected scope and its parents. The tool response reports `index_updated: true` when an index changed and `index_warning` naming any hand-written index that was skipped.
- A hand-written `index.md` without both markers is never modified automatically. The tool still reports `index_warning`, and `okf_audit` surfaces `index_missing_markers`; missing entries appear under `unindexed_documents`.
- `okf_audit` also reports `index_stale` when a marker block exists but no longer matches the folder's contents.

Recovery workflow:

1. Preview: `okf_reindex(dry_run=true)` returns per-index `actions` with `would_add` / `would_remove` entries (and `would_skip_manual_index` for hand-written indexes).
2. For a hand-written index, preview conversion with `okf_reindex(add_markers=true, dry_run=true)` — the `would_append_markers` action adds `would_add_markers` (the rows the appended marker block will contain) and `would_remove_manual` (hand-written rows that would become duplicates and should be deleted by hand) — then apply with `okf_reindex(add_markers=true, dry_run=false)`. The marker block is appended **after** existing content, so remove any leftover manual list by hand — `index.md` is reserved and cannot be edited with `okf_update`.
3. Apply normal maintenance with `okf_reindex(dry_run=false)` (it also prunes empty subdirectories by default; preview that with `okf_reindex(dry_run=true)`). A real run appends an `INDEX <path> (<status>)` entry per rewritten index (plus the `REINDEX` summary), each with the index file's `[size=N sha256=…]` fingerprint.
4. `okf_reindex` never rewrites document frontmatter; it only creates/updates index blocks and prunes empty directories.

## Log fingerprints and unlogged-change audit

`log.md` lines written by the server end with `[size=N sha256=<64 hex>] [seq=N]` (legacy lines keep working; `okf_log` items expose `fingerprint: {size, sha256}` or `null`). The fingerprint is the byte size and SHA-256 of the file the entry is about, taken after the write. `ARCHIVE` / `DELETE` entries carry none (the live file is gone); server index rewrites are logged as `INDEX <path> (<status>)` and link rewrites as `LINKS <path>`, so every path the server touches has a logged fingerprint. `log.md` itself is never fingerprinted (a line cannot contain the fingerprint of the file it is appended to).

`okf_audit` adds `unlogged_changes: [{path, reason}]` comparing each live document's and `index.md`'s disk fingerprint against the newest logged fingerprint for the path (no mtime heuristics):

- `hand_edited` — a document edited outside the server; `reserved_file` — the same for `index.md`; `never_logged` — a file with no logged fingerprint at all. `_archive/` is excluded.
- No comparison without a baseline: `unlogged_audit_skipped: true` + `unlogged_audit_skipped_reason` (`baseline_initialized`, `no_baseline` for an `ro` agent, `no_baseline_in_window`, `log_truncated`), with `unlogged_changes: []`. On an `rw` bundle the first audit writes one `BASELINE <path>` entry per path (seq continues from `max(seq)+1`; `unlogged_baseline_written` counts them).
- `log_integrity` reports `total_records`, `explicit_seq_count`, `max_seq`, `window_min_seq`, `seq_gaps`, `seq_missing_count`, `duplicate_seq`, `malformed`, `hand_edited`, `log_truncated`, `baseline_present`. On a mixed log (legacy lines without `[seq=N]` next to explicit ones) the reliable deletion signal is `max_seq > total_records`; `seq_gaps` is only authoritative once every line is explicit, and numbers below `window_min_seq` are rotated history, not gaps.

## Reading many documents at once

- `okf_read_many(bundle, paths=[...], max_bytes=1048576)` reads up to 50 documents in one call; each `items` entry has the same fields as `okf_read` and appears in request order. Missing/denied/unreadable paths land in `errors` (`{path, code, message}`) without failing the call; duplicate paths are read once.
- `okf_browse(bundle, scope="", include_body=true, max_bytes=1048576)` adds `body` and `etag` to each `documents` entry; with `include_body=false` (default) the response is unchanged.
- Caps never fail the call: extra paths → `errors` code `limit_exceeded`; payload over `max_bytes` (hard cap 1 MiB) → item skipped with code `truncated` (browse: `body: null`). Either cap sets `truncated: true` and returns a deterministic subset.
- Both tools are read-only (no log/index writes) and apply the same ACL and path rules as `okf_read`.

## Bulk import (`okf_import`)

`okf_import(source_dir, bundle=None, scope="", doc_type="note", overwrite=False, dry_run=True, import_id=None)` imports a plain Markdown folder tree (Obsidian vault, `docs/`) into an `rw` bundle:

- `source_dir` is relative to the bundle root (`""` = bundle root) or absolute inside the bundle root / a `server.import_roots` directory.
- Destination paths mirror the source tree under `scope`; path, reserved-name, `_archive/` and symlink checks are the same as for the write tools.
- Per file: ordinary frontmatter keys (tags, aliases, custom fields) are preserved; server-owned keys (`status`, `archived_at`, `archived_reason`, `replaced_by`, `archived_from_status`, `generated`, `created_at`, `updated_at`, `import_id`, `verified`, `stale_after`, `superseded_by`) and identity/ACL/lifecycle-like keys are stripped and reported in `stripped_keys`. Missing `title` (first H1, else filename), `type` (`doc_type` or existing, normalized lowercase), `description` (first paragraph), `created_at` / `updated_at` (file mtime, UTC ISO-8601) and a server-set `generated` block (`{by: "process:<agent>", at: <file mtime or import time>}`) are added. Body stays verbatim. YAML is read with `yaml.safe_load`.
- Hidden dirs (`.obsidian/`, `.git/`), `_archive/`, `index.md`, `log.md`, symlinks and non-Markdown files are never imported. Files with invalid YAML frontmatter are reported in `would_skip` / `skipped` with `reason: "invalid_frontmatter"`.
- **Hard conflict rule:** existing destinations are never overwritten without `overwrite=true`. Any conflict (existing path, duplicate case-insensitive target, blocked path) rejects the **whole batch** with error code `conflict` and writes nothing; `error.details` carries the dry-run plan (`would_create` / `would_overwrite` / `would_skip` / `conflicts`). With `overwrite=true` the existing `created_at` is kept and `updated_at` is bumped.
- **Deterministic + reversible batch:** files are planned in deterministic path order; `content_hash` is the SHA-256 over the sorted `path + source SHA-256` lines. `import_id` (1–64 letters, digits, `_` or `-`, generated when omitted) names the batch; a real run writes `_archive/imports/<import_id>.json` with per-file hashes and pre-import backups for overwritten files.
- `dry_run=true` (default) returns the same response shape as a real run (`would_create` / `would_overwrite` / `would_skip` / `conflicts` plus empty `created` / `overwritten` / `skipped`), writes nothing, and surfaces validation/conflict/`access_denied` errors identically. A real run refreshes auto-index blocks for every touched folder and parent scope and appends `IMPORT` entries to `log.md`.
- `okf_import_revert(import_id, bundle=None, dry_run=true)` undoes a batch: created documents move to `_archive/<path>` with archive markers (restorable with `okf_restore`), overwritten documents return from their pre-import backups, and files modified since the import are skipped (`modified_since_import`). A batch can be reverted once; a `REVERT_IMPORT` entry is logged.

## Dry-run previews (`dry_run`)

`okf_write`, `okf_update`, `okf_move` and `okf_delete` accept `dry_run: bool = false` (default `false`, fully backward compatible). With `dry_run=true` the call does all the computation of a real call and writes nothing — no document, `index.md`, `log.md`, `_archive/` copy, directory pruning or link rewrite — and returns the same payload with `dry_run: true`:

- `okf_write`: `path`, `action` (`write` / `overwrite`), `title`, `type`, `etag`, `updated_at`, `index_updated`, `index_warning`;
- `okf_update`: `path`, `title`, `mode`, `changed`, `snapshot`, `etag`, `updated_at`, `index_updated`, `index_warning`;
- `okf_move`: `from_path`, `to_path`, `outgoing_links_rewritten`, `incoming_files_updated`, `pruned_dirs`, `etag`, `updated_at`, `index_updated`, `index_warning`;
- `okf_delete`: `path`, `mode`, `archived_to`, `snapshot`, `rewrite_incoming`, `links_redirected_to`, `incoming_rewrite_target`, `incoming_links`, `incoming_files_updated`, `pruned_dirs`, `index_updated`, `index_warning`.

Validation and preconditions are identical to a real call: `exists`, `conflict`, `stale_version` (`expected_etag` / `expected_updated_at`), `not_found`, `access_denied` / reserved paths and size limits fail the same way, and a preview that succeeds predicts exactly what the real call would do. `index_updated` / `index_warning` are computed from the would-be document set (auto-index refresh for the affected scope chain; hand-written `index.md` files are still skipped with a warning), and `pruned_dirs` lists the empty directories that would be removed. Real responses carry `"dry_run": false`, so callers see the same keys either way. `okf_reindex` keeps its own default `dry_run=true` and `would_*` action list; `okf_import` / `okf_import_revert` also default to `dry_run=true`; `okf_restore` does not accept `dry_run` (yet).

## `_archive/` and archiving

- `okf_delete(path)` defaults to `mode="archive"`: the file is moved to `_archive/<original-path>`. If that path is already occupied, the archive copy gets a `-YYYYMMDDTHHMMSSZ` suffix before `.md`.
- Archiving rewrites the document's frontmatter (`status: archived`, `archived_at`, `updated_at`; optional `archived_reason` / `replaced_by`; `archived_from_status` records the prior explicit `status` when one was set) and logs the action.
- Live documents that link to the removed path are detected and returned in `incoming_links`:
  - default `rewrite_incoming=true`: those relative links are rewritten to the archived copy (`_archive/...` relative to the source file) and listed in `incoming_files_updated`;
  - `rewrite_incoming=false`: links are reported but left untouched;
  - `replace_links_with="other/live.md"`: takes precedence and redirects incoming links to that live document instead (useful when merging notes).
- Archived documents remain readable at their archived path, log entries remain, and `okf_audit` classifies any link whose target exists only under `_archive/` as `stale_links_to_archive` (with `source`, `target`, `archived_path`) rather than `broken_links`.
- `okf_delete(mode="delete")` permanently removes the file (no archive copy); the removed content is snapshotted first under `_archive/revisions/` (`snapshot` in the response).
- `okf_restore(path="_archive/<original-path>")` undoes an archive: the file moves back to its original path (or `to_path`), `status` / `archived_at` / `archived_reason` / `replaced_by` / `archived_from_status` are removed, and the pre-archive status is restored from `archived_from_status`; if the document had no explicit status the `status` key stays absent (implicit `stable`, never written as `status: stable`). `created_at` is kept and `updated_at` is bumped; the response reports the effective `status` and the stored `frontmatter`. A destination that already exists (case-insensitive) returns `conflict` and writes nothing unless `overwrite=true`. Live links still pointing at `_archive/<path>` are rewritten back to the restored path by default (`rewritten_back`, `incoming_files_updated`; `rewrite_incoming=false` only reports `incoming_links`), auto-index files are refreshed and a `RESTORE` entry is logged under today's date heading. Optional `expected_etag` / `expected_updated_at` guard against a stale archived copy (`stale_version`).

## Revision snapshots (`okf_history` / `okf_restore(revision=…)`)

- Destructive writes snapshot the previous document bytes first, inside the bundle lock: `okf_update(mode="replace" | "append")`, `okf_delete(mode="delete")` and an `okf_restore(revision=…)` overwrite. Layout: `_archive/revisions/<path>/<ts>_<sha8>.snapshot` (raw previous bytes) + `<ts>_<sha8>.json` sidecar `{path, ts, size, sha256, agent, etag, reason}` with `reason` in `update-replace` / `update-append` / `delete-permanent` / `restore-overwrite`.
- Snapshots are not documents (`.snapshot` / `.json`): they never appear in `document_count`, `archived_count`, `okf_search`, `okf_browse` or `okf_audit`.
- No-op guard: an `okf_update` whose effective content (frontmatter without server timestamps + body) equals the current document writes nothing (no snapshot, no log line, no `updated_at` bump) and returns `changed: false`.
- Retention: `server.revisions_keep` snapshots per path (default `5`; `0` disables) plus a bundle-level cap of 500 snapshots / 100 MB, pruning the oldest by sidecar `ts`.
- `okf_history(path, bundle=None, limit=20)` (`ro`) lists snapshots newest first: `{revision, revision_path, ts, size, sha256, etag, agent, reason, path}`; empty list for never-updated documents.
- `okf_restore(path=<live path>, revision=<id|revision_path|"latest">, overwrite=false, expected_etag=…)`: writes the snapshot back with restore semantics (archive markers stripped, `created_at` kept, `updated_at` bumped), snapshots the overwritten content first (`reason: restore-overwrite`), refreshes indexes and logs `RESTORE <revision_path> -> <path> — revision <id> [size=N sha256=<hex>]`. An existing destination requires `overwrite=true` or a matching `expected_etag` / `expected_updated_at`; without either it fails with `conflict` (stale expectation → `stale_version`).
- Log entries: `SNAPSHOT <path> -> <revision_path> — <reason> [size=N sha256=<hex>]` and the revision `RESTORE` line carry the snapshot/written-document fingerprint.

## Relative link rules

- Use standard Markdown inline links: `[Title](relative/path.md)`. Destinations are resolved relative to the file containing the link, use POSIX `/` separators, and may include a `#fragment` (preserved on rewrite).
- `okf_write` / `okf_update` take `links` as **bundle-relative** paths (e.g. `decisions/new-choice.md`; `.md` is appended when missing) and store them as **file-relative** links under `## Related`.
- No `[[wikilinks]]`: they are not parsed, validated, or rewritten; use Markdown links instead.
- No absolute paths, drive letters, or paths escaping the bundle root (`../..`): such destinations are ignored by audit/rewrite; generated links always stay inside the bundle.
- External links (`http://`, `https://`, `mailto:`, `ftp://`, `data:`, `tel:`), same-page anchors (`#...`), and empty destinations are ignored by link auditing and rewriting.
- Fenced code blocks and inline backtick spans are skipped when scanning or rewriting links, so code samples are never modified.
- `okf_move` rewrites both incoming and outgoing relative links (skipping code); `okf_delete(mode="archive")` rewrites incoming links by default as described above, and `okf_restore` rewrites links pointing at `_archive/<path>` back to the live path (and re-bases the restored document's own outgoing links when `to_path` differs). Targets are matched case-insensitively for collision/link checks.
- Spaces and other reserved URL characters in generated paths are percent-encoded (e.g. `%20`).

## Filenames and size limits

- `okf_write` selects the filename from `slug` when given, otherwise from `title`: lowercased ASCII kebab-case (`[a-z0-9-]`), max 80 characters, `.md` extension, with non-ASCII characters transliterated or dropped and runs of `-` collapsed.
- A slug that would be `index` or `log` (case-insensitive) is stored as `<slug>-note.md`; Windows reserved device names also receive a `-note` suffix.
- Writes check for case-insensitive filename collisions in the target directory. An existing file fails with error code `exists` unless `overwrite=true`.
- The default maximum document size is 512 KB (`server.max_file_bytes` in `config.yaml`, minimum 1024 bytes); oversized content fails with error code `validation` (`Content exceeds size limit ...`).
- The server refuses to follow paths that escape a bundle root through `..` or symlinks, and the `okf_update` path refuses documents with unparseable YAML frontmatter (fix the YAML by hand first).
