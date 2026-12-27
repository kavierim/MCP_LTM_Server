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

**Converting a hand-written index:** run `okf_reindex(add_markers=true, dry_run=true)` first to preview the entries it would add (`would_add`) and remove (`would_remove`) per action, then `okf_reindex(add_markers=true, dry_run=false)` to append the marker block. The block is appended **after** existing content, so any old hand-written list remains behind (as duplicates) — remove it, or replace the manual list with the marker block by hand, since `index.md` is a reserved path and cannot be edited via `okf_update`. `okf_audit` reports `index_missing_markers` and `index_stale` so a missing or hand-broken marker block is never silent.

Hidden folders (`.obsidian/`, `.git/`, `.trash/`) are always ignored.

## MCP Tools (12)

| Tool | Access | Purpose |
| :--- | :---: | :--- |
| `okf_bundles` | `ro` | List bundles visible to this agent (`name`, `access`, `default`, `description`) |
| `okf_browse` | `ro` | Read `index.md`, list folders/documents, and flag `unindexed_documents` for a bundle scope |
| `okf_search` | `ro` | Search across title, tags, description, path, and body (all accessible bundles if `bundle` is omitted); supports Finnish inflection/typo matching and `offset` pagination. Every hit has a non-empty `updated_at` and an `updated_at_source` (`frontmatter` or `mtime`), so recency sorting always works |
| `okf_read` | `ro` | Read full YAML frontmatter, Markdown body, and relative links of a document, plus its version handle (`etag`, `updated_at`) |
| `okf_log` | `ro` | Read the latest entries from `log.md` |
| `okf_audit` | `ro` | Report broken links, stale links to `_archive/` (`stale_links_to_archive`), orphans, `unindexed_documents`, index marker/staleness issues, frontmatter issues (incl. `missing_created_at`, `missing_updated_at`, `non_canonical_doc_type` warnings; opt out with `strict_frontmatter=False`), duplicate titles, empty dirs, stale docs |
| `okf_write` | `rw` | Create (or overwrite) a document; updates `index.md` chain and `log.md` (`index_updated` / `index_warning`); returns the new `etag` / `updated_at`; `dry_run=true` previews without writing |
| `okf_update` | `rw` | Replace or append body and/or update frontmatter & `## Related` links (preserves unknown keys; reports `index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard (`stale_version` on mismatch); returns the new `etag` / `updated_at`; `dry_run=true` previews without writing |
| `okf_move` | `rw` | Move/rename a document, rewriting incoming **and** outgoing relative links, updating indexes & pruning empty dirs (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard for the source document; returns the moved document's `etag` / `updated_at`; `dry_run=true` previews the rewrites without moving anything |
| `okf_delete` | `rw` | Archive under `_archive/` (default) or hard delete; always reports `incoming_links`; by default (`rewrite_incoming=True`) rewrites incoming links to the archived path, `replace_links_with` redirects them to a live doc instead (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard; `dry_run=true` previews `archived_to`, `incoming_links` and the would-be rewrites without writing |
| `okf_restore` | `rw` | Restore an archived document from `_archive/<path>` back to its original path (or `to_path`); removes `status` / `archived_at` / `archived_reason`, keeps `created_at`, bumps `updated_at`; existing destination → `conflict` unless `overwrite=true`; rewrites incoming links back (`rewritten_back`) unless `rewrite_incoming=False` (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard |
| `okf_reindex` | `rw` | Rebuild auto-index blocks (dry-run lists `would_add` / `would_remove` entries) and prune empty dirs (`dry_run=True` by default) |

Recommended `doc_type` values (canonical lowercase): `concept`, `decision`, `preference`, `howto`, `reference`, `note`, `todo`. See [docs/quick-reference.md](docs/quick-reference.md) for the OKF v0.3 document format: frontmatter fields, reserved files, `_archive/`, auto-index markers, and relative-link rules.

### Archiving and incoming links

- `okf_delete(mode="archive")` always detects live documents that link to the removed path and returns them in `incoming_links` (empty only when no live document linked to it).
- The default `rewrite_incoming=True` rewrites those relative links to the archived copy (`../_archive/<path>`), so they keep resolving and `okf_audit` stays free of `broken_links`; the rewritten files are listed in `incoming_files_updated`. Pass `rewrite_incoming=False` to leave the links untouched (they are still reported in `incoming_links`).
- `replace_links_with="global/new-doc.md"` takes precedence over `rewrite_incoming` and points incoming links at that live document instead (useful when merging notes).
- `okf_audit` classifies any link whose target only exists under `_archive/` — either rewritten to `_archive/...` or still pointing at the old active path — in `stale_links_to_archive` (`source`, `target`, `archived_path`) rather than `broken_links`, so post-archive links are distinguishable from genuine typos.
- `okf_restore(path="_archive/<original-path>")` undoes an archive: the file returns to its original path (or `to_path`), archive frontmatter markers are cleared and live links that point at `_archive/<path>` are rewritten back to the restored path (`rewritten_back`, `incoming_files_updated`), so `stale_links_to_archive` shrinks. Pass `rewrite_incoming=False` to only report `incoming_links`. A destination that already exists (case-insensitive) returns `conflict` and writes nothing unless `overwrite=true`. A `RESTORE` entry is appended to `log.md` under today's date heading.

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
   {"status":"online","transport":"streamable-http","storage":"okf","okf_version":"0.3"}
   ```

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
   # {"status":"online","transport":"streamable-http","storage":"okf","okf_version":"0.3"}
   ```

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
| `access_denied` | Write-class tool (`okf_write`, `okf_update`, `okf_move`, `okf_delete`, `okf_restore`, `okf_reindex`) on a bundle granted `ro`; targeting reserved paths (`index.md`, `log.md`, anything under `_archive/` — `okf_restore` accepts an `_archive/...` source path but no tool may write to or move a document to `_archive/`), including `okf_browse` on `_archive/`; path traversal, absolute path, hidden path segment, Windows-reserved name, or symlink escaping the bundle | Use a bundle granted `rw`, or ask for `rw` in `config.yaml`. Never target reserved paths. Pass bundle-relative POSIX paths (no leading `/`, no `..`, no `.hidden` segments). Use `okf_search(include_archived=True)` to inspect archived notes, `okf_restore` to bring one back, and `okf_reindex` to manage indexes. |
| `not_found` | Unknown bundle name, or a bundle not granted to this agent; document, scope, or `replace_links_with` target does not exist | Call `okf_bundles` to list granted bundles and access modes. Check the path in `okf_browse`/`okf_search`; remember `.md` extension and case-insensitive filenames. Archived documents can still be read at `_archive/<original-path>`. |
| `exists` | `okf_write` target filename (from `title` or `slug`, case-insensitive) already exists and `overwrite` is false | Use `okf_update` to modify the existing document, pass `overwrite=true` to replace it, or choose a different `slug`/title. |
| `conflict` | `okf_move` or `okf_restore` destination already exists (case-insensitive) | Choose a different `to_path`, pass `overwrite=true` (restore only), or move/delete the existing destination first. |
| `validation` | Invalid arguments: `mode` not `replace`/`append` (update) or `archive`/`delete` (delete); empty title; identical source/destination in `okf_move`; `replace_links_with` pointing at the document being removed; unreadable YAML frontmatter in the document being updated; content or file over `server.max_file_bytes` (`Content exceeds size limit ...`, default 512 KB); omitting `bundle` when the agent has no `default_bundle` and cannot infer one | Fix the argument. Split large documents or raise `server.max_file_bytes` in `config.yaml`. Repair broken YAML by hand (tools refuse to update unreadable frontmatter). Set `default_bundle` on the agent or pass `bundle` explicitly. |
| `stale_version` | `expected_etag` and/or `expected_updated_at` passed to `okf_update`, `okf_move`, `okf_delete`, or `okf_restore` no longer matches the stored document (another agent changed it) | Nothing was written. Re-read with `okf_read` and retry with the fresh `etag` / `updated_at` (or omit both parameters to return to last-write-wins). |

### Recovering from `okf_audit` findings

| Finding | Meaning | Fix |
| :--- | :--- | :--- |
| `index_stale` | An `index.md` auto-index marker block no longer matches the folder's contents | Preview with `okf_reindex(dry_run=true)` (`would_add` / `would_remove`), then apply with `okf_reindex(dry_run=false)`. Any write to that scope also refreshes the block. |
| `unindexed_documents` | Documents in a scope are missing from that scope's `index.md` | If the index has markers, `okf_reindex(dry_run=false)` (or any write in that scope) updates it. If it is hand-written, add the entry by hand or convert it with `okf_reindex(add_markers=true)`; `index.md` is reserved and cannot be edited with `okf_update`. |
| `index_missing_markers` | An `index.md` lacks the `<!-- okf:auto-index:start -->` / `<!-- okf:auto-index:end -->` block (or markers are out of order) | Preview with `okf_reindex(add_markers=true, dry_run=true)`, then apply with `okf_reindex(add_markers=true, dry_run=false)`. The block is appended after existing content, so remove any leftover manual list by hand. |
| `broken_links` | Relative link target does not exist and there is no `_archive/` copy | Fix or replace the link (for `## Related`, `okf_update(links=[...])` rewrites it) or create/restore the target. |
| `stale_links_to_archive` | Link points at a document that now lives only under `_archive/` | Expected after archiving the target. Restore the target with `okf_restore` (rewrites the links back) or repoint the link if you want a clean audit; links are reported with `source`, `target`, and `archived_path`. |
| `orphans` | Live document with no incoming relative links | Link to it from another document or from its `index.md` entry. |
| `frontmatter_issues` | `severity: "error"` means unreadable document or invalid YAML frontmatter; `severity: "warning"` covers missing `title`/`type`/`created_at`/`updated_at`, `non_canonical_doc_type`, frontmatter on `log.md` or a subdirectory `index.md`, and `log.md` entries outside `## YYYY-MM-DD` headings | Fix errors first (repair YAML by hand). Update metadata via `okf_update` (`title`, `doc_type`, `description`, `tags`) or by hand; `okf_reindex` never rewrites document frontmatter. Pass `strict_frontmatter=false` to hide only the timestamp and canonical-type warnings. |
| `duplicate_titles` / `empty_dirs` / `stale_documents` | Same normalized title used by several documents; empty subdirectories; documents older than `older_than_days` | Rename or merge duplicate titles. Preview pruning with `okf_reindex(prune_empty=true, dry_run=true)` then apply (`okf_move`/`okf_delete` also prune empty dirs). Refresh or archive stale notes. |

## Deploying safely

- **Bind address and port.** `server.host` defaults to `0.0.0.0` when omitted (code fallback `MCP_HOST`, then `0.0.0.0`) and `server.port` falls back to `MCP_PORT` or `8000`; `config.example.yaml` sets `host: "0.0.0.0"` and `port: 8765` to match the examples above. `python server.py` uses the config values while `uvicorn server:app --host ... --port ...` overrides them on the command line. Bind `127.0.0.1` for local-only use; `0.0.0.0` exposes every network interface.
- **Authentication, no built-in TLS.** `/mcp` requires a per-agent Bearer token (`Authorization: Bearer <token>`); tokens are the only auth and the server itself speaks plain HTTP. `/health` is unauthenticated and reports only status/version. Token comparison is constant-time; duplicate tokens fail config validation, and unresolved `${VAR}` references skip the agent with a warning in the logs.
- **Network exposure.** For LAN or remote use, restrict the port with a host firewall (e.g. `ufw` on Linux or macOS firewall rules) and connect over a VPN/mesh network (Tailscale, WireGuard) or an SSH tunnel. If clients connect over the internet, put a TLS-terminating reverse proxy (nginx, Caddy, ...) in front of it that forwards `/mcp` and the `Authorization` header. Never expose `0.0.0.0` directly to the public internet.
- **Secrets stay out of Git.** `.env`, `config.yaml`, `vault/`, `*.db*` and `user_tokens.json` are already in `.gitignore`. Commit only `.env.example`, `config.example.yaml`, and documentation; generate long random tokens and keep them in `.env`, referenced from `config.yaml` as `${ENV_VAR}`.
- **Config hot-reload vs. token rotation.** Edits to `config.yaml` (bundles, per-agent `ro`/`rw` grants, `${VAR}` references, `max_file_bytes`) hot-reload on the next request; an invalid `config.yaml` makes authenticated requests fail with HTTP 503 until fixed. `.env` is loaded into the process environment at startup, so changing token values or adding a variable in `.env` requires a restart. Changes to `server.host`/`server.port` also take effect only after a restart.
- **Rollback.** Keep bundle directories in Git (or another versioned backup) so notes can be diffed and rolled back alongside configuration.

## Notes

- **Documentation:** [docs/quick-reference.md](docs/quick-reference.md) covers the OKF v0.3 document format this server writes and expects (frontmatter, canonical `doc_type` values, reserved files, auto-index markers, link rules). [docs/spec.md](docs/spec.md) is the original architecture blueprint kept for background only — it is **historical / outdated** (SSE transport, SQLite storage) and does not describe the current server.
- **Timestamps:** Documents written via MCP always carry `created_at`/`updated_at`. For legacy or hand-written documents without them, `okf_search` falls back to the file's `mtime` (and reports which via `updated_at_source`), `okf_update` backfills a missing `created_at` from the file's `mtime` rather than the call time, and `okf_delete(mode="archive")` backfills a missing `created_at` from `mtime` and sets `updated_at` to the archive time (`archived_at`). `okf_reindex` never rewrites document frontmatter — use `okf_audit` to find documents that still need timestamps.
- **Rollback / Backup:** Keep your OKF bundle directories in Git for full version history and easy diffs/rollbacks.
- **Legacy SQLite:** The previous SQLite-backed implementation has been replaced; `ltm_store.db` is ignored by Git and unused by the OKF server. The tracked `user_tokens.json` file is a leftover placeholder from the SQLite era and is not read by the server.
- **License:** MIT (see [LICENSE](LICENSE)).
