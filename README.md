# MCP OKF Memory Server

A single-user, multi-bundle **Model Context Protocol (MCP)** memory server backed by plain **Open Knowledge Format (OKF v0.3)** Markdown directories.

Every bundle is just a folder of Markdown files with YAML frontmatter, `index.md`, `log.md`, and **relative Markdown links**—immediately readable and editable in **Obsidian**, **VS Code / Cursor**, **Git**, or any other AI tool.

## Key Features

- **Multiple Named OKF Bundles:** Point each bundle to any directory on disk (e.g., inside an Obsidian vault or a repository `docs/` folder).
- **Per-Agent `ro` / `rw` Access Control:** Each agent connects with its own Bearer token and sees only the bundles granted to it—with explicit read-only (`ro`) or read-write (`rw`) permissions.
- **Relative Markdown Links Everywhere:** No `[[wikilinks]]`, no absolute disk paths. Links are POSIX-relative (`../global/note.md`) so code editors, GitHub, and Obsidian graph view all work seamlessly.
- **Optimistic Concurrency:** `okf_read` (and every write response) returns a version handle — `etag` (content hash) and `updated_at`. `okf_update`, `okf_move` and `okf_delete` accept optional `expected_etag` / `expected_updated_at` and fail with error code `stale_version` (writing nothing) instead of silently overwriting a document another agent changed.
- **Safe Reorganization & Cleanup:** `okf_move` rewrites both incoming and outgoing relative links (skipping code blocks), `okf_delete` archives safely under `_archive/` by default (rewriting incoming links to the archived path by default, with optional `replace_links_with` for merging, and always reporting affected sources), and `okf_audit` reports broken links, stale links to `_archive/`, orphans, duplicates, missing frontmatter, empty directories, and stale docs.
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

**Index write rule:** every document present in a scope must also be listed in that scope's `index.md`. When an `index.md` has the auto-index marker block, `okf_write`, `okf_update`, `okf_move`, and `okf_delete` update the block automatically and their responses report `index_updated: true`. A hand-written `index.md` without markers is never modified automatically: those calls return `index_updated: false` plus an `index_warning` telling you to add the entry or run `okf_reindex(add_markers=true)`, and `okf_browse` / `okf_audit` report documents missing from an index under `unindexed_documents`.

**Converting a hand-written index:** run `okf_reindex(add_markers=true, dry_run=true)` first to preview the entries it would add (`would_add`) and remove (`would_remove`) per action, then `okf_reindex(add_markers=true, dry_run=false)` to append the marker block. The block is appended **after** existing content, so any old hand-written list remains behind (as duplicates) — remove it, or replace the manual list with the marker block by hand, since `index.md` is a reserved path and cannot be edited via `okf_update`. `okf_audit` reports `index_missing_markers` and `index_stale` so a missing or hand-broken marker block is never silent.

Hidden folders (`.obsidian/`, `.git/`, `.trash/`) are always ignored.

## MCP Tools (11)

| Tool | Access | Purpose |
| :--- | :---: | :--- |
| `okf_bundles` | `ro` | List bundles visible to this agent (`name`, `access`, `default`, `description`) |
| `okf_browse` | `ro` | Read `index.md`, list folders/documents, and flag `unindexed_documents` for a bundle scope |
| `okf_search` | `ro` | Search across title, tags, description, path, and body (all accessible bundles if `bundle` is omitted); supports Finnish inflection/typo matching and `offset` pagination. Every hit has a non-empty `updated_at` and an `updated_at_source` (`frontmatter` or `mtime`), so recency sorting always works |
| `okf_read` | `ro` | Read full YAML frontmatter, Markdown body, and relative links of a document, plus its version handle (`etag`, `updated_at`) |
| `okf_log` | `ro` | Read the latest entries from `log.md` |
| `okf_audit` | `ro` | Report broken links, stale links to `_archive/` (`stale_links_to_archive`), orphans, `unindexed_documents`, index marker/staleness issues, frontmatter issues (incl. `missing_created_at`, `missing_updated_at`, `non_canonical_doc_type` warnings; opt out with `strict_frontmatter=False`), duplicate titles, empty dirs, stale docs |
| `okf_write` | `rw` | Create (or overwrite) a document; updates `index.md` chain and `log.md` (`index_updated` / `index_warning`); returns the new `etag` / `updated_at` |
| `okf_update` | `rw` | Replace or append body and/or update frontmatter & `## Related` links (preserves unknown keys; reports `index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard (`stale_version` on mismatch); returns the new `etag` / `updated_at` |
| `okf_move` | `rw` | Move/rename a document, rewriting incoming **and** outgoing relative links, updating indexes & pruning empty dirs (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard for the source document; returns the moved document's `etag` / `updated_at` |
| `okf_delete` | `rw` | Archive under `_archive/` (default) or hard delete; always reports `incoming_links`; by default (`rewrite_incoming=True`) rewrites incoming links to the archived path, `replace_links_with` redirects them to a live doc instead (`index_updated` / `index_warning`); optional `expected_etag` / `expected_updated_at` guard |
| `okf_reindex` | `rw` | Rebuild auto-index blocks (dry-run lists `would_add` / `would_remove` entries) and prune empty dirs (`dry_run=True` by default) |

Recommended `doc_type` values: `concept`, `decision`, `preference`, `howto`, `reference`, `note`, `todo`.

### Archiving and incoming links

- `okf_delete(mode="archive")` always detects live documents that link to the removed path and returns them in `incoming_links` (empty only when no live document linked to it).
- The default `rewrite_incoming=True` rewrites those relative links to the archived copy (`../_archive/<path>`), so they keep resolving and `okf_audit` stays free of `broken_links`; the rewritten files are listed in `incoming_files_updated`. Pass `rewrite_incoming=False` to leave the links untouched (they are still reported in `incoming_links`).
- `replace_links_with="global/new-doc.md"` takes precedence over `rewrite_incoming` and points incoming links at that live document instead (useful when merging notes).
- `okf_audit` classifies any link whose target only exists under `_archive/` — either rewritten to `_archive/...` or still pointing at the old active path — in `stale_links_to_archive` (`source`, `target`, `archived_path`) rather than `broken_links`, so post-archive links are distinguishable from genuine typos.

### Optimistic concurrency (`expected_etag` / `expected_updated_at`)

Multiple agents may write to the same `rw` bundle. Without a precondition, `okf_update` / `okf_move` / `okf_delete` are last-write-wins. To detect that another agent changed a document since you read it, `okf_read` returns a **version handle** (also included in `okf_write` / `okf_update` / `okf_move` responses):

| Field | Format | Meaning |
| :--- | :--- | :--- |
| `etag` | `sha256:<16 hex>` | SHA-256 (first 16 hex chars) of the stored file text (frontmatter + body). Changes on **any** edit, including two writes inside the same second — the preferred precondition. |
| `updated_at` | `YYYY-MM-DDTHH:MM:SSZ` | Effective version timestamp: frontmatter `updated_at`, else `created_at`, else the file's mtime. 1-second resolution, so it cannot see two writes within one second. |

- Pass `expected_etag=<doc.etag>` and/or `expected_updated_at=<doc.updated_at>` to `okf_update`, `okf_move` (source document) or `okf_delete`. When both are given, both must match.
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
   ```powershell
   uv venv
   .\.venv\Scripts\Activate.ps1
   uv pip install -r requirements.txt
   ```

2. Copy `.env.example` → `.env` and `config.example.yaml` → `config.yaml`.

3. Define strong random tokens in `.env` and configure your bundle paths & per-agent `ro`/`rw` grants in `config.yaml`. Changes to `config.yaml` hot-reload automatically on the next request.

4. Start the server:
   ```bash
   uv run uvicorn server:app --host 0.0.0.0 --port 8765
   ```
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

## Testing

```powershell
uv run python -m unittest discover -s test -v
```

## Notes

- **Timestamps:** Documents written via MCP always carry `created_at`/`updated_at`. For legacy or hand-written documents without them, `okf_search` falls back to the file's `mtime` (and reports which via `updated_at_source`), `okf_update` backfills a missing `created_at` from the file's `mtime` rather than the call time, and `okf_delete(mode="archive")` backfills a missing `created_at` from `mtime` and sets `updated_at` to the archive time (`archived_at`). `okf_reindex` never rewrites document frontmatter — use `okf_audit` to find documents that still need timestamps.
- **Rollback / Backup:** Keep your OKF bundle directories in Git for full version history and easy diffs/rollbacks.
- **Legacy SQLite:** The previous SQLite-backed implementation has been replaced; `ltm_store.db` is ignored by Git and unused by the OKF server. The tracked `user_tokens.json` file is a leftover placeholder from the SQLite era and is not read by the server.
- **License:** MIT (see [LICENSE](LICENSE)).

## Linux & macOS Setup Notes
- Default binding: `config.py` resolves `server.host` with fallback `MCP_HOST` or `0.0.0.0` (matching `config.example.yaml` and the `uvicorn` command above), so all interfaces are exposed unless restricted. `server.port` falls back to `MCP_PORT` or `8000`; `config.example.yaml` sets `port: 8765` to match the examples above, and the `uvicorn` command overrides it with `--port 8765`.
- Local client examples use `http://127.0.0.1:8765/mcp` (Streamable HTTP, Bearer token required); `GET /health` is unauthenticated and reports server status. For LAN, VPN, or remote hosts, restrict exposure with a host firewall (such as `ufw` on Linux or macOS firewall rules) and authentication.
