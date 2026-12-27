#!/usr/bin/env python3
"""Protocol-level end-to-end smoke test for the OKF MCP server.

Boots a real ``uvicorn server:app`` subprocess against a throwaway temporary
directory (generated ``config.yaml``, temp bundle folders, placeholder tokens
and a random free port on 127.0.0.1), then talks to it over Streamable HTTP
MCP with Bearer tokens using the ``mcp`` client library.

Usage:
    .venv/bin/python scripts/e2e_smoke.py

Exit code is 0 only when every check passes. No machine-specific paths,
tokens or bundle names are used, and no network traffic leaves 127.0.0.1.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    import httpx2 as httpx_client
except ImportError:  # pragma: no cover - older mcp releases use httpx
    import httpx as httpx_client  # type: ignore[no-redef]

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

REPO_ROOT = Path(__file__).resolve().parent.parent

# Placeholder tokens. The config references them through ${ENV_VAR} so the
# real values only exist in the subprocess environment (never on disk).
TOKENS = {
    "alpha": "tok-alpha",
    "bravo": "tok-bravo",
    "guest": "tok-guest",
}
TOKEN_ENV_VARS = {
    "alpha": "E2E_TOKEN_ALPHA",
    "bravo": "E2E_TOKEN_BRAVO",
    "guest": "E2E_TOKEN_GUEST",
}
BUNDLE_NAMES = ("alpha", "bravo", "shared", "manual", "audit")

# Filled in by run_suite() before the checks execute.
URL = ""
HEALTH = ""
BUNDLE_ROOT: Path = Path(".")
RESULTS: list[tuple[bool, str, str]] = []


def check(cond: object, name: str, detail: str = "") -> bool:
    ok = bool(cond)
    RESULTS.append((ok, name, detail))
    print(("PASS " if ok else "FAIL ") + name + (f" -- {detail}" if detail and not ok else ""))
    return ok


class CheckFailure(AssertionError):
    """Raised when a tool call returns an unexpected success/error."""


class Agent:
    """An MCP client session authenticated as one configured agent."""

    def __init__(self, name: str):
        self.name = name
        self.stack = contextlib.AsyncExitStack()
        self.session: ClientSession | None = None

    async def __aenter__(self) -> "Agent":
        self.http = await self.stack.enter_async_context(
            httpx_client.AsyncClient(
                headers={"Authorization": f"Bearer {TOKENS[self.name]}"},
                timeout=30,
            )
        )
        streams = await self.stack.enter_async_context(
            streamable_http_client(URL, http_client=self.http)
        )
        read, write = streams[0], streams[1]
        self.session = await self.stack.enter_async_context(ClientSession(read, write))
        await self.session.initialize()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.stack.aclose()

    async def call(self, tool: str, **args):
        assert self.session is not None
        res = await self.session.call_tool(tool, args)
        txt = None
        if res.content:
            txt = getattr(res.content[0], "text", None)
        payload = None
        if isinstance(txt, str):
            try:
                payload = json.loads(txt)
            except Exception:
                payload = txt
        return bool(getattr(res, "is_error", False)), payload

    async def ok(self, tool: str, **args):
        err, payload = await self.call(tool, **args)
        if err:
            raise CheckFailure(f"{self.name}:{tool} unexpected error: {payload}")
        return payload

    async def err(self, tool: str, **args) -> dict:
        err, payload = await self.call(tool, **args)
        if not err:
            raise CheckFailure(f"{self.name}:{tool} expected error, got: {payload}")
        return payload.get("error", {}) if isinstance(payload, dict) else {"raw": payload}


# ---------------------------------------------------------------- HTTP checks
async def http_checks() -> None:
    async with httpx_client.AsyncClient(timeout=10) as c:
        h = await c.get(HEALTH)
        check(h.status_code == 200, "HTTP /health 200")
        j = h.json()
        check(
            j.get("status") == "online"
            and j.get("transport") == "streamable-http"
            and j.get("storage") == "okf"
            and j.get("okf_version") == "0.3",
            "HTTP /health payload",
            str(j),
        )
        check(
            isinstance(j.get("server_version"), str) and bool(j["server_version"]),
            "HTTP /health server_version",
            str(j),
        )
        started_at = j.get("started_at")
        check(
            isinstance(started_at, str)
            and len(started_at) == 20
            and started_at.endswith("Z")
            and "T" in started_at,
            "HTTP /health started_at ISO 8601 UTC",
            str(j),
        )
        check(
            isinstance(j.get("schema_hash"), str)
            and j["schema_hash"].startswith("sha256:")
            and len(j["schema_hash"]) == 23,
            "HTTP /health schema_hash",
            str(j),
        )
        check(
            isinstance(j.get("contract_hash"), str)
            and j["contract_hash"].startswith("sha256:")
            and len(j["contract_hash"]) == 23,
            "HTTP /health contract_hash",
            str(j),
        )
        check(
            str(BUNDLE_ROOT) not in str(j),
            "HTTP /health leaks no filesystem paths",
            str(j),
        )
        r = await c.post(URL, json={})
        check(r.status_code == 401, "POST /mcp without auth -> 401", str(r.status_code))
        r = await c.post(URL, headers={"Authorization": "Bearer nope"}, json={})
        check(r.status_code == 403, "POST /mcp bad token -> 403", str(r.status_code))
        r = await c.get(
            URL + "/sse",  # legacy SSE endpoint was removed
            headers={"Authorization": f"Bearer {TOKENS['alpha']}"},
        )
        check(r.status_code == 404, "GET /mcp/sse removed -> 404", str(r.status_code))
        r = await c.get(URL.rsplit("/mcp", 1)[0] + "/nope")
        check(r.status_code == 404, "GET unknown path -> 404", str(r.status_code))


# ---------------------------------------------------------------- main battery
async def battery() -> None:
    root = BUNDLE_ROOT

    async with Agent("alpha") as T, Agent("bravo") as W, Agent("guest") as G:
        assert T.session is not None

        # ---------------- tools & bundles
        tools = await T.session.list_tools()
        names = {t.name for t in tools.tools}
        expected = {
            "okf_bundles", "okf_browse", "okf_search", "okf_read", "okf_read_many",
            "okf_write", "okf_update", "okf_move", "okf_delete", "okf_restore",
            "okf_history", "okf_log", "okf_audit", "okf_reindex", "okf_import",
            "okf_import_revert",
        }
        check(names == expected, "tools/list == 16 okf tools", str(sorted(names)))
        hist_tool = next(t for t in tools.tools if t.name == "okf_history")
        check(
            "path" in hist_tool.input_schema.get("properties", {})
            and "limit" in hist_tool.input_schema.get("properties", {})
            and "path" in hist_tool.input_schema.get("required", []),
            "okf_history schema has path+limit",
        )
        restore_tool = next(t for t in tools.tools if t.name == "okf_restore")
        check(
            "revision" in restore_tool.input_schema.get("properties", {}),
            "okf_restore schema has revision",
        )
        upd = next(t for t in tools.tools if t.name == "okf_update")
        props = upd.input_schema.get("properties", {})
        check(
            "expected_etag" in props and "expected_updated_at" in props,
            "okf_update schema has concurrency params",
        )
        write_tool = next(t for t in tools.tools if t.name == "okf_write")
        wprops = write_tool.input_schema.get("properties", {})
        check(
            all(
                k in wprops
                for k in ("status", "verified", "stale_after", "superseded_by", "verify")
            )
            and all(
                k in props
                for k in ("status", "verified", "stale_after", "superseded_by", "verify")
            )
            and "generated" not in wprops
            and "generated" not in props,
            "okf_write/okf_update schemas expose lifecycle/provenance params (generated stays server-owned)",
            str(sorted(wprops)),
        )
        for tool_name in ("okf_write", "okf_update", "okf_move", "okf_delete"):
            t_ = next(t for t in tools.tools if t.name == tool_name)
            t_props = t_.input_schema.get("properties", {})
            check(
                "dry_run" in t_props and t_props["dry_run"].get("default") is False,
                f"{tool_name} schema has dry_run (default false)",
                str(sorted(t_props)),
            )
        s = next(t for t in tools.tools if t.name == "okf_search")
        check(
            "offset" in s.input_schema.get("properties", {})
            and "fuzzy" in s.input_schema.get("properties", {})
            and {
                "status",
                "current",
                "updated_since",
                "updated_before",
            }.issubset(s.input_schema.get("properties", {}))
            and s.input_schema["properties"]["current"].get("default") is False,
            "okf_search schema has offset+fuzzy+status/current/date filters",
            str(sorted(s.input_schema.get("properties", {}))),
        )
        rm_tool = next((t for t in tools.tools if t.name == "okf_read_many"), None)
        check(
            rm_tool is not None
            and "paths" in rm_tool.input_schema.get("properties", {})
            and "max_bytes" in rm_tool.input_schema.get("properties", {}),
            "okf_read_many schema has paths+max_bytes",
        )
        br_tool = next(t for t in tools.tools if t.name == "okf_browse")
        check(
            "include_body" in br_tool.input_schema.get("properties", {})
            and "max_bytes" in br_tool.input_schema.get("properties", {}),
            "okf_browse schema has include_body+max_bytes",
        )

        b = await T.ok("okf_bundles")
        names_ = {x["name"]: x["access"] for x in b["bundles"]}
        check(
            b["agent"] == "alpha"
            and names_
            == {"alpha": "rw", "bravo": "ro", "shared": "rw", "manual": "rw", "audit": "rw"},
            "okf_bundles alpha access map",
            str(names_),
        )
        check(
            any(x["default"] for x in b["bundles"] if x["name"] == "alpha"),
            "okf_bundles default flag on alpha",
        )
        stats_fields = {
            "document_count",
            "archived_count",
            "last_updated",
            "log_truncated",
        }
        for entry in b["bundles"]:
            check(
                stats_fields <= set(entry),
                f"okf_bundles stats fields for {entry.get('name')}",
                str(entry),
            )
            check(
                isinstance(entry.get("document_count"), int)
                and isinstance(entry.get("archived_count"), int)
                and isinstance(entry.get("log_truncated"), bool),
                f"okf_bundles stats types for {entry.get('name')}",
                str(entry),
            )
        alpha_entry = next(x for x in b["bundles"] if x["name"] == "alpha")
        check(
            alpha_entry["document_count"] == 0 and alpha_entry["archived_count"] == 0,
            "okf_bundles fresh alpha stats are zero",
            str(alpha_entry),
        )

        # ---------------- basic write/read
        w = await T.ok(
            "okf_write",
            title="First document",
            content="# Heading\n\nBody text.\n",
            bundle="alpha",
            slug="first-doc",
            doc_type="concept",
            description="Description of the first document",
            tags=["t1", "t2"],
        )
        check(w["path"] == "first-doc.md" and w["action"] == "write", "write returns path/action", str(w))
        check(
            str(w.get("etag", "")).startswith("sha256:") and w.get("updated_at"),
            "write returns etag+updated_at",
            str(w),
        )
        check(
            w.get("index_updated") is True and w.get("index_warning") is None,
            "write auto-updates index (index_updated True)",
            str(w),
        )

        rd = await T.ok("okf_read", bundle="alpha", path="first-doc.md")
        fm = rd["frontmatter"]
        check(
            fm.get("title") == "First document"
            and fm.get("type") == "concept"
            and fm.get("description") == "Description of the first document"
            and sorted(fm.get("tags", [])) == ["t1", "t2"],
            "read frontmatter matches write",
            str(fm),
        )
        check(rd.get("etag") == w["etag"], "read etag matches write etag")
        check(
            bool(fm.get("created_at")) and bool(fm.get("updated_at")),
            "write sets created_at/updated_at",
        )
        check(
            isinstance(fm.get("generated"), dict)
            and fm["generated"].get("by") == "process:alpha"
            and bool(fm["generated"].get("at")),
            "write sets generated from caller identity + server clock",
            str(fm.get("generated")),
        )

        # ---------------- lifecycle/provenance frontmatter (#48)
        lc = await T.ok(
            "okf_write",
            title="Lifecycle doc",
            content="Lifecycle body.\n",
            bundle="alpha",
            slug="lifecycle-doc",
            status="draft",
            verified={"by": "human:reviewer", "at": "2026-12-28T09:00:00Z"},
            stale_after="2027-01-31",
            superseded_by="first-doc.md",
            verify=True,
        )
        lfm = lc.get("frontmatter", {})
        check(
            lfm.get("status") == "draft"
            and lfm.get("stale_after") == "2027-01-31"
            and lfm.get("superseded_by") == "first-doc.md"
            and len(lfm.get("verified", [])) == 2
            and lfm["verified"][0].get("by") == "human:reviewer"
            and lfm["verified"][-1].get("by") == "process:alpha"
            and isinstance(lfm.get("generated"), dict)
            and lfm["generated"].get("by") == "process:alpha",
            "write stores status/verified/stale_after/superseded_by (+verify event)",
            str(lfm),
        )
        lrd = await T.ok("okf_read", bundle="alpha", path="lifecycle-doc.md")
        check(
            lrd["frontmatter"].get("status") == "draft"
            and lrd["frontmatter"].get("verified") == lfm.get("verified"),
            "lifecycle frontmatter round-trips through read",
            str(lrd["frontmatter"]),
        )
        gen0 = lrd["frontmatter"]["generated"]
        lc_ws = await T.ok(
            "okf_update",
            bundle="alpha",
            path="lifecycle-doc.md",
            content="# Lifecycle doc\n\nLifecycle   body.\n\n",
        )
        check(
            lc_ws.get("changed") is True
            and lc_ws["frontmatter"]["generated"] == gen0
            and lc_ws["frontmatter"]["updated_at"],
            "whitespace-only update keeps generated.at",
            str(lc_ws)[:300],
        )
        lc3 = await T.ok(
            "okf_update",
            bundle="alpha",
            path="lifecycle-doc.md",
            status="deprecated",
            verify=True,
        )
        check(
            lc3["frontmatter"].get("status") == "deprecated"
            and len(lc3["frontmatter"].get("verified", [])) == 3
            and lc3["frontmatter"]["verified"][-1].get("by") == "process:alpha"
            and lc3["frontmatter"]["generated"] == gen0,
            "update sets status + verify appends event, generated kept on metadata edit",
            str(lc3["frontmatter"]),
        )
        # Let the clock tick so a meaningful edit gets a distinct generated.at.
        await asyncio.sleep(1.1)
        lc_real = await T.ok(
            "okf_update",
            bundle="alpha",
            path="lifecycle-doc.md",
            content="# Lifecycle doc\n\nMeaningfully new body.\n",
        )
        check(
            lc_real["frontmatter"]["generated"].get("by") == "process:alpha"
            and lc_real["frontmatter"]["generated"].get("at") != gen0.get("at"),
            "meaningful body edit bumps generated.at",
            str(lc_real["frontmatter"].get("generated")),
        )
        bad_status = await T.err(
            "okf_update", bundle="alpha", path="lifecycle-doc.md", status="archived"
        )
        check(
            bad_status.get("code") == "validation"
            and "archived" in bad_status.get("message", ""),
            "status=archived rejected as validation error",
            str(bad_status),
        )
        bad_stale = await T.err(
            "okf_update", bundle="alpha", path="lifecycle-doc.md", stale_after="soon"
        )
        check(
            bad_stale.get("code") == "validation",
            "malformed stale_after rejected as validation error",
            str(bad_stale),
        )

        # Archive -> restore round-trip: explicit status restored, unset stays absent.
        la = await T.ok("okf_delete", bundle="alpha", path="lifecycle-doc.md")
        larch = await T.ok("okf_read", bundle="alpha", path=la["archived_to"])
        check(
            larch["frontmatter"].get("status") == "archived"
            and larch["frontmatter"].get("archived_from_status") == "deprecated",
            "archive records archived_from_status for explicit status",
            str(larch["frontmatter"]),
        )
        lr = await T.ok("okf_restore", bundle="alpha", path=la["archived_to"])
        check(
            lr.get("status") == "deprecated"
            and lr["frontmatter"].get("status") == "deprecated"
            and "archived_from_status" not in lr["frontmatter"],
            "restore brings back the prior explicit status",
            str(lr["frontmatter"]),
        )
        await T.ok("okf_write", title="Plain lifecycle", content="Plain.\n", bundle="alpha", slug="plain-lifecycle")
        pa = await T.ok("okf_delete", bundle="alpha", path="plain-lifecycle.md")
        parch = await T.ok("okf_read", bundle="alpha", path=pa["archived_to"])
        check(
            "archived_from_status" not in parch["frontmatter"],
            "archive omits archived_from_status when status was unset",
            str(parch["frontmatter"]),
        )
        pr = await T.ok("okf_restore", bundle="alpha", path=pa["archived_to"])
        check(
            pr.get("status") == "stable"
            and "status" not in pr["frontmatter"]
            and "archived_from_status" not in pr["frontmatter"],
            "restore of unset status removes the status key (implicit stable)",
            str(pr["frontmatter"]),
        )

        # ---------------- batch read: okf_read_many + okf_browse(include_body=True)
        rm = await T.ok("okf_read_many", bundle="alpha", paths=["first-doc.md", "missing-doc.md"])
        check(
            rm["count"] == 1
            and rm["items"][0] == rd
            and [(e["path"], e["code"]) for e in rm["errors"]] == [("missing-doc.md", "not_found")]
            and rm["truncated"] is False,
            "read_many returns items + per-path error without failing",
            str(rm)[:300],
        )
        brm = await T.ok("okf_browse", bundle="alpha", include_body=True)
        brm_doc = next(d for d in brm["documents"] if d["path"] == "first-doc.md")
        bref = await T.ok("okf_browse", bundle="alpha")
        check(
            brm["truncated"] is False
            and brm_doc["body"] == rd["body"]
            and brm_doc["etag"] == rd["etag"]
            and all("body" not in d and "etag" not in d for d in bref["documents"])
            and "truncated" not in bref,
            "browse include_body adds body+etag; default output unchanged",
            str(brm_doc)[:200],
        )

        aroot = root / "alpha"
        idx = (aroot / "index.md").read_text(encoding="utf-8")
        check(
            "okf:auto-index:start" in idx and "first-doc.md" in idx,
            "index.md has marker block with new row",
        )
        logt = (aroot / "log.md").read_text(encoding="utf-8")
        check(not logt.lstrip().startswith("---"), "fresh log.md has no frontmatter")
        check(
            "first-doc.md" in logt and re.search(r"(?m)^## \d{4}-\d{2}-\d{2}$", logt),
            "fresh log.md has date heading with WRITE line",
        )

        # ---------------- duplicate write / overwrite
        e = await T.err("okf_write", title="Dup", content="x", bundle="alpha", slug="first-doc")
        check(e.get("code") == "exists", "duplicate write -> exists error", str(e))
        e_res = await T.call("okf_write", title="Dup", content="x", bundle="alpha", slug="first-doc")
        check(
            e_res[0] is True and isinstance(e_res[1], dict) and "error" in e_res[1],
            "tool error is isError + structured payload",
        )

        w2 = await T.ok(
            "okf_write",
            title="First document",
            content="# New content\n",
            bundle="alpha",
            slug="first-doc",
            overwrite=True,
        )
        check(w2["path"] == "first-doc.md" and w2["etag"] != w["etag"], "overwrite=True replaces doc")

        # ---------------- unicode title/slug
        wu = await T.ok(
            "okf_write",
            title="Ääkkösiä & testi / spesiaali?",
            content="Sisältö 😀🇫🇮\n",
            bundle="alpha",
        )
        p = wu["path"]
        check(
            re.fullmatch(r"[a-z0-9][a-z0-9._-]*\.md", p) is not None and "/" not in p,
            "unicode title slugified safely",
            p,
        )
        ru = await T.ok("okf_read", bundle="alpha", path=p)
        check(
            "😀" in ru["body"] and ru["frontmatter"]["title"] == "Ääkkösiä & testi / spesiaali?",
            "unicode content roundtrip",
        )

        # ---------------- nested scope write + subdir index
        wn = await T.ok(
            "okf_write",
            title="Nested",
            content="Nested body.\n",
            bundle="alpha",
            scope="projects/2026",
            slug="nested",
        )
        check(wn["path"] == "projects/2026/nested.md", "nested scope path", wn["path"])
        subidx = aroot / "projects" / "2026" / "index.md"
        check(subidx.is_file(), "subdir index.md created")
        if subidx.is_file():
            t = subidx.read_text(encoding="utf-8")
            check(
                not t.lstrip().startswith("---") and "# " in t and "okf:auto-index:start" in t,
                "subdir index has no frontmatter, has heading+markers",
            )
        br = await T.ok("okf_browse", bundle="alpha")
        check(
            any(f.startswith("projects") for f in br.get("folders", [])),
            "root browse lists folder projects",
            str(br.get("folders")),
        )

        # ---------------- update replace / append / metadata
        r2 = await T.ok("okf_read", bundle="alpha", path="first-doc.md")
        await asyncio.sleep(1.05)
        up = await T.ok(
            "okf_update",
            bundle="alpha",
            path="first-doc.md",
            content="# Updated\n\nNew body.\n",
            mode="replace",
            expected_etag=r2["etag"],
        )
        check(
            up["etag"] != r2["etag"] and up["updated_at"] != r2["updated_at"],
            "update bumps etag+updated_at",
            str(up),
        )
        r3 = await T.ok("okf_read", bundle="alpha", path="first-doc.md")
        check(
            r3["frontmatter"]["created_at"] == r2["frontmatter"]["created_at"]
            and "New body" in r3["body"],
            "update preserves created_at, replaces body",
        )
        check(
            r3["frontmatter"]["title"] == "First document",
            "update preserves metadata by default",
        )

        wt = await T.ok(
            "okf_write",
            title="Append target",
            content="Body.\n",
            bundle="alpha",
            slug="append-test",
            links=["first-doc.md"],
        )
        ua = await T.ok(
            "okf_update",
            bundle="alpha",
            path="append-test.md",
            content="Appended line.\n",
            mode="append",
        )
        ra = await T.ok("okf_read", bundle="alpha", path="append-test.md")
        body = ra["body"]
        check(
            "Appended line" in body and body.index("Appended line.") < body.index("## Related"),
            "append inserts before ## Related",
            body,
        )
        check(
            len(ra["links"]) == 1 and ra["links"][0]["target"] == "first-doc.md",
            "append preserves links",
        )

        um = await T.ok(
            "okf_update",
            bundle="alpha",
            path="append-test.md",
            title="New title",
            description="New description",
            doc_type="howto",
            tags=["x"],
        )
        rm = await T.ok("okf_read", bundle="alpha", path="append-test.md")
        fm2 = rm["frontmatter"]
        check(
            fm2["title"] == "New title"
            and fm2["description"] == "New description"
            and fm2["type"] == "howto"
            and fm2["tags"] == ["x"],
            "metadata-only update applied",
            str(fm2),
        )
        idxnow = (aroot / "index.md").read_text(encoding="utf-8")
        check("New title" in idxnow, "index row updated after title change")

        ul = await T.ok("okf_update", bundle="alpha", path="append-test.md", links=[])
        rl = await T.ok("okf_read", bundle="alpha", path="append-test.md")
        check(rl["links"] == [], "update links=[] clears links", str(rl["links"]))

        e = await T.err("okf_update", bundle="alpha", path="nonexistent.md", content="x")
        check(e.get("code") == "not_found", "update nonexistent -> not_found", str(e))

        # ---------------- reserved paths / traversal / security
        for tool, kwargs in [
            ("okf_update", dict(bundle="alpha", path="index.md", content="x")),
            ("okf_delete", dict(bundle="alpha", path="index.md")),
            ("okf_move", dict(bundle="alpha", from_path="index.md", to_path="other.md")),
        ]:
            try:
                e = await T.err(tool, **kwargs)
                check(e.get("code") == "access_denied", f"reserved path blocked: {tool}", str(e))
            except CheckFailure as exc:
                check(False, f"reserved path blocked: {tool}", str(exc))
        wres = await T.ok("okf_write", title="Index", content="x", bundle="alpha", slug="index")
        check(
            wres["path"] != "index.md" and wres["path"].endswith(".md"),
            "write slug=index avoids reserved index.md",
            str(wres["path"]),
        )
        for name, tool, kwargs in [
            ("read ../../", "okf_read", dict(bundle="alpha", path="../../config.yaml")),
            ("read abs path", "okf_read", dict(bundle="alpha", path="/etc/passwd")),
            ("write scope ..", "okf_write", dict(bundle="alpha", title="Evil", content="x", scope="../evil")),
            ("write into _archive", "okf_write", dict(bundle="alpha", title="Arch", content="x", scope="_archive")),
        ]:
            e = await T.err(tool, **kwargs)
            check(e.get("code") in ("access_denied", "not_found"), f"traversal blocked: {name}", str(e))

        e = await T.err("okf_read", bundle="alpha", path="does-not-exist.md")
        check(e.get("code") == "not_found", "read nonexistent -> not_found", str(e))
        e = await T.err("okf_read", bundle="nope", path="x.md")
        check(e.get("code") == "not_found", "unknown bundle -> not_found", str(e))

        # ---------------- cross-bundle ACL
        wb = await W.ok("okf_write", title="Beta doc", content="Beta.\n", bundle="bravo", slug="beta-doc")
        check(wb["path"] == "beta-doc.md", "bravo writes own bundle bravo")
        rb = await T.ok("okf_read", bundle="bravo", path="beta-doc.md")
        check(rb["frontmatter"]["title"] == "Beta doc", "alpha has ro read on bravo")
        e = await T.err("okf_write", title="No", content="x", bundle="bravo", slug="nope")
        check(e.get("code") == "access_denied", "alpha write on ro bundle -> access_denied", str(e))
        e = await W.err("okf_read", bundle="alpha", path="first-doc.md")
        check(e.get("code") == "not_found", "bravo cannot read alpha -> not_found", str(e))
        wb2 = await W.ok("okf_bundles")
        check(
            {x["name"]: x["access"] for x in wb2["bundles"]}
            == {"bravo": "rw", "shared": "rw"},
            "bravo bundles map",
            str(wb2),
        )

        # ---------------- dry_run previews (no side effects, same payload shape)
        aroot = root / "alpha"
        log_before = (aroot / "log.md").read_text(encoding="utf-8")
        idx_before = (aroot / "index.md").read_text(encoding="utf-8")
        wd = await T.ok(
            "okf_write", title="Preview Only", content="P.\n", bundle="alpha", slug="preview-only", dry_run=True
        )
        check(
            wd.get("dry_run") is True
            and wd.get("path") == "preview-only.md"
            and wd.get("index_updated") is True
            and not (aroot / "preview-only.md").exists(),
            "write dry_run predicts path without creating the file",
            str(wd),
        )
        ud = await T.ok(
            "okf_update", bundle="alpha", path="first-doc.md", content="Changed.\n", dry_run=True
        )
        check(
            ud.get("dry_run") is True
            and ud.get("path") == "first-doc.md"
            and str(ud.get("etag", "")).startswith("sha256:")
            and "Changed." not in (aroot / "first-doc.md").read_text(encoding="utf-8"),
            "update dry_run predicts new etag without writing",
            str(ud),
        )
        check(
            (aroot / "log.md").read_text(encoding="utf-8") == log_before
            and (aroot / "index.md").read_text(encoding="utf-8") == idx_before,
            "write/update dry_run leaves log.md and index.md byte-identical",
        )
        e = await T.err(
            "okf_write", title="Dup", content="x", bundle="alpha", slug="first-doc", dry_run=True
        )
        check(e.get("code") == "exists", "write dry_run returns exists like a real call", str(e))

        # ---------------- move with link rewriting
        await T.ok("okf_write", title="Move me", content="Move target.\n", bundle="alpha", slug="move-me")
        await T.ok(
            "okf_write",
            title="Linker",
            content="Linker body.\n",
            bundle="alpha",
            slug="linker",
            links=["move-me.md"],
        )
        log_before = (aroot / "log.md").read_text(encoding="utf-8")
        idx_before = (aroot / "index.md").read_text(encoding="utf-8")
        linker_before = (aroot / "linker.md").read_text(encoding="utf-8")
        md = await T.ok(
            "okf_move", bundle="alpha", from_path="move-me.md", to_path="sub/moved.md", dry_run=True
        )
        check(
            md.get("dry_run") is True
            and md.get("to_path") == "sub/moved.md"
            and "linker.md" in md.get("incoming_files_updated", [])
            and (aroot / "move-me.md").is_file()
            and not (aroot / "sub" / "moved.md").exists(),
            "move dry_run predicts rewrites without moving anything",
            str(md),
        )
        dd = await T.ok(
            "okf_delete",
            bundle="alpha",
            path="move-me.md",
            mode="archive",
            reason="preview",
            dry_run=True,
        )
        check(
            dd.get("dry_run") is True
            and dd.get("archived_to") == "_archive/move-me.md"
            and "linker.md" in dd.get("incoming_links", [])
            and "linker.md" in dd.get("incoming_files_updated", [])
            and (aroot / "move-me.md").is_file()
            and not (aroot / "_archive" / "move-me.md").exists(),
            "archive dry_run reports incoming links without archiving",
            str(dd),
        )
        check(
            (aroot / "log.md").read_text(encoding="utf-8") == log_before
            and (aroot / "index.md").read_text(encoding="utf-8") == idx_before
            and (aroot / "linker.md").read_text(encoding="utf-8") == linker_before,
            "move/archive dry_run leaves log.md, index.md and sources byte-identical",
        )
        mv = await T.ok("okf_move", bundle="alpha", from_path="move-me.md", to_path="sub/moved.md")
        check(
            mv.get("to_path") == "sub/moved.md"
            and "linker.md" in mv.get("incoming_files_updated", []),
            "move reports incoming files updated",
            str(mv),
        )
        rlink = await T.ok("okf_read", bundle="alpha", path="linker.md")
        check(
            any(l["target"] == "sub/moved.md" for l in rlink["links"]),
            "move rewrote incoming link",
            str(rlink["links"]),
        )
        brs = await T.ok("okf_browse", bundle="alpha", scope="sub")
        check(
            any(d["path"] == "sub/moved.md" for d in brs["documents"]),
            "browse scope lists moved doc",
        )
        e = await T.err("okf_move", bundle="alpha", from_path="sub/moved.md", to_path="linker.md")
        check(e.get("code") == "conflict", "move onto existing -> conflict", str(e))

        # ---------------- archive semantics
        ad = await T.ok("okf_delete", bundle="alpha", path="sub/moved.md", reason="test archive")
        check(ad["archived_to"] == "_archive/sub/moved.md", "archive path under _archive", str(ad))
        check(
            "linker.md" in ad.get("incoming_links", [])
            and "linker.md" in ad.get("incoming_files_updated", []),
            "archive reports+rewrites incoming links",
            str(ad),
        )
        arch_file = aroot / "_archive" / "sub" / "moved.md"
        check(arch_file.is_file(), "archived file on disk")
        arch_txt = arch_file.read_text(encoding="utf-8")
        check(
            "status: archived" in arch_txt
            and "archived_at:" in arch_txt
            and "archived_reason:" in arch_txt,
            "archived frontmatter fields",
        )
        m = re.search(r"updated_at: '([^']+)'", arch_txt)
        m2 = re.search(r"archived_at: '([^']+)'", arch_txt)
        check(
            m and m2 and m.group(1) == m2.group(1),
            "archived updated_at == archived_at",
            str(m and m.group(1)) + " vs " + str(m2 and m2.group(1)),
        )
        rlink2 = await T.ok("okf_read", bundle="alpha", path="linker.md")
        check(
            any(l["target"] == "_archive/sub/moved.md" for l in rlink2["links"]),
            "archiving rewrote incoming link to _archive",
            str(rlink2["links"]),
        )
        au = await T.ok("okf_audit", bundle="alpha")
        check(
            au["broken_links"] == []
            and any(x["source"] == "linker.md" for x in au.get("stale_links_to_archive", [])),
            "audit: stale_links_to_archive, no broken_links",
            str(au.get("broken_links")) + str(au.get("stale_links_to_archive")),
        )
        e = await T.err("okf_read", bundle="alpha", path="sub/moved.md")
        check(e.get("code") == "not_found", "archived doc not readable via old path", str(e))
        br2 = await T.ok("okf_browse", bundle="alpha")
        check(
            not any(d["path"] == "sub/moved.md" for d in br2["documents"]),
            "browse excludes archived doc",
        )

        # archive with rewrite_incoming=False leaves broken link
        await T.ok("okf_write", title="Old target", content="Old.\n", bundle="alpha", slug="old-target")
        await T.ok(
            "okf_write",
            title="Old source",
            content="Source.\n",
            bundle="alpha",
            slug="old-source",
            links=["old-target.md"],
        )
        ad2 = await T.ok("okf_delete", bundle="alpha", path="old-target.md", rewrite_incoming=False)
        check(
            "old-source.md" in ad2.get("incoming_links", [])
            and ad2.get("incoming_files_updated") == [],
            "archive rewrite_incoming=False still reports incoming_links",
            str(ad2),
        )
        rs = await T.ok("okf_read", bundle="alpha", path="old-source.md")
        check(
            any(l["target"] == "old-target.md" for l in rs["links"]),
            "no rewrite when rewrite_incoming=False",
        )
        au2 = await T.ok("okf_audit", bundle="alpha")
        check(
            any(x.get("source") == "old-source.md" for x in au2.get("stale_links_to_archive", [])),
            "audit reports stale_links_to_archive after no-rewrite archive",
            str(au2.get("stale_links_to_archive")) + str(au2.get("broken_links")),
        )
        # clean that broken link by archiving source
        await T.ok("okf_delete", bundle="alpha", path="old-source.md")

        # replace_links_with precedence
        await T.ok("okf_write", title="Merge target", content="T.\n", bundle="alpha", slug="merge-target")
        await T.ok(
            "okf_write",
            title="Merge source",
            content="S.\n",
            bundle="alpha",
            slug="merge-source",
            links=["merge-target.md"],
        )
        await T.ok("okf_write", title="Merge dest", content="D.\n", bundle="alpha", slug="merge-dest")
        ad3 = await T.ok(
            "okf_delete",
            bundle="alpha",
            path="merge-target.md",
            replace_links_with="merge-dest.md",
        )
        rg = await T.ok("okf_read", bundle="alpha", path="merge-source.md")
        check(
            any(l["target"] == "merge-dest.md" for l in rg["links"]),
            "replace_links_with takes precedence",
            str(rg["links"]),
        )
        await T.ok("okf_delete", bundle="alpha", path="merge-source.md")
        await T.ok("okf_delete", bundle="alpha", path="merge-dest.md")

        # permanent delete
        await T.ok("okf_write", title="Perm delete", content="Gone.\n", bundle="alpha", slug="perm-delete")
        pd = await T.ok("okf_delete", bundle="alpha", path="perm-delete.md", mode="delete")
        check(
            not (aroot / "perm-delete.md").exists()
            and not (aroot / "_archive" / "perm-delete.md").exists(),
            "permanent delete removes file",
            str(pd),
        )
        e = await T.err("okf_delete", bundle="alpha", path="perm-delete.md")
        check(e.get("code") == "not_found", "delete nonexistent -> not_found", str(e))

        # size limit
        e = await T.err("okf_write", title="Big", content="x" * 45000, bundle="alpha", slug="big-doc")
        check(e.get("code") == "validation", "oversize write -> validation error", str(e))
        check(not (aroot / "big-doc.md").exists(), "oversize write left no file")

        # ---------------- concurrency
        cd = await T.ok("okf_write", title="CC doc", content="v1.\n", bundle="alpha", slug="cc-doc")
        e1 = cd["etag"]
        e = await T.err(
            "okf_update",
            bundle="alpha",
            path="cc-doc.md",
            content="v2.\n",
            expected_etag="sha256:deadbeefdeadbeef",
        )
        check(e.get("code") == "stale_version", "wrong expected_etag -> stale_version", str(e))
        rc = await T.ok("okf_read", bundle="alpha", path="cc-doc.md")
        check("v1." in rc["body"], "failed conditional update wrote nothing")
        u1 = await T.ok(
            "okf_update",
            bundle="alpha",
            path="cc-doc.md",
            content="v2.\n",
            expected_etag=e1,
        )
        check(u1["etag"] != e1, "conditional update with correct etag succeeds")
        e = await T.err(
            "okf_update",
            bundle="alpha",
            path="cc-doc.md",
            content="v3.\n",
            expected_etag=e1,
        )
        check(e.get("code") == "stale_version", "replayed old etag -> stale_version", str(e))
        e = await T.err(
            "okf_update",
            bundle="alpha",
            path="cc-doc.md",
            content="v3.\n",
            expected_updated_at="2000-01-01T00:00:00Z",
        )
        check(e.get("code") == "stale_version", "wrong expected_updated_at -> stale_version", str(e))
        e = await T.err(
            "okf_move",
            bundle="alpha",
            from_path="cc-doc.md",
            to_path="cc2.md",
            expected_etag=e1,
        )
        check(e.get("code") == "stale_version", "stale etag blocks move", str(e))
        e = await T.err("okf_delete", bundle="alpha", path="cc-doc.md", expected_etag=e1)
        check(e.get("code") == "stale_version", "stale etag blocks delete", str(e))

        # concurrent writers on shared bundle: exactly one wins
        sd = await T.ok("okf_write", title="Shared race", content="base.\n", bundle="shared", slug="race-doc")
        base_etag = sd["etag"]
        rr = await W.ok("okf_read", bundle="shared", path="race-doc.md")
        check(rr["etag"] == base_etag, "shared doc readable by bravo with same etag")
        res = await asyncio.gather(
            T.call("okf_update", bundle="shared", path="race-doc.md", content="from T.\n", expected_etag=base_etag),
            W.call("okf_update", bundle="shared", path="race-doc.md", content="from W.\n", expected_etag=base_etag),
            return_exceptions=False,
        )
        errs = [r for r in res if r[0]]
        oks = [r for r in res if not r[0]]
        check(
            len(oks) == 1
            and len(errs) == 1
            and errs[0][1]["error"]["code"] == "stale_version",
            "concurrent updates: exactly one success, one stale_version",
            f"oks={len(oks)} errs={errs}",
        )
        fin = await T.ok("okf_read", bundle="shared", path="race-doc.md")
        check("from " in fin["body"], "race winner content persisted")

        # ---------------- revision snapshots (#49)
        rv_w = await T.ok(
            "okf_write",
            title="Demo Document",
            content="qqzzxx uniquemarker original body.\n",
            bundle="alpha",
            slug="revision-demo",
        )
        rvh0 = await T.ok("okf_history", bundle="alpha", path="revision-demo.md")
        check(
            rvh0["revisions"] == [] and rvh0["count"] == 0 and rvh0["total"] == 0,
            "history empty for untouched document",
            str(rvh0)[:200],
        )
        st_before = await T.ok("okf_bundles")
        alpha_before = next(x for x in st_before["bundles"] if x["name"] == "alpha")
        rv_u = await T.ok(
            "okf_update", bundle="alpha", path="revision-demo.md", content="Fresh live body.\n"
        )
        snap = rv_u.get("snapshot") or {}
        check(
            rv_u.get("changed") is True and snap.get("reason") == "update-replace",
            "update replace creates a snapshot",
            str(rv_u)[:250],
        )
        rvh = await T.ok("okf_history", bundle="alpha", path="revision-demo.md")
        item = rvh["revisions"][0] if rvh["revisions"] else {}
        check(
            rvh["count"] == 1
            and rvh["total"] == 1
            and item.get("revision") == snap.get("revision")
            and item.get("sha256") == snap.get("sha256")
            and item.get("size") == snap.get("size")
            and item.get("etag") == rv_w["etag"]
            and item.get("agent") == "alpha"
            and item.get("reason") == "update-replace"
            and item.get("revision_path", "").startswith("_archive/revisions/revision-demo.md/"),
            "okf_history lists snapshot with matching size/sha256/etag",
            str(rvh)[:300],
        )
        rv_noop = await T.ok(
            "okf_update", bundle="alpha", path="revision-demo.md", content="Fresh live body.\n"
        )
        check(
            rv_noop.get("changed") is False and rv_noop.get("snapshot") is None,
            "identical replace is a no-op (changed=false)",
            str(rv_noop)[:200],
        )
        rvh_noop = await T.ok("okf_history", bundle="alpha", path="revision-demo.md")
        check(rvh_noop["total"] == 1, "no-op update adds no snapshot", str(rvh_noop)[:200])
        s_snap = await T.ok("okf_search", query="qqzzxx", bundle="alpha")
        check(s_snap["count"] == 0, "revision snapshot invisible to default search", str(s_snap)[:200])
        au_rev = await T.ok("okf_audit", bundle="alpha")
        check(
            all(
                "_archive/revisions" not in json.dumps(x)
                for x in (
                    au_rev["broken_links"],
                    au_rev["stale_links_to_archive"],
                    au_rev["frontmatter_issues"],
                )
            ),
            "okf_audit ignores revision snapshots",
            str(au_rev)[:200],
        )
        st_after = await T.ok("okf_bundles")
        alpha_after = next(x for x in st_after["bundles"] if x["name"] == "alpha")
        check(
            alpha_after["document_count"] == alpha_before["document_count"]
            and alpha_after["archived_count"] == alpha_before["archived_count"],
            "revision snapshot leaves document/archived counts unchanged",
            f"{alpha_before} -> {alpha_after}",
        )
        e_conf = await T.err(
            "okf_restore", bundle="alpha", path="revision-demo.md", revision="latest"
        )
        check(
            e_conf.get("code") == "conflict",
            "restore revision over existing doc without guard -> conflict",
            str(e_conf),
        )
        e_stale = await T.err(
            "okf_restore",
            bundle="alpha",
            path="revision-demo.md",
            revision="latest",
            expected_etag="sha256:0000000000000000",
        )
        check(
            e_stale.get("code") == "stale_version",
            "restore revision with stale expected_etag -> stale_version",
            str(e_stale),
        )
        rv_live = await T.ok("okf_read", bundle="alpha", path="revision-demo.md")
        rv_res = await T.ok(
            "okf_restore",
            bundle="alpha",
            path="revision-demo.md",
            revision="latest",
            expected_etag=rv_live["etag"],
        )
        rv_restored = await T.ok("okf_read", bundle="alpha", path="revision-demo.md")
        check(
            rv_res.get("action") == "restore_revision"
            and rv_res.get("revision") == snap.get("revision")
            and rv_res.get("overwritten") is True
            and (rv_res.get("snapshot") or {}).get("reason") == "restore-overwrite"
            and "qqzzxx uniquemarker" in rv_restored["body"]
            and rv_restored["etag"] == rv_res.get("etag")
            and rv_restored["frontmatter"]["updated_at"] == rv_res.get("updated_at"),
            "restore revision brings the old body back",
            str(rv_res)[:250],
        )
        rvvh = await T.ok("okf_history", bundle="alpha", path="revision-demo.md")
        check(
            rvvh["total"] == 2 and rvvh["revisions"][0].get("reason") == "restore-overwrite",
            "restore snapshots the overwritten content first",
            str(rvvh)[:250],
        )
        rv_log = await T.ok(
            "okf_log", bundle="alpha", limit=50, path_prefix="revision-demo.md"
        )
        rv_actions = [it["action"] for it in rv_log["items"]]
        check(
            "SNAPSHOT" in rv_actions and "RESTORE" in rv_actions,
            "revision log has SNAPSHOT and RESTORE entries",
            str(rv_actions),
        )
        restore_item = next((it for it in rv_log["items"] if it["action"] == "RESTORE"), {})
        check(
            restore_item.get("from_path") == snap.get("revision_path")
            and restore_item.get("to_path") == "revision-demo.md"
            and restore_item.get("reason") == f"revision {snap.get('revision')}"
            and "[size=" in restore_item.get("raw", "")
            and "sha256=" in restore_item.get("raw", ""),
            "RESTORE revision log entry has from/to/reason and fingerprint",
            str(restore_item)[:250],
        )
        e_unknown_rev = await T.err(
            "okf_restore",
            bundle="alpha",
            path="revision-demo.md",
            revision="does-not-exist",
            overwrite=True,
        )
        check(
            e_unknown_rev.get("code") == "not_found",
            "unknown revision -> not_found",
            str(e_unknown_rev),
        )
        await T.ok(
            "okf_write",
            title="Revision delete",
            content="DELETE-MARKER body.\n",
            bundle="alpha",
            slug="revision-delete",
        )
        d_rev = await T.ok(
            "okf_delete", bundle="alpha", path="revision-delete.md", mode="delete"
        )
        h_rev = await T.ok("okf_history", bundle="alpha", path="revision-delete.md")
        check(
            (d_rev.get("snapshot") or {}).get("reason") == "delete-permanent"
            and h_rev["total"] == 1
            and h_rev["revisions"][0].get("reason") == "delete-permanent",
            "permanent delete snapshots content",
            str(d_rev)[:200],
        )

        # ---------------- search
        await T.ok(
            "okf_write",
            title="Työkalut ja työpaja",
            content="Työkalut ovat täällä.\n",
            bundle="alpha",
            slug="tyokalut",
            tags=["tool"],
        )
        s1 = await T.ok("okf_search", query="työkaluja", bundle="alpha")
        check(
            s1["count"] >= 1
            and any(r["path"] == "tyokalut.md" and r.get("match") == "fuzzy" for r in s1["results"]),
            "fuzzy search finds inflected word",
            str(s1.get("results"))[:200],
        )
        s2 = await T.ok("okf_search", query="työkaluja", bundle="alpha", fuzzy=False)
        check(s2["count"] == 0, "fuzzy=False exact-only -> no inflection hit", str(s2["count"]))
        s3 = await T.ok("okf_search", query="työkalut", bundle="alpha")
        check(
            any(r["path"] == "tyokalut.md" and r.get("match") == "exact" for r in s3["results"]),
            "exact query returns match=exact",
        )
        check(
            all(
                r.get("updated_at") and r.get("updated_at_source") in ("frontmatter", "mtime")
                for r in s3["results"]
            ),
            "search hits carry updated_at+source",
        )
        check(all(isinstance(r.get("score"), int) for r in s3["results"]), "search score int")
        check(all("snippet" in r for r in s3["results"]), "search results have snippet")

        st = await T.ok("okf_search", query="työkalut", bundle="alpha", tags=["tool"])
        check(
            st["total"] >= 1 and all(r["path"] == "tyokalut.md" for r in st["results"]),
            "tags filter",
        )
        st2 = await T.ok("okf_search", query="työkalut", bundle="alpha", doc_type="reference")
        check(
            not any(r["path"] == "tyokalut.md" for r in st2["results"]),
            "doc_type filter excludes note",
        )
        ss = await T.ok("okf_search", query="nested", bundle="alpha", scope="projects")
        check(
            any(r["path"] == "projects/2026/nested.md" for r in ss["results"]),
            "scope filter",
        )

        # pagination
        for i in range(5):
            await T.ok(
                "okf_write",
                title=f"Paging {i}",
                content=f"Paging document {i}.\n",
                bundle="alpha",
                scope="paging",
                slug=f"paging-{i}",
            )
        pg1 = await T.ok("okf_search", query="paging", bundle="alpha", limit=2, offset=0)
        check(
            pg1["count"] == 2
            and pg1["total"] == 5
            and pg1["has_more"] is True
            and pg1["next_offset"] == 2,
            "pagination page 1",
            str({k: pg1[k] for k in ("count", "total", "has_more", "next_offset")}),
        )
        pg2 = await T.ok("okf_search", query="paging", bundle="alpha", limit=2, offset=2)
        pg3 = await T.ok("okf_search", query="paging", bundle="alpha", limit=2, offset=4)
        check(
            pg2["count"] == 2
            and pg2["offset"] == 2
            and pg3["count"] == 1
            and pg3["has_more"] is False
            and pg3["next_offset"] is None,
            "pagination pages 2+3",
            str(pg2["count"]) + "/" + str(pg3["count"]),
        )
        allp = [r["path"] for r in pg1["results"] + pg2["results"] + pg3["results"]]
        check(len(set(allp)) == 5, "pagination has no duplicates/gaps", str(allp))
        clamp = await T.ok("okf_search", query="paging", bundle="alpha", limit=999)
        check(clamp["limit"] == 50, "limit clamped to 50", str(clamp["limit"]))

        # include_archived
        sa = await T.ok("okf_search", query="old target", bundle="alpha", include_archived=True)
        check(
            any(r.get("archived") for r in sa["results"]) and sa["count"] >= 1,
            "include_archived finds archived",
            str(sa["results"])[:150],
        )
        sa2 = await T.ok("okf_search", query="old target", bundle="alpha")
        check(not any(r.get("archived") for r in sa2["results"]), "archived hidden by default")

        # multi-bundle search
        sm = await T.ok("okf_search", query="beta doc")
        check(
            all(r["bundle"] in BUNDLE_NAMES for r in sm["results"]),
            "multi-bundle search only accessible bundles",
            str(sm["results"])[:200],
        )
        check(
            any(r["bundle"] == "bravo" for r in sm["results"]),
            "multi-bundle search includes ro bundle",
        )

        # ---------------- search status/current + recency filters (#50)
        for flt_slug, flt_status in (
            ("flt-draft", "draft"),
            ("flt-stable", "stable"),
            ("flt-plain", None),
        ):
            flt_kwargs = {
                "title": f"Filter {flt_slug}",
                "content": f"flt50 doc {flt_slug}.\n",
                "bundle": "alpha",
                "scope": "filters50",
                "slug": flt_slug,
            }
            if flt_status is not None:
                flt_kwargs["status"] = flt_status
            await T.ok("okf_write", **flt_kwargs)
        # Out-of-band docs: one without timestamps (mtime fallback) and one with an
        # unknown status value (never stable, never current, raw value visible).
        fdir = aroot / "filters50"
        fdir.mkdir(parents=True, exist_ok=True)
        fleg = fdir / "flt-legacy.md"
        fleg.write_text(
            "---\ntype: note\ntitle: Filter legacy\ntags: [flt50]\n---\n\nflt50 legacy body.\n",
            encoding="utf-8",
        )
        os.utime(fleg, (1795132800, 1795132800))  # 2026-11-20T00:00:00Z
        funk = fdir / "flt-unknown.md"
        funk.write_text(
            "---\ntype: note\ntitle: Filter unknown\ntags: [flt50]\nstatus: Reference\n"
            "updated_at: '2026-11-15T00:00:00Z'\n---\n\nflt50 unknown status body.\n",
            encoding="utf-8",
        )
        flt_stable = await T.ok("okf_search", query="flt50", bundle="alpha", status="stable")
        flt_by_path = {r["path"]: r for r in flt_stable["results"]}
        check(
            set(flt_by_path)
            == {"filters50/flt-stable.md", "filters50/flt-plain.md", "filters50/flt-legacy.md"},
            "search status=stable matches explicit+absent, not unknown",
            str(sorted(flt_by_path)),
        )
        check(
            flt_by_path["filters50/flt-stable.md"].get("status") == "stable"
            and flt_by_path["filters50/flt-plain.md"].get("status") is None
            and "superseded_by" in flt_by_path["filters50/flt-stable.md"],
            "search hits carry raw status (null when absent) + superseded_by",
            str({p: h.get("status") for p, h in flt_by_path.items()}),
        )
        flt_draft = await T.ok("okf_search", query="flt50", bundle="alpha", status="draft")
        check(
            {r["path"] for r in flt_draft["results"]} == {"filters50/flt-draft.md"},
            "search status=draft",
            str(flt_draft["results"])[:200],
        )
        flt_cur = await T.ok("okf_search", query="flt50", bundle="alpha", current=True)
        check(
            {r["path"] for r in flt_cur["results"]} == set(flt_by_path),
            "search current=true excludes draft/unknown status",
            str(sorted(r["path"] for r in flt_cur["results"])),
        )
        flt_union = await T.ok("okf_search", query="flt50", bundle="alpha", status="draft,stable")
        check(flt_union["total"] == 4, "search status union draft,stable", str(flt_union.get("total")))
        flt_page = await T.ok(
            "okf_search", query="flt50", bundle="alpha", status="draft,stable", limit=2
        )
        check(
            flt_page["total"] == 4
            and flt_page["count"] == 2
            and flt_page["has_more"] is True
            and flt_page["next_offset"] == 2,
            "search filtered paging total/has_more",
            str({k: flt_page.get(k) for k in ("total", "count", "has_more", "next_offset")}),
        )
        flt_bad = await T.err("okf_search", query="flt50", bundle="alpha", status="bogus")
        check(
            flt_bad.get("code") == "validation",
            "search status=bogus is a validation error",
            str(flt_bad),
        )
        flt_bad_date = await T.err("okf_search", query="flt50", bundle="alpha", updated_since="eilen")
        check(
            flt_bad_date.get("code") == "validation",
            "search malformed updated_since is a validation error",
            str(flt_bad_date),
        )
        # Date-only bounds are 00:00:00Z and inclusive; legacy doc uses mtime fallback.
        flt_before = await T.ok(
            "okf_search", query="flt50", bundle="alpha", updated_before="2026-12-01"
        )
        flt_before_paths = {r["path"] for r in flt_before["results"]}
        flt_legacy_hit = next(
            (r for r in flt_before["results"] if r["path"] == "filters50/flt-legacy.md"), {}
        )
        check(
            flt_before_paths == {"filters50/flt-legacy.md", "filters50/flt-unknown.md"}
            and flt_legacy_hit.get("updated_at_source") == "mtime"
            and flt_legacy_hit.get("updated_at") == "2026-11-20T00:00:00Z",
            "search updated_before filters on effective updated_at (mtime fallback)",
            str(sorted(flt_before_paths)) + str(flt_legacy_hit.get("updated_at_source")),
        )
        flt_since = await T.ok(
            "okf_search", query="flt50", bundle="alpha", updated_since="2026-12-01"
        )
        check(
            {r["path"] for r in flt_since["results"]}
            == {"filters50/flt-draft.md", "filters50/flt-stable.md", "filters50/flt-plain.md"},
            "search updated_since keeps recent docs only",
            str(sorted(r["path"] for r in flt_since["results"])),
        )
        flt_window = await T.ok(
            "okf_search",
            query="flt50",
            bundle="alpha",
            updated_since="2026-11-15",
            updated_before="2026-11-20",
        )
        check(
            {r["path"] for r in flt_window["results"]}
            == {"filters50/flt-unknown.md", "filters50/flt-legacy.md"},
            "search updated_since+updated_before window inclusive",
            str(sorted(r["path"] for r in flt_window["results"])),
        )
        # Remove the out-of-band docs again so later audits/counts stay tidy.
        fleg.unlink()
        funk.unlink()

        # ---------------- manual index bundle
        man = root / "manual"
        man.mkdir(parents=True, exist_ok=True)
        (man / "welcome.md").write_text(
            "---\ntype: reference\ntitle: Welcome\ncreated_at: \"2026-01-01T00:00:00Z\"\n"
            "updated_at: \"2026-01-01T00:00:00Z\"\n---\n\n# Welcome\n\nHello.\n",
            encoding="utf-8",
        )
        (man / "index.md").write_text(
            "---\ntitle: Manual bundle\ndescription: Hand written index\n---\n\n# Manual\n\n"
            "* [Welcome](welcome.md) - hand-written row.\n",
            encoding="utf-8",
        )
        wm_ = await T.ok("okf_write", title="Manual new doc", content="M.\n", bundle="manual", slug="manual-new")
        check(
            wm_.get("index_updated") is False and wm_.get("index_warning"),
            "manual index: index_updated False + warning",
            str({k: wm_.get(k) for k in ("index_updated", "index_warning")}),
        )
        check(
            "manual-new.md" not in (man / "index.md").read_text(encoding="utf-8"),
            "manual index.md unchanged on disk",
        )
        brm = await T.ok("okf_browse", bundle="manual")
        check(
            "manual-new.md" in brm.get("unindexed_documents", []),
            "browse.unindexed_documents lists new doc",
            str(brm.get("unindexed_documents")),
        )
        aum = await T.ok("okf_audit", bundle="manual")
        check(
            "manual-new.md" in aum.get("unindexed_documents", [])
            and "index.md" in aum.get("index_missing_markers", []),
            "audit: unindexed_documents + index_missing_markers",
            str(aum.get("unindexed_documents")) + str(aum.get("index_missing_markers")),
        )
        rdry = await T.ok("okf_reindex", bundle="manual", dry_run=True, add_markers=True)
        acts = {a["path"]: a for a in rdry["actions"]}
        check(
            acts.get("index.md", {}).get("status") == "would_append_markers"
            and "would_add" in acts.get("index.md", {})
            and isinstance(acts.get("index.md", {}).get("would_add_markers"), list)
            and acts["index.md"]["would_add_markers"] == acts["index.md"]["would_add"]
            and isinstance(acts.get("index.md", {}).get("would_remove_manual"), list),
            "reindex dry_run lists would_add for manual index + would_add_markers/would_remove_manual",
            str(acts)[:300],
        )
        rreal = await T.ok("okf_reindex", bundle="manual", dry_run=False, add_markers=True)
        check(
            any(a["status"] == "markers_appended" for a in rreal["actions"]),
            "reindex add_markers appends markers",
            str(rreal["actions"]),
        )
        idxm = (man / "index.md").read_text(encoding="utf-8")
        check(
            "okf:auto-index:start" in idxm
            and "manual-new.md" in idxm
            and "Hand written index" in idxm,
            "converted index preserves frontmatter/prose and lists docs",
        )
        wm2 = await T.ok("okf_write", title="Manual third", content="T.\n", bundle="manual", slug="manual-third")
        check(wm2.get("index_updated") is True, "auto index now active after conversion")

        # ---------------- reindex stale + prune
        idxp = aroot / "index.md"
        idxt = idxp.read_text(encoding="utf-8")
        # remove the first-doc row to simulate stale index
        stripped = idxt.replace(
            "- [First document](first-doc.md) (`concept`) — Description of the first document\n", ""
        )
        if stripped == idxt:
            # row may have updated type/desc; strip any line containing first-doc.md
            stripped = "\n".join(l for l in idxt.splitlines() if "first-doc.md" not in l) + "\n"
        idxp.write_text(stripped, encoding="utf-8")
        aus = await T.ok("okf_audit", bundle="alpha")
        check(
            "index.md" in aus.get("index_stale", []) or "" in aus.get("index_stale", []),
            "audit flags stale index",
            str(aus.get("index_stale")),
        )
        rdr = await T.ok("okf_reindex", bundle="alpha", dry_run=True)
        act = {a["path"]: a for a in rdr["actions"]}
        check(
            act.get("index.md", {}).get("status") == "would_update"
            and "first-doc.md" in str(act.get("index.md", {}).get("would_add", "")),
            "reindex dry_run reports would_add for stale row",
            str(act.get("index.md"))[:300],
        )
        rrr = await T.ok("okf_reindex", bundle="alpha", dry_run=False)
        check(
            any(a["status"] == "updated" for a in rrr["actions"]),
            "reindex updates stale index",
            str(rrr["actions"]),
        )
        check("first-doc.md" in idxp.read_text(encoding="utf-8"), "reindex restored missing row")
        rr2 = await T.ok("okf_reindex", bundle="alpha", dry_run=False)
        check(
            all(a["status"] == "unchanged" for a in rr2["actions"]),
            "idempotent reindex second run",
        )

        (aroot / "empty-folder").mkdir(exist_ok=True)
        rp = await T.ok("okf_reindex", bundle="alpha", dry_run=False, prune_empty=True)
        check(
            "empty-folder" in rp.get("pruned_dirs", []) and not (aroot / "empty-folder").exists(),
            "reindex prunes empty dir",
            str(rp),
        )

        # ---------------- audit comprehensive
        aud = root / "audit"
        await T.ok("okf_write", title="Base doc", content="Base.\n", bundle="audit", slug="base-doc")
        aud.mkdir(parents=True, exist_ok=True)
        (aud / "legacy.md").write_text("# Legacy\n\nNo frontmatter here.\n", encoding="utf-8")
        (aud / "broken.md").write_text(
            "---\ntype: note\ntitle: Broken\ndescription: d\ncreated_at: \"2026-01-01T00:00:00Z\"\n"
            "updated_at: \"2026-01-01T00:00:00Z\"\n---\n\nSee [missing](missing.md).\n",
            encoding="utf-8",
        )
        for i in (1, 2):
            (aud / f"dup{i}.md").write_text(
                f"---\ntype: note\ntitle: Duplicate\ndescription: d\ncreated_at: \"2026-01-01T00:00:00Z\"\n"
                f"updated_at: \"2026-01-01T00:00:00Z\"\n---\n\nDup {i}.\n",
                encoding="utf-8",
            )
        (aud / "badtype.md").write_text(
            "---\ntype: Reference\ntitle: BadType\ndescription: d\n---\n\nBad.\n",
            encoding="utf-8",
        )
        (aud / "old.md").write_text(
            "---\ntype: note\ntitle: Old\ndescription: d\ncreated_at: \"2020-01-01T00:00:00Z\"\n"
            "updated_at: \"2020-01-01T00:00:00Z\"\n---\n\nOld.\n",
            encoding="utf-8",
        )
        (aud / "empty-dir").mkdir(exist_ok=True)
        (aud / "old.md").touch()
        os.utime(aud / "old.md", (1577836800, 1577836800))
        aua = await T.ok("okf_audit", bundle="audit", older_than_days=30)
        codes: dict[str, set[str]] = {}
        for i in aua["frontmatter_issues"]:
            codes.setdefault(i["path"], set()).add(i["issue"])
        check(
            any(x["source"] == "broken.md" for x in aua["broken_links"]),
            "audit broken_links",
            str(aua["broken_links"]),
        )
        check("legacy.md" in aua["orphans"], "audit orphans", str(aua["orphans"]))
        check(
            any("Duplicate" in str(x) or "dup1.md" in str(x) for x in aua["duplicate_titles"])
            or len(aua["duplicate_titles"]) >= 1,
            "audit duplicate_titles",
            str(aua["duplicate_titles"]),
        )
        check("empty-dir" in aua["empty_dirs"], "audit empty_dirs", str(aua["empty_dirs"]))
        check(
            {"missing_created_at", "missing_updated_at"} <= codes.get("legacy.md", set())
            or "missing_created_at" in codes.get("legacy.md", set()),
            "audit missing timestamp warning",
            str(codes.get("legacy.md")),
        )
        check(
            "non_canonical_doc_type" in codes.get("badtype.md", set()),
            "audit non_canonical_doc_type",
            str(codes.get("badtype.md")),
        )
        new_warn = [
            i
            for i in aua["frontmatter_issues"]
            if i["issue"] in ("missing_created_at", "missing_updated_at", "non_canonical_doc_type")
        ]
        check(
            bool(new_warn)
            and all(i.get("severity") == "warning" and i.get("detail") for i in new_warn),
            "audit warnings carry severity=warning + detail",
        )
        check(
            all(
                {"path", "issue", "severity", "detail"} <= set(i)
                and i["severity"] in ("error", "warning")
                for i in aua["frontmatter_issues"]
            ),
            "audit frontmatter_issues uniform shape (path/issue/severity/detail)",
            str(aua["frontmatter_issues"]),
        )
        check(
            any("old.md" in str(x) for x in aua.get("stale_documents", [])),
            "audit stale_documents older_than_days",
            str(aua.get("stale_documents")),
        )
        check(
            "legacy.md" in aua.get("unindexed_documents", []),
            "audit unindexed_documents",
            str(aua.get("unindexed_documents")),
        )
        aul = await T.ok("okf_audit", bundle="audit", strict_frontmatter=False)
        check(
            not any(
                i["issue"] in ("missing_created_at", "missing_updated_at", "non_canonical_doc_type")
                for i in aul["frontmatter_issues"]
            ),
            "strict_frontmatter=False silences timestamp warnings",
            str(aul["frontmatter_issues"]),
        )

        # break log.md to test log audit warnings
        log_path = aud / "log.md"
        log_before = log_path.read_text(encoding="utf-8")
        log_path.write_text(
            "---\ntitle: Broken log\n---\n\n- flat entry without date heading\n" + log_before,
            encoding="utf-8",
        )
        aulog = await T.ok("okf_audit", bundle="audit")
        logissues = {i["issue"] for i in aulog["frontmatter_issues"] if i["path"] == "log.md"}
        check("log_has_frontmatter" in logissues, "audit flags log frontmatter", str(logissues))
        check(
            "log_entries_outside_date_heading" in logissues,
            "audit flags log entries outside date heading",
            str(logissues),
        )
        log_path.write_text(log_before, encoding="utf-8")

        # ---------------- log tool
        lg = await T.ok("okf_log", bundle="alpha", limit=5)
        stamps = [e.split(" ", 2)[1] for e in lg["entries"] if e.startswith("- 20")]
        check(
            lg["count"] <= 5
            and len(lg["entries"]) == lg["count"]
            and stamps == sorted(stamps, reverse=True),
            "okf_log returns newest-first entries with limit",
            str(lg)[:200],
        )
        lg1 = await T.ok("okf_log", bundle="alpha", limit=1)
        check(lg1["count"] == 1, "okf_log limit=1")

        # structured items + seq + filters + paging
        lg2 = await T.ok("okf_log", bundle="alpha", limit=2)
        check(
            len(lg2["items"]) == lg2["count"] == 2
            and all("seq" in it and "raw" in it and "action" in it for it in lg2["items"])
            and lg2["entries"] == [it["raw"] for it in lg2["items"]],
            "okf_log returns structured items alongside entries",
            str(lg2)[:200],
        )
        check(
            lg2["log_truncated"] is False and lg2["resync_required"] is False,
            "okf_log paging has_more leaves log_truncated False",
            str(lg2)[:200],
        )
        if lg2["has_more"]:
            lg2b = await T.ok("okf_log", bundle="alpha", limit=2, offset=lg2["next_offset"])
            check(
                lg2b["offset"] == 2
                and {it["seq"] for it in lg2b["items"]}.isdisjoint(
                    {it["seq"] for it in lg2["items"]}
                ),
                "okf_log offset paging returns a disjoint page",
                str(lg2b)[:200],
            )
        lgw = await T.ok("okf_log", bundle="alpha", limit=50, action="WRITE")
        check(
            lgw["count"] > 0 and all(it["action"] == "WRITE" for it in lgw["items"]),
            "okf_log action filter",
            str(lgw)[:200],
        )
        newest_seq = max(it["seq"] for it in lgw["items"])
        lgc = await T.ok("okf_log", bundle="alpha", limit=50, since_seq=newest_seq - 1)
        check(
            lgc["count"] >= 1 and all(it["seq"] > newest_seq - 1 for it in lgc["items"]),
            "okf_log since_seq cursor filter",
            str(lgc)[:200],
        )
        # log_truncated/resync_required only signal trimmed history behind since_seq.
        alpha_log_path = aroot / "log.md"
        alpha_log_before = alpha_log_path.read_text(encoding="utf-8")
        alpha_log_path.write_text(
            "## 2026-12-27\n"
            "- 2026-12-27T10:00:00Z alpha WRITE trimmed/kept-a.md — Kept A [seq=5]\n"
            "- 2026-12-27T10:00:01Z alpha WRITE trimmed/kept-b.md — Kept B [seq=6]\n",
            encoding="utf-8",
        )
        try:
            lgt = await T.ok("okf_log", bundle="alpha", limit=1)
            check(
                lgt["has_more"] is True
                and lgt["log_truncated"] is False
                and lgt["resync_required"] is False,
                "okf_log trimmed log paging has_more -> log_truncated False",
                str(lgt)[:200],
            )
            lgt_old = await T.ok("okf_log", bundle="alpha", limit=10, since_seq=0)
            check(
                lgt_old["log_truncated"] is True
                and lgt_old["resync_required"] is True
                and [it["seq"] for it in lgt_old["items"]] == [6, 5],
                "okf_log since_seq below retained window -> truncated+resync",
                str(lgt_old)[:200],
            )
            lgt_exact = await T.ok("okf_log", bundle="alpha", limit=10, since_seq=4)
            check(
                lgt_exact["log_truncated"] is False
                and lgt_exact["resync_required"] is False,
                "okf_log since_seq at retained boundary is complete",
                str(lgt_exact)[:200],
            )
        finally:
            alpha_log_path.write_text(alpha_log_before, encoding="utf-8")

        # ---------------- unlogged changes (#47): fingerprints, baseline, reserved files
        shared_dir = root / "shared"
        await T.ok(
            "okf_write",
            title="Fingerprinted",
            content="Original.\n",
            bundle="shared",
            slug="fingerprinted",
        )
        lgf = await T.ok("okf_log", bundle="shared", limit=50, path_prefix="fingerprinted.md")
        check(
            any(it["action"] == "WRITE" and it.get("fingerprint") for it in lgf["items"]),
            "okf_log WRITE item carries a fingerprint",
            str(lgf["items"])[:300],
        )
        a1 = await T.ok("okf_audit", bundle="shared")
        check(
            isinstance(a1.get("log_integrity"), dict)
            and "baseline_present" in a1["log_integrity"]
            and isinstance(a1.get("unlogged_changes"), list),
            "okf_audit reports unlogged_changes + log_integrity",
            str({k: a1.get(k) for k in ("unlogged_audit_skipped", "log_integrity")})[:300],
        )
        if a1.get("unlogged_audit_skipped"):
            check(
                a1.get("unlogged_audit_skipped_reason") == "baseline_initialized"
                and a1.get("unlogged_baseline_written", 0) > 0
                and a1["unlogged_changes"] == [],
                "first audit writes the baseline and skips the comparison",
                str(a1)[:300],
            )
        a2 = await T.ok("okf_audit", bundle="shared")
        check(
            a2.get("unlogged_audit_skipped") is False and a2["unlogged_changes"] == [],
            "audit is clean after baseline and server writes",
            str(a2["unlogged_changes"])[:300],
        )
        check(
            a2["log_integrity"]["malformed"] == []
            and a2["log_integrity"]["duplicate_seq"] == []
            and a2["log_integrity"]["seq_gaps"] == []
            and a2["log_integrity"]["baseline_present"] is True,
            "log_integrity clean on the live log",
            str(a2["log_integrity"])[:300],
        )
        # hand edit of a tracked document -> hand_edited
        fp_doc = shared_dir / "fingerprinted.md"
        fp_original = fp_doc.read_text(encoding="utf-8")
        fp_doc.write_text(fp_original + "\nKäsin lisätty rivi.\n", encoding="utf-8")
        a3 = await T.ok("okf_audit", bundle="shared")
        check(
            {"path": "fingerprinted.md", "reason": "hand_edited"} in a3["unlogged_changes"],
            "audit flags hand_edited document",
            str(a3["unlogged_changes"])[:300],
        )
        fp_doc.write_text(fp_original, encoding="utf-8")
        # hand edit of the reserved index.md (row removed from the auto block) -> reserved_file
        idx_shared = shared_dir / "index.md"
        idx_before = idx_shared.read_text(encoding="utf-8")
        idx_stripped = "\n".join(
            l for l in idx_before.splitlines() if "fingerprinted.md" not in l
        ) + "\n"
        idx_shared.write_text(idx_stripped, encoding="utf-8")
        a4 = await T.ok("okf_audit", bundle="shared")
        check(
            {"path": "index.md", "reason": "reserved_file"} in a4["unlogged_changes"],
            "audit flags reserved index.md edit",
            str(a4["unlogged_changes"])[:300],
        )
        # okf_reindex restores the row, logs an INDEX entry with the new fingerprint,
        # and the next audit no longer reports the index as unlogged.
        await T.ok("okf_reindex", bundle="shared", dry_run=False)
        a5 = await T.ok("okf_audit", bundle="shared")
        check(
            not any(c["path"] == "index.md" for c in a5["unlogged_changes"]),
            "reindex write makes index.md logged again",
            str(a5["unlogged_changes"])[:300],
        )
        # A document dropped in by hand has no logged fingerprint -> never_logged.
        dropped = shared_dir / "hand-dropped.md"
        dropped.write_text("---\ntype: note\ntitle: Hand dropped\n---\n\nDropped.\n", encoding="utf-8")
        a6 = await T.ok("okf_audit", bundle="shared")
        check(
            {"path": "hand-dropped.md", "reason": "never_logged"} in a6["unlogged_changes"],
            "audit flags never_logged document",
            str(a6["unlogged_changes"])[:300],
        )
        dropped.unlink()
        # log.md itself is excluded from the comparison (documented exception).
        shared_log = shared_dir / "log.md"
        shared_log_before = shared_log.read_text(encoding="utf-8")
        shared_log.write_text(
            shared_log_before + "- 2026-12-27T22:00:00Z [human] WRITE ghost.md — Ghost\n",
            encoding="utf-8",
        )
        a7 = await T.ok("okf_audit", bundle="shared")
        check(
            not any(c["path"] == "log.md" for c in a7["unlogged_changes"]),
            "log.md excluded from unlogged_changes",
            str(a7["unlogged_changes"])[:300],
        )
        shared_log.write_text(shared_log_before, encoding="utf-8")

        # ---------------- guest ACL
        bg = await G.ok("okf_bundles")
        check(
            bg["agent"] == "guest"
            and {x["name"]: x["access"] for x in bg["bundles"]} == {"shared": "ro"},
            "guest bundles map",
            str(bg),
        )
        await T.ok("okf_write", title="Shared public", content="Public.\n", bundle="shared", slug="shared-public")
        rg2 = await G.ok("okf_read", bundle="shared", path="shared-public.md")
        check(rg2["frontmatter"]["title"] == "Shared public", "guest reads shared")
        for tool, kwargs in [
            ("okf_write", dict(title="No", content="x", bundle="shared", slug="guest-write")),
            ("okf_update", dict(bundle="shared", path="shared-public.md", content="hack")),
            ("okf_delete", dict(bundle="shared", path="shared-public.md")),
            ("okf_move", dict(bundle="shared", from_path="shared-public.md", to_path="x.md")),
            ("okf_reindex", dict(bundle="shared", dry_run=True)),
        ]:
            e = await G.err(tool, **kwargs)
            check(e.get("code") == "access_denied", f"guest denied: {tool}", str(e))
        e = await G.err("okf_read", bundle="alpha", path="first-doc.md")
        check(e.get("code") == "not_found", "guest cannot read alpha", str(e))
        e = await G.err("okf_read_many", bundle="alpha", paths=["first-doc.md"])
        check(e.get("code") == "not_found", "guest cannot read_many alpha", str(e))
        eg = await G.ok("okf_read_many", bundle="shared", paths=["shared-public.md", "absent.md"])
        check(
            eg["count"] == 1
            and eg["items"][0]["path"] == "shared-public.md"
            and [(x["path"], x["code"]) for x in eg["errors"]] == [("absent.md", "not_found")],
            "guest read_many shared returns doc + error",
            str(eg)[:200],
        )
        sg = await G.ok("okf_search", query="shared", limit=50)
        check(
            all(r["bundle"] == "shared" for r in sg["results"]),
            "guest search limited to shared",
        )

        # ---------------- misc error/edge cases
        # unknown tool / invalid params
        try:
            res = await T.session.call_tool("okf_nope", {})
            check(bool(res.is_error), "unknown tool returns error")
        except Exception:
            check(True, "unknown tool returns error (protocol exception)")
        try:
            res = await T.session.call_tool("okf_write", {"content": "x"})
            check(bool(res.is_error), "missing required arg returns error")
        except Exception:
            check(True, "missing required arg returns error (protocol exception)")

        # browse nonexistent scope
        e = await T.call("okf_browse", bundle="alpha", scope="no-such-scope")
        check(
            e[0] and e[1].get("error", {}).get("code") == "not_found",
            "browse unknown scope -> not_found",
            str(e[1]),
        )

        # symbol-only title
        try:
            wsym = await T.call("okf_write", title="!!!", content="x", bundle="alpha")
            check(
                wsym[0] is False and str(wsym[1].get("path", "")).endswith(".md"),
                "symbol-only title handled",
                str(wsym)[:200],
            )
        except Exception as exc:
            check(False, "symbol-only title handled", str(exc))

        # ---------------- bulk import + revert
        src = str(root / "import-src")
        plan_imp = await T.ok(
            "okf_import",
            source_dir=src,
            bundle="alpha",
            scope="imported",
            import_id="smoke-import",
        )
        check(
            plan_imp["dry_run"] is True
            and sorted(e["path"] for e in plan_imp["would_create"])
            == ["imported/Imported One.md", "imported/nested/Imported Two.md"],
            "import dry-run plans nested files",
            str(plan_imp.get("would_create")),
        )
        check(
            not (aroot / "imported" / "Imported One.md").exists(),
            "import dry-run writes nothing",
        )
        real_imp = await T.ok(
            "okf_import",
            source_dir=src,
            bundle="alpha",
            scope="imported",
            dry_run=False,
            import_id="smoke-import",
        )
        check(
            len(real_imp["created"]) == 2
            and real_imp["manifest_path"] == "_archive/imports/smoke-import.json"
            and real_imp["content_hash"] == plan_imp["content_hash"],
            "import real run creates files + manifest",
            str(real_imp)[:200],
        )
        br_imp = await T.ok("okf_browse", bundle="alpha", scope="imported")
        check(
            br_imp["unindexed_documents"] == [],
            "import refreshes auto-index",
            str(br_imp.get("unindexed_documents")),
        )
        e_imp = await T.err(
            "okf_import", source_dir=src, bundle="alpha", scope="imported"
        )
        check(
            e_imp.get("code") == "conflict"
            and e_imp.get("details", {}).get("rejected") is True
            and sorted(c["path"] for c in e_imp.get("details", {}).get("conflicts", []))
            == ["imported/Imported One.md", "imported/nested/Imported Two.md"],
            "import conflict rejects whole batch in dry-run",
            str(e_imp),
        )
        rev_plan = await T.ok("okf_import_revert", import_id="smoke-import", bundle="alpha")
        check(
            rev_plan["dry_run"] is True and len(rev_plan["would_archive"]) == 2,
            "import revert dry-run plans both files",
            str(rev_plan),
        )
        rev = await T.ok(
            "okf_import_revert",
            import_id="smoke-import",
            bundle="alpha",
            dry_run=False,
        )
        check(
            len(rev["archived"]) == 2
            and not (aroot / "imported" / "Imported One.md").exists()
            and (aroot / "_archive" / "imported" / "Imported One.md").is_file(),
            "import revert archives created files",
            str(rev),
        )

        # final audit on the main bundle stays clean
        au_final = await T.ok("okf_audit", bundle="alpha")
        check(
            au_final["broken_links"] == [],
            "final alpha audit has no broken links",
            str(au_final["broken_links"]),
        )


# ---------------------------------------------------------------- server wiring
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


CONFIG_TEMPLATE = """\
server:
  host: "127.0.0.1"
  port: {port}
  max_file_bytes: 40000
  import_roots:
    - "./import-src"

bundles:
  alpha:
    path: "./alpha"
    description: "E2E alpha bundle (rw test)"
  bravo:
    path: "./bravo"
    description: "E2E bravo bundle (ro + rw test)"
  shared:
    path: "./shared"
    description: "E2E shared bundle"
  manual:
    path: "./manual"
    description: "Manual-index test bundle"
  audit:
    path: "./audit"
    description: "Audit test bundle"

agents:
  alpha:
    token: "${{E2E_TOKEN_ALPHA}}"
    default_bundle: "alpha"
    bundles:
      alpha: "rw"
      bravo: "ro"
      shared: "rw"
      manual: "rw"
      audit: "rw"
  bravo:
    token: "${{E2E_TOKEN_BRAVO}}"
    default_bundle: "bravo"
    bundles:
      bravo: "rw"
      shared: "rw"
  guest:
    token: "${{E2E_TOKEN_GUEST}}"
    default_bundle: "shared"
    bundles:
      shared: "ro"
"""


def prepare_workspace(root: Path, port: int) -> Path:
    for name in BUNDLE_NAMES:
        (root / name).mkdir(parents=True, exist_ok=True)
    import_src = root / "import-src"
    (import_src / "nested").mkdir(parents=True, exist_ok=True)
    (import_src / "Imported One.md").write_text(
        "# Imported One\n\nBulk imported body.\n", encoding="utf-8"
    )
    (import_src / "nested" / "Imported Two.md").write_text(
        "# Imported Two\n\nNested imported body.\n", encoding="utf-8"
    )
    cfg_path = root / "config.yaml"
    cfg_path.write_text(CONFIG_TEMPLATE.format(port=port), encoding="utf-8")
    return cfg_path


def wait_for_health(port: int, proc: subprocess.Popen, timeout: float = 30.0) -> None:
    url = f"http://127.0.0.1:{port}/health"
    deadline = time.monotonic() + timeout
    last_err: object = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server process exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    payload = json.loads(resp.read().decode("utf-8"))
                    if payload.get("status") == "online":
                        return
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last_err = exc
        time.sleep(0.2)
    raise RuntimeError(f"server did not become healthy within {timeout}s (last error: {last_err})")


def start_server(cfg_path: Path, port: int, log_path: Path):
    env = os.environ.copy()
    env["OKF_CONFIG_PATH"] = str(cfg_path)
    env["PYTHONUNBUFFERED"] = "1"
    for name, var in TOKEN_ENV_VARS.items():
        env[var] = TOKENS[name]
    log_fh = log_path.open("wb")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "server:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    return proc, log_fh


def stop_server(proc: subprocess.Popen | None, log_fh) -> None:
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
    if log_fh is not None:
        log_fh.close()


def print_log_tail(log_path: Path, lines: int = 40) -> None:
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    tail = "\n".join(text.splitlines()[-lines:])
    if tail:
        print("\n--- server log (tail) ---")
        print(tail)


def run_suite(keep_temp: bool = False, verbose: bool = False) -> int:
    global URL, HEALTH, BUNDLE_ROOT

    temp_root = Path(tempfile.mkdtemp(prefix="okf-e2e-"))
    port = free_port()
    log_path = temp_root / "server.log"
    cfg_path = prepare_workspace(temp_root, port)

    base = f"http://127.0.0.1:{port}"
    URL = base + "/mcp"
    HEALTH = base + "/health"
    BUNDLE_ROOT = temp_root

    proc: subprocess.Popen | None = None
    log_fh = None
    exit_code = 1
    try:
        proc, log_fh = start_server(cfg_path, port, log_path)
        wait_for_health(port, proc)
        asyncio.run(_run_checks())
        ok = sum(1 for r in RESULTS if r[0])
        fail = len(RESULTS) - ok
        print(f"\n==== TOTAL: {len(RESULTS)} checks, {ok} passed, {fail} failed ====")
        if fail:
            print("FAILURES:")
            for good, name, detail in RESULTS:
                if not good:
                    print(" -", name, "|", detail[:300])
            print_log_tail(log_path)
        exit_code = 0 if fail == 0 else 1
    except Exception as exc:
        print(f"\nE2E HARNESS ERROR: {type(exc).__name__}: {exc}")
        if proc is not None and proc.poll() is not None:
            print(f"server process exit code: {proc.returncode}")
        print_log_tail(log_path)
        exit_code = 1
    finally:
        stop_server(proc, log_fh)
        if keep_temp:
            print(f"temp dir kept: {temp_root}")
        else:
            shutil.rmtree(temp_root, ignore_errors=True)
    return exit_code


async def _run_checks() -> None:
    await http_checks()
    try:
        await battery()
    except CheckFailure as exc:
        check(False, "unexpected tool call failure", str(exc))


def main() -> int:
    parser = argparse.ArgumentParser(description="Protocol-level E2E smoke test for the OKF MCP server.")
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="keep the temporary workspace and server log for debugging",
    )
    args = parser.parse_args()
    return run_suite(keep_temp=args.keep_temp)


if __name__ == "__main__":
    sys.exit(main())
