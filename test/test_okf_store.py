from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

# Ensure project root is importable
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import okf_store
from config import BundleConfig, ConfigError, load_config
from okf_store import (
    ARCHIVE_MARKER_FIELDS,
    AUTO_END,
    AUTO_START,
    OKFConflictError,
    OKFError,
    OKFImportConflictError,
    OKFNotFoundError,
    OKFSecurityError,
    OKFStaleVersionError,
    OKFStore,
    RESERVED_NAMES,
    SERVER_OWNED_FRONTMATTER_KEYS,
    bundle_generation,
    document_etag,
    normalize_rel_path,
    parse_document,
    reset_bundle_stats_cache,
    rewrite_markdown_links,
    slugify,
)


class TestConfig(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_cfg(self, text: str) -> Path:
        p = self.base / "config.yaml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_valid_config_and_env_tokens(self) -> None:
        cfg_path = self._write_cfg(
            """
bundles:
  standards:
    path: "./b1"
    description: "Rules"
  proj:
    path: "./b2"
agents:
  agent-a:
    token: "${TOK_A}"
    default_bundle: "proj"
    bundles:
      standards: "ro"
      proj: "rw"
  agent-b:
    token: "${MISSING_TOK}"
    bundles:
      standards: "ro"
"""
        )
        with mock.patch.dict(os.environ, {"TOK_A": "secret-a"}, clear=False):
            os.environ.pop("MISSING_TOK", None)
            cfg = load_config(cfg_path)
        self.assertIn("agent-a", cfg.agents)
        # Missing env var must skip agent safely rather than allowing empty/literal token
        self.assertNotIn("agent-b", cfg.agents)
        self.assertIsNone(cfg.authenticate(""))
        self.assertIsNone(cfg.authenticate("${MISSING_TOK}"))
        auth = cfg.authenticate("secret-a")
        self.assertIsNotNone(auth)
        self.assertEqual(auth.name, "agent-a")
        self.assertFalse(auth.can_write("standards"))
        self.assertTrue(auth.can_write("proj"))

    def test_import_roots_config(self) -> None:
        cfg_path = self._write_cfg(
            """
server:
  import_roots:
    - "./vault"
    - "./other-src"
bundles:
  b1:
    path: "./b1"
agents: {}
"""
        )
        cfg = load_config(cfg_path)
        self.assertEqual(cfg.import_roots, (self.base / "vault", self.base / "other-src"))

        bad_path = self._write_cfg(
            """
server:
  import_roots: "./vault"
bundles:
  b1:
    path: "./b1"
agents: {}
"""
        )
        with self.assertRaises(ConfigError):
            load_config(bad_path)

        bad_entry = self._write_cfg(
            """
server:
  import_roots:
    - ""
bundles:
  b1:
    path: "./b1"
agents: {}
"""
        )
        with self.assertRaises(ConfigError):
            load_config(bad_entry)

    def test_revisions_keep_config(self) -> None:
        cfg_path = self._write_cfg(
            """
bundles:
  b1:
    path: "./b1"
agents: {}
"""
        )
        self.assertEqual(load_config(cfg_path).revisions_keep, 5)
        cfg_path = self._write_cfg(
            """
server:
  revisions_keep: 2
bundles:
  b1:
    path: "./b1"
agents: {}
"""
        )
        self.assertEqual(load_config(cfg_path).revisions_keep, 2)
        cfg_path = self._write_cfg(
            """
server:
  revisions_keep: 0
bundles:
  b1:
    path: "./b1"
agents: {}
"""
        )
        self.assertEqual(load_config(cfg_path).revisions_keep, 0)
        for bad in ("-1", "many"):
            cfg_path = self._write_cfg(
                f"""
server:
  revisions_keep: {bad}
bundles:
  b1:
    path: "./b1"
agents: {{}}
"""
            )
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

    def test_rejects_overlapping_bundles(self) -> None:
        cfg_path = self._write_cfg(
            """
bundles:
  parent:
    path: "./vault"
  child:
    path: "./vault/standards"
agents: {}
"""
        )
        with self.assertRaises(ConfigError):
            load_config(cfg_path)

    def test_rejects_duplicate_tokens(self) -> None:
        cfg_path = self._write_cfg(
            """
bundles:
  b1:
    path: "./b1"
agents:
  a1:
    token: "${T1}"
    bundles:
      b1: "ro"
  a2:
    token: "${T2}"
    bundles:
      b1: "rw"
"""
        )
        with mock.patch.dict(os.environ, {"T1": "same", "T2": "same"}, clear=False):
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

    def test_rejects_invalid_access_and_unknown_bundle(self) -> None:
        cfg_path = self._write_cfg(
            """
bundles:
  b1:
    path: "./b1"
agents:
  a1:
    token: "tok"
    bundles:
      b1: "admin"
"""
        )
        with self.assertRaises(ConfigError):
            load_config(cfg_path)

        cfg_path2 = self._write_cfg(
            """
bundles:
  b1:
    path: "./b1"
agents:
  a1:
    token: "tok"
    bundles:
      ghost: "ro"
"""
        )
        with self.assertRaises(ConfigError):
            load_config(cfg_path2)

    @staticmethod
    def _normalize_dep(raw: str) -> str:
        """Lowercase name + cleaned specifier, extras/comments/whitespace stripped."""
        line = raw.split("#", 1)[0].strip().lower()
        line = re.sub(r"\[[^\]]*\]", "", line)
        return re.sub(r"\s+", "", line)

    def test_pyproject_requires_python_and_uv_mode(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["name"], "okf-mcp-server")
        self.assertTrue(str(project["version"]).strip())
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertIs(pyproject["tool"]["uv"]["package"], False)

    def test_pyproject_dependencies_match_requirements_txt(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pyproject_deps = {
            self._normalize_dep(dep) for dep in pyproject["project"]["dependencies"]
        }
        req_lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        req_deps = {
            self._normalize_dep(line)
            for line in req_lines
            if line.split("#", 1)[0].strip()
        }
        self.assertEqual(
            pyproject_deps,
            req_deps,
            "requirements.txt drifted from pyproject.toml [project].dependencies",
        )


class TestOKFStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "bundle"
        self.store = OKFStore(BundleConfig(name="test", path=self.root, description="Test bundle"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_write_read_browse_search_and_log(self) -> None:
        res1 = self.store.write(
            "agent-a",
            title="Use uv",
            content="Always use `uv` for Python virtual environments.",
            doc_type="preference",
            scope="global",
            tags=["python", "tooling"],
            description="Python package manager choice",
        )
        self.assertEqual(res1["path"], "global/use-uv.md")

        res2 = self.store.write(
            "agent-a",
            title="Verilator 5",
            content="Primary RTL simulator.",
            doc_type="decision",
            scope="repos/colibri-sv",
            tags=["rtl"],
            links=["global/use-uv.md"],
        )
        self.assertEqual(res2["path"], "repos/colibri-sv/verilator-5.md")

        # Duplicate write without overwrite must fail
        with self.assertRaises(OKFConflictError):
            self.store.write("agent-a", title="Verilator 5", content="Dup", scope="repos/colibri-sv")

        doc = self.store.read("repos/colibri-sv/verilator-5.md")
        self.assertIn("[Use uv](../../global/use-uv.md)", doc["body"])
        self.assertEqual(doc["links"][0]["target"], "global/use-uv.md")

        root_browse = self.store.browse("")
        self.assertIn("global", root_browse["folders"])
        self.assertIn("repos", root_browse["folders"])
        self.assertIn(AUTO_START, root_browse["index"])

        hits = self.store.search("verilator", doc_type="decision", tags=["rtl"])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["path"], "repos/colibri-sv/verilator-5.md")

        # Log lines carry a [size=N sha256=<hex>] fingerprint and index rewrites
        # are logged as INDEX entries (#47); WRITE entries keep their shape.
        page = self.store.read_log_page(limit=50)
        write_items = [i for i in page["items"] if i["action"] == "WRITE"]
        self.assertEqual(len(write_items), 2)
        self.assertIn("[agent-a] WRITE repos/colibri-sv/verilator-5.md", write_items[0]["raw"])
        self.assertEqual(write_items[0]["path"], "repos/colibri-sv/verilator-5.md")
        self.assertIsNotNone(write_items[0]["fingerprint"])
        self.assertTrue(
            any(i["action"] == "INDEX" and i["path"] == "index.md" for i in page["items"])
        )

    def _write_log(self, body: str) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "log.md").write_text(
            "---\n"
            'okf_version: "0.3"\n'
            "title: Test Change Log\n"
            "---\n\n"
            "# Change Log\n\n" + body,
            encoding="utf-8",
        )

    def test_read_log_parses_asterisk_bullets(self) -> None:
        self._write_log(
            "## 2026-12-26\n"
            "* **Event**: first event\n"
            "* **Event**: second event\n"
        )
        entries = self.store.read_log(limit=10)
        self.assertEqual(entries, ["* **Event**: second event", "* **Event**: first event"])

    def test_read_log_parses_plus_bullets(self) -> None:
        self._write_log("+ first event\n+ second event\n")
        entries = self.store.read_log(limit=10)
        self.assertEqual(entries, ["+ second event", "+ first event"])

    def test_read_log_parses_mixed_bullets_in_order(self) -> None:
        self._write_log(
            "## 2026-12-25\n"
            "- oldest dash event\n"
            "* middle asterisk event\n"
            "+ newest plus event\n"
        )
        entries = self.store.read_log(limit=10)
        self.assertEqual(
            entries,
            ["+ newest plus event", "* middle asterisk event", "- oldest dash event"],
        )
        self.assertEqual(self.store.read_log(limit=2), ["+ newest plus event", "* middle asterisk event"])
        # Lines without a bullet must still be ignored
        self.assertTrue(all(not e.startswith("#") for e in entries))

    def test_new_log_has_no_frontmatter_and_today_heading(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T10:00:00Z"):
            self.store.write("agent-a", title="Log Note", content="Body.", scope="global")
        log_txt = (self.root / "log.md").read_text(encoding="utf-8")
        self.assertFalse(log_txt.startswith("---"))
        self.assertTrue(log_txt.startswith("# Change Log\n\n## 2026-12-26\n"))
        self.assertIn("- 2026-12-26T10:00:00Z [agent-a] WRITE global/log-note.md", log_txt)
        report = self.store.audit()
        self.assertEqual([i for i in report["frontmatter_issues"] if i["path"] == "log.md"], [])

    def test_log_append_same_day_reuses_today_heading(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T10:00:00Z"):
            self.store.write("agent-a", title="First Note", content="One.", scope="global")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T11:30:00Z"):
            self.store.write("agent-b", title="Second Note", content="Two.", scope="global")
        log_txt = (self.root / "log.md").read_text(encoding="utf-8")
        self.assertEqual(log_txt.count("## 2026-12-26"), 1)
        heading_idx = log_txt.index("## 2026-12-26")
        first_idx = log_txt.index("[agent-a] WRITE")
        second_idx = log_txt.index("[agent-b] WRITE")
        self.assertLess(heading_idx, first_idx)
        self.assertLess(first_idx, second_idx)
        items = self.store.read_log_page(limit=10)["items"]
        self.assertEqual(
            [(i["seq"], i["action"], i["path"]) for i in items],
            [
                (5, "INDEX", "global/index.md"),
                (4, "WRITE", "global/second-note.md"),
                (3, "INDEX", "index.md"),
                (2, "INDEX", "global/index.md"),
                (1, "WRITE", "global/first-note.md"),
            ],
        )
        for item in items:
            self.assertTrue(item["raw"].endswith(f"[seq={item['seq']}]"))
            self.assertIsNotNone(item["fingerprint"])
        self.assertIn(
            "[size=", items[3]["raw"]
        )  # fingerprint suffix sits before [seq=N]

    def test_log_append_later_date_prepends_new_heading(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-25T09:00:00Z"):
            self.store.write("agent-a", title="Old Note", content="Old.", scope="global")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T09:00:00Z"):
            self.store.write("agent-a", title="New Note", content="New.", scope="global")
        log_txt = (self.root / "log.md").read_text(encoding="utf-8")
        self.assertLess(log_txt.index("## 2026-12-26"), log_txt.index("## 2026-12-25"))
        self.assertLess(log_txt.index("## 2026-12-25"), log_txt.index("- 2026-12-25T09:00:00Z [agent-a] WRITE"))
        self.assertLess(log_txt.index("## 2026-12-26"), log_txt.index("- 2026-12-26T09:00:00Z [agent-a] WRITE"))
        entries = self.store.read_log_page(limit=10)["items"]
        self.assertEqual(
            [(i["seq"], i["action"], i["path"]) for i in entries],
            [
                (5, "INDEX", "global/index.md"),
                (4, "WRITE", "global/new-note.md"),
                (3, "INDEX", "index.md"),
                (2, "INDEX", "global/index.md"),
                (1, "WRITE", "global/old-note.md"),
            ],
        )
        self.assertIn("- 2026-12-26T09:00:00Z [agent-a] WRITE global/new-note.md — New Note [size=", entries[1]["raw"])
        self.assertIn("- 2026-12-25T09:00:00Z [agent-a] WRITE global/old-note.md — Old Note [size=", entries[4]["raw"])

    def test_log_append_on_legacy_flat_log_adds_today_heading(self) -> None:
        self._write_log("- 2026-12-24T08:00:00Z [agent-a] WRITE global/legacy.md\n")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T09:00:00Z"):
            self.store.write("agent-a", title="Fresh Note", content="Fresh.", scope="global")
        log_txt = (self.root / "log.md").read_text(encoding="utf-8")
        self.assertLess(log_txt.index("## 2026-12-26"), log_txt.index("- 2026-12-24T08:00:00Z"))
        self.assertIn("- 2026-12-26T09:00:00Z [agent-a] WRITE global/fresh-note.md", log_txt)
        # read_log still reads both the legacy flat entry and the new heading entries
        # (write + the index rewrites it logged as INDEX lines, #47).
        self.assertEqual(len(self.store.read_log(limit=10)), 4)

    def test_audit_flags_log_with_frontmatter_and_flat_entries(self) -> None:
        self._write_log("- 2026-12-26T08:00:00Z [agent-a] WRITE global/flat.md\n")
        report = self.store.audit()
        log_issues = [i for i in report["frontmatter_issues"] if i["path"] == "log.md"]
        codes = {i["issue"] for i in log_issues}
        self.assertIn("log_has_frontmatter", codes)
        self.assertIn("log_entries_outside_date_heading", codes)
        for issue in log_issues:
            self.assertEqual(issue["severity"], "warning")
            self.assertTrue(issue["detail"])
        self.assertTrue(
            {
                "bundle",
                "document_count",
                "broken_links",
                "orphans",
                "frontmatter_issues",
                "duplicate_titles",
                "empty_dirs",
                "stale_documents",
            }.issubset(report.keys())
        )

    def test_log_items_structured_seq_and_actions(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.", scope="notes")
        self.store.write("agent-b", title="Beta", content="Two.", scope="notes")
        self.store.update("agent-a", rel_path="notes/alpha.md", content="More.", mode="append")
        self.store.move("agent-b", from_path="notes/beta.md", to_path="archive-zone/beta-renamed.md")
        self.store.delete(
            "agent-a", rel_path="notes/alpha.md", mode="archive", reason="Superseded"
        )
        self.store.restore("agent-b", path="_archive/notes/alpha.md")

        page = self.store.read_log_page(limit=20)
        items = page["items"]
        # Every file write is logged with its fingerprint; index rewrites are
        # logged as INDEX entries and link rewrites as LINKS entries (#47), and
        # destructive writes log a SNAPSHOT entry first (#49).
        self.assertEqual(
            [(i["seq"], i["action"], i["path"]) for i in items],
            [
                (16, "INDEX", "index.md"),
                (15, "INDEX", "notes/index.md"),
                (14, "RESTORE", "notes/alpha.md"),
                (13, "INDEX", "index.md"),
                (12, "ARCHIVE", "notes/alpha.md"),
                (11, "INDEX", "archive-zone/index.md"),
                (10, "INDEX", "index.md"),
                (9, "INDEX", "notes/index.md"),
                (8, "MOVE", "archive-zone/beta-renamed.md"),
                (7, "UPDATE", "notes/alpha.md"),
                (6, "SNAPSHOT", "notes/alpha.md"),
                (5, "INDEX", "notes/index.md"),
                (4, "WRITE", "notes/beta.md"),
                (3, "INDEX", "index.md"),
                (2, "INDEX", "notes/index.md"),
                (1, "WRITE", "notes/alpha.md"),
            ],
        )
        self.assertEqual(page["entries"], [i["raw"] for i in items])
        self.assertEqual(page["total"], 16)
        self.assertEqual(page["count"], 16)
        self.assertFalse(page["has_more"])
        self.assertIsNone(page["next_offset"])
        self.assertFalse(page["log_truncated"])
        self.assertFalse(page["resync_required"])
        for item in items:
            self.assertIsNotNone(item["ts"])
            self.assertTrue(item["raw"].endswith(f"[seq={item['seq']}]"))
            self.assertEqual(
                set(item.keys()),
                {
                    "seq",
                    "ts",
                    "agent",
                    "action",
                    "path",
                    "from_path",
                    "to_path",
                    "reason",
                    "fingerprint",
                    "raw",
                },
            )
        # ARCHIVE/DELETE remove the live file, so their entry carries no fingerprint;
        # every other entry references a file that exists and records its (size, sha256).
        by_seq = {i["seq"]: i for i in items}
        self.assertIsNone(by_seq[12]["fingerprint"])
        for seq in (1, 4, 6, 7, 8, 14, 15, 16):
            fp = by_seq[seq]["fingerprint"]
            self.assertEqual(set(fp), {"size", "sha256"})
            self.assertGreater(fp["size"], 0)
            self.assertRegex(fp["sha256"], r"^[0-9a-f]{64}$")

        by_action = {i["action"]: i for i in items}
        self.assertEqual(by_action["WRITE"]["path"], "notes/alpha.md")
        self.assertEqual(by_action["WRITE"]["agent"], "agent-a")
        self.assertEqual(by_action["UPDATE"]["path"], "notes/alpha.md")
        snapshot_item = by_action["SNAPSHOT"]
        self.assertEqual(snapshot_item["path"], "notes/alpha.md")
        self.assertEqual(snapshot_item["reason"], "update-append")
        self.assertTrue(snapshot_item["to_path"].startswith("_archive/revisions/notes/alpha.md/"))
        self.assertIn("[size=", snapshot_item["raw"])
        self.assertRegex(snapshot_item["raw"], r"\[size=\d+ sha256=[0-9a-f]{64}\] \[seq=6\]$")
        self.assertEqual(by_action["MOVE"]["from_path"], "notes/beta.md")
        self.assertEqual(by_action["MOVE"]["to_path"], "archive-zone/beta-renamed.md")
        self.assertEqual(by_action["MOVE"]["path"], "archive-zone/beta-renamed.md")
        self.assertEqual(by_action["ARCHIVE"]["path"], "notes/alpha.md")
        self.assertEqual(by_action["ARCHIVE"]["to_path"], "_archive/notes/alpha.md")
        self.assertEqual(by_action["ARCHIVE"]["reason"], "Superseded")
        restore_item = by_action["RESTORE"]
        self.assertEqual(restore_item["agent"], "agent-b")
        self.assertEqual(restore_item["from_path"], "_archive/notes/alpha.md")
        self.assertEqual(restore_item["to_path"], "notes/alpha.md")
        self.assertEqual(restore_item["path"], "notes/alpha.md")

        # RESTORE is a first-class action value and path_prefix matches both sides.
        restores = self.store.read_log_page(limit=20, action="RESTORE")
        self.assertEqual([i["seq"] for i in restores["items"]], [14])
        by_archive_path = self.store.read_log_page(limit=20, path_prefix="_archive/notes/alpha.md")
        self.assertEqual([i["action"] for i in by_archive_path["items"]], ["RESTORE", "ARCHIVE"])

    def test_log_filters_time_path_action_and_since_seq(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T10:00:00Z"):
            self.store.write("agent-a", title="Same Second One", content="A.", scope="proj")
            self.store.write("agent-b", title="Same Second Two", content="B.", scope="proj")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T11:00:00Z"):
            self.store.update(
                "agent-a", rel_path="proj/same-second-one.md", content="A2.", mode="replace"
            )
            self.store.move(
                "agent-b",
                from_path="proj/same-second-two.md",
                to_path="other/moved-two.md",
            )

        # Duplicate-second entries stay distinct by seq and are both returned
        # (both writes plus the three index rewrites they logged as INDEX).
        same_second = self.store.read_log_page(
            limit=20, since="2026-12-26T10:00:00Z", until="2026-12-26T10:00:00Z"
        )
        self.assertEqual([i["seq"] for i in same_second["items"]], [5, 4, 3, 2, 1])
        self.assertEqual({i["ts"] for i in same_second["items"]}, {"2026-12-26T10:00:00Z"})

        # Cursor: since_seq returns only entries after the cursor (no drops/dups).
        after_one = self.store.read_log_page(limit=20, since_seq=1)
        self.assertEqual([i["seq"] for i in after_one["items"]], [11, 10, 9, 8, 7, 6, 5, 4, 3, 2])
        after_three = self.store.read_log_page(limit=20, since_seq=3)
        self.assertEqual([i["seq"] for i in after_three["items"]], [11, 10, 9, 8, 7, 6, 5, 4])

        # Time range filters are inclusive; date-only until covers the whole day.
        since_page = self.store.read_log_page(limit=20, since="2026-12-26T10:30:00Z")
        self.assertEqual([i["seq"] for i in since_page["items"]], [11, 10, 9, 8, 7, 6])
        until_day = self.store.read_log_page(limit=20, until="2026-12-26")
        self.assertEqual(until_day["total"], 11)
        early = self.store.read_log_page(limit=20, until="2026-12-25")
        self.assertEqual(early["items"], [])
        self.assertEqual(early["entries"], [])
        self.assertEqual(early["total"], 0)

        # path_prefix matches both sides of a move and directory prefixes.
        moved_old = self.store.read_log_page(limit=20, path_prefix="proj/same-second-two.md")
        self.assertEqual([i["seq"] for i in moved_old["items"]], [8, 4])
        moved_new = self.store.read_log_page(limit=20, path_prefix="other/")
        self.assertEqual([i["seq"] for i in moved_new["items"]], [11, 8])
        directory = self.store.read_log_page(limit=20, path_prefix="proj")
        self.assertEqual([i["seq"] for i in directory["items"]], [9, 8, 7, 6, 5, 4, 2, 1])

        # action filter is case-insensitive.
        updates = self.store.read_log_page(limit=20, action="update")
        self.assertEqual([i["action"] for i in updates["items"]], ["UPDATE"])
        self.assertEqual([i["seq"] for i in updates["items"]], [7])
        self.assertEqual(updates["items"][0]["path"], "proj/same-second-one.md")
        snapshots = self.store.read_log_page(limit=20, action="snapshot")
        self.assertEqual([i["seq"] for i in snapshots["items"]], [6])
        self.assertEqual(snapshots["items"][0]["reason"], "update-replace")
        moves = self.store.read_log_page(limit=20, action="MOVE")
        self.assertEqual([i["seq"] for i in moves["items"]], [8])
        restores = self.store.read_log_page(limit=20, action="RESTORE")
        self.assertEqual(restores["items"], [])

        with self.assertRaises(OKFError):
            self.store.read_log_page(since="not-a-date")
        with self.assertRaises(OKFError):
            self.store.read_log_page(since_seq="abc")  # type: ignore[arg-type]

    def test_log_paging_and_truncation_flags(self) -> None:
        for idx in range(5):
            with mock.patch("okf_store._utc_now_iso", return_value=f"2026-12-26T10:00:0{idx}Z"):
                self.store.write(
                    "agent-a", title=f"Page Note {idx}", content=f"Body {idx}.", scope="p"
                )
        page1 = self.store.read_log_page(limit=2, offset=0)
        self.assertEqual([i["seq"] for i in page1["items"]], [11, 10])
        self.assertEqual(page1["total"], 11)
        self.assertEqual(page1["count"], 2)
        self.assertTrue(page1["has_more"])
        self.assertEqual(page1["next_offset"], 2)
        # More pages exist, but nothing was lost: log_truncated stays False.
        self.assertFalse(page1["log_truncated"])
        self.assertFalse(page1["resync_required"])

        page2 = self.store.read_log_page(limit=2, offset=2)
        self.assertEqual([i["seq"] for i in page2["items"]], [9, 8])
        self.assertTrue(page2["has_more"])
        self.assertEqual(page2["next_offset"], 4)

        page3 = self.store.read_log_page(limit=2, offset=4)
        self.assertEqual([i["seq"] for i in page3["items"]], [7, 6])
        self.assertTrue(page3["has_more"])
        self.assertEqual(page3["next_offset"], 6)

        last = self.store.read_log_page(limit=2, offset=10)
        self.assertEqual([i["seq"] for i in last["items"]], [1])
        self.assertFalse(last["has_more"])
        self.assertIsNone(last["next_offset"])
        self.assertFalse(last["log_truncated"])
        self.assertFalse(last["resync_required"])

        beyond = self.store.read_log_page(limit=2, offset=99)
        self.assertEqual(beyond["items"], [])
        self.assertEqual(beyond["count"], 0)
        self.assertFalse(beyond["has_more"])
        self.assertFalse(beyond["log_truncated"])
        self.assertFalse(beyond["resync_required"])

        # Paging applies after filters, and limit is clamped to 100.
        # WRITE entries are seq 1, 4, 6, 8, 10 (the rest are INDEX lines).
        filtered = self.store.read_log_page(limit=1, offset=1, action="WRITE")
        self.assertEqual([i["seq"] for i in filtered["items"]], [8])
        self.assertEqual(filtered["total"], 5)
        clamps = self.store.read_log_page(limit=1000)
        self.assertEqual(clamps["limit"], 100)
        self.assertEqual(clamps["total"], 11)

    def test_log_truncation_flags_only_for_trimmed_history_cursor(self) -> None:
        for idx in range(5):
            with mock.patch("okf_store._utc_now_iso", return_value=f"2026-12-26T10:00:0{idx}Z"):
                self.store.write(
                    "agent-a", title=f"Trim Note {idx}", content=f"Body {idx}.", scope="trim"
                )
        full = self.store.read_log_page(limit=10)
        self.assertEqual([i["seq"] for i in full["items"]], [11, 10, 9, 8, 7, 6, 5, 4, 3, 2])
        self.assertFalse(full["log_truncated"])
        self.assertFalse(full["resync_required"])
        # Untrimmed log: any cursor is servable, even at/below 0.
        inside = self.store.read_log_page(limit=10, since_seq=0)
        self.assertFalse(inside["log_truncated"])
        self.assertFalse(inside["resync_required"])

        # Simulate trimmed history: retain only seq 3..11 in log.md.
        kept = []
        for line in (self.root / "log.md").read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("- "):
                match = re.search(r"\[seq=(\d+)\]", stripped)
                if match and int(match.group(1)) >= 3:
                    kept.append(stripped)
        self.assertEqual(len(kept), 9)
        self._write_log("## 2026-12-26\n" + "\n".join(kept) + "\n")

        trimmed = self.store.read_log_page(limit=10)
        self.assertEqual([i["seq"] for i in trimmed["items"]], [11, 10, 9, 8, 7, 6, 5, 4, 3])
        # Without an explicit since_seq a trimmed log is not truncated for the caller.
        self.assertFalse(trimmed["log_truncated"])
        self.assertFalse(trimmed["resync_required"])

        # Cursor below the retained window -> truncated + resync_required.
        lost = self.store.read_log_page(limit=10, since_seq=0)
        self.assertEqual([i["seq"] for i in lost["items"]], [11, 10, 9, 8, 7, 6, 5, 4, 3])
        self.assertTrue(lost["log_truncated"])
        self.assertTrue(lost["resync_required"])
        lost_one = self.store.read_log_page(limit=10, since_seq=1)
        self.assertTrue(lost_one["log_truncated"])
        self.assertTrue(lost_one["resync_required"])

        # Cursor at min_retained_seq - 1 can be served completely.
        exact = self.store.read_log_page(limit=10, since_seq=2)
        self.assertEqual([i["seq"] for i in exact["items"]], [11, 10, 9, 8, 7, 6, 5, 4, 3])
        self.assertFalse(exact["log_truncated"])
        self.assertFalse(exact["resync_required"])

    def test_log_empty_bundle_and_legacy_headings(self) -> None:
        empty = self.store.read_log_page(limit=10)
        self.assertEqual(empty["entries"], [])
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["count"], 0)
        self.assertFalse(empty["has_more"])
        self.assertIsNone(empty["next_offset"])
        self.assertFalse(empty["log_truncated"])
        self.assertFalse(empty["resync_required"])

        self._write_log(
            "## 2026-12-24\n"
            "- first heading-only entry\n"
            "- second heading-only entry\n"
        )
        page = self.store.read_log_page(limit=10)
        self.assertEqual([i["seq"] for i in page["items"]], [2, 1])
        self.assertEqual([i["ts"] for i in page["items"]], ["2026-12-24", "2026-12-24"])
        self.assertIsNone(page["items"][0]["action"])
        self.assertIsNone(page["items"][0]["agent"])
        self.assertIsNone(page["items"][0]["path"])
        by_date = self.store.read_log_page(limit=10, since="2026-12-24", until="2026-12-24")
        self.assertEqual(len(by_date["items"]), 2)
        self.assertEqual(self.store.read_log_page(limit=10, since="2026-12-25")["items"], [])
        self.assertEqual(self.store.read_log_page(limit=10, action="WRITE")["items"], [])

        # Appends continue legacy numbering and seq persists across store restarts.
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T09:00:00Z"):
            self.store.write("agent-a", title="Fresh Note", content="Fresh.", scope="global")
        restarted = OKFStore(BundleConfig(name="test", path=self.root, description="Test bundle"))
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-26T09:05:00Z"):
            restarted.write("agent-b", title="After Restart", content="More.", scope="global")
        page = restarted.read_log_page(limit=10)
        self.assertEqual([i["seq"] for i in page["items"]], [7, 6, 5, 4, 3, 2, 1])
        self.assertEqual(
            [i["action"] for i in page["items"]],
            ["INDEX", "WRITE", "INDEX", "INDEX", "WRITE", None, None],
        )
        self.assertEqual(page["items"][1]["agent"], "agent-b")
        self.assertEqual(page["items"][1]["path"], "global/after-restart.md")
        self.assertEqual(page["items"][4]["agent"], "agent-a")
        self.assertEqual(page["items"][4]["path"], "global/fresh-note.md")

    def test_log_seq_unique_under_concurrent_writes(self) -> None:
        import threading

        errors = []

        def writer(n: int) -> None:
            try:
                self.store.write(
                    f"agent-{n}",
                    title=f"Concurrent {n}",
                    content=f"Body {n}.",
                    scope="conc",
                )
            except Exception as exc:  # pragma: no cover - failure diagnostics
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        if errors:
            self.fail(f"concurrent writes failed: {errors!r}")
        page = self.store.read_log_page(limit=100)
        # 8 WRITE entries + INDEX entries for the scope index (7 updates) and the
        # root index (created once) -> 17 lines, seq 1..17 unique.
        self.assertEqual(page["total"], 17)
        self.assertEqual(sorted(i["seq"] for i in page["items"]), list(range(1, 18)))
        writes = [i for i in page["items"] if i["action"] == "WRITE"]
        self.assertEqual(len(writes), 8)
        self.assertEqual(len({i["path"] for i in writes}), 8)
        self.assertTrue(all(i["fingerprint"] for i in writes))

    def test_update_preserves_unknown_keys_and_appends_before_related(self) -> None:
        self.store.write("agent-a", title="Base Note", content="Target.", scope="global")
        self.store.write(
            "agent-a",
            title="Custom Doc",
            content="Line 1.",
            scope="docs",
            tags=["a", "b"],
            links=["global/base-note.md"],
        )
        p = self.root / "docs/custom-doc.md"
        txt = p.read_text(encoding="utf-8")
        p.write_text(txt.replace("type: note", "type: reference\ncustom_field: keep-me"), encoding="utf-8")

        self.store.update(
            "agent-b",
            rel_path="docs/custom-doc.md",
            content="Line 2.",
            mode="append",
            tags=None,  # preserve existing tags
        )
        updated = self.store.read("docs/custom-doc.md")
        self.assertEqual(updated["frontmatter"]["custom_field"], "keep-me")
        self.assertEqual(updated["frontmatter"]["tags"], ["a", "b"])
        self.assertLess(updated["body"].index("Line 2."), updated["body"].index("## Related"))
        # Appending must preserve existing ## Related links
        self.assertIn("[Base Note](../global/base-note.md)", updated["body"])
        self.assertEqual(updated["links"], [{"text": "Base Note", "target": "global/base-note.md"}])

        # Explicit empty tags list clears tags
        self.store.update("agent-b", rel_path="docs/custom-doc.md", tags=[])
        updated2 = self.store.read("docs/custom-doc.md")
        self.assertNotIn("tags", updated2["frontmatter"])
        self.assertIn("[Base Note](../global/base-note.md)", updated2["body"])

    def test_update_append_with_content_preserves_links_before_and_after(self) -> None:
        self.store.write("agent-a", title="Base Note", content="Target.", scope="global")
        self.store.write(
            "agent-a",
            title="Appender",
            content="Intro.",
            links=["global/base-note.md"],
        )
        self.store.update(
            "agent-a",
            rel_path="appender.md",
            content="## Appended\n\nNew paragraph.\n",
            mode="append",
        )
        doc = self.store.read("appender.md")
        self.assertIn("[Base Note](global/base-note.md)", doc["body"])
        self.assertEqual([l["target"] for l in doc["links"]], ["global/base-note.md"])
        self.assertLess(doc["body"].index("New paragraph."), doc["body"].index("## Related"))

    def test_move_archive_reports_and_rewrites_incoming_links_audit_clean(self) -> None:
        self.store.write("agent-a", title="Move-test target", content="Target.", slug="move-test-target")
        self.store.write(
            "agent-a",
            title="Move-test source",
            content="Source.",
            slug="move-test-source",
            links=["move-test-target.md"],
        )
        self.store.update(
            "agent-a",
            rel_path="move-test-source.md",
            content="## Lisätty osio (append)\n\nAppend-testin rivi.\n",
            mode="append",
        )
        self.assertIn("[Move-test target](move-test-target.md)", self.store.read("move-test-source.md")["body"])

        moved = self.store.move(
            "agent-a", from_path="move-test-target.md", to_path="notes/move-test-target.md"
        )
        self.assertEqual(moved["incoming_files_updated"], ["move-test-source.md"])
        self.assertIn(
            "[Move-test target](notes/move-test-target.md)",
            self.store.read("move-test-source.md")["body"],
        )

        res = self.store.delete("agent-a", rel_path="notes/move-test-target.md", mode="archive")
        self.assertEqual(res["archived_to"], "_archive/notes/move-test-target.md")
        self.assertEqual(res["incoming_links"], ["move-test-source.md"])
        self.assertEqual(res["incoming_files_updated"], ["move-test-source.md"])
        self.assertIsNone(res["links_redirected_to"])
        self.assertEqual(res["incoming_rewrite_target"], "_archive/notes/move-test-target.md")
        self.assertTrue(res["rewrite_incoming"])

        src = self.store.read("move-test-source.md")
        self.assertIn("[Move-test target](_archive/notes/move-test-target.md)", src["body"])
        self.assertEqual([l["target"] for l in src["links"]], ["_archive/notes/move-test-target.md"])

        report = self.store.audit()
        self.assertEqual(report["broken_links"], [])
        self.assertEqual(
            report["stale_links_to_archive"],
            [
                {
                    "source": "move-test-source.md",
                    "target": "_archive/notes/move-test-target.md",
                    "archived_path": "_archive/notes/move-test-target.md",
                }
            ],
        )

    def test_archive_without_rewrite_reports_incoming_and_marks_stale_not_broken(self) -> None:
        self.store.write("agent-a", title="Target", content="Target body.", scope="notes")
        self.store.write(
            "agent-a",
            title="Caller",
            content="See [Target](../notes/target.md).",
            scope="app",
        )
        self.store.write("agent-a", title="Typo Doc", content="See [Ghost](ghost.md).")

        res = self.store.delete(
            "agent-a", rel_path="notes/target.md", mode="archive", rewrite_incoming=False
        )
        self.assertEqual(res["incoming_links"], ["app/caller.md"])
        self.assertEqual(res["incoming_files_updated"], [])
        self.assertIsNone(res["incoming_rewrite_target"])
        self.assertFalse(res["rewrite_incoming"])
        # Links are left untouched when rewrite_incoming=False
        self.assertIn("[Target](../notes/target.md)", self.store.read("app/caller.md")["body"])

        report = self.store.audit()
        # Genuine typo stays in broken_links; archived-target links move to stale_links_to_archive
        self.assertEqual(report["broken_links"], [{"source": "typo-doc.md", "target": "ghost.md"}])
        self.assertEqual(
            report["stale_links_to_archive"],
            [
                {
                    "source": "app/caller.md",
                    "target": "notes/target.md",
                    "archived_path": "_archive/notes/target.md",
                }
            ],
        )

    def test_hard_delete_reports_incoming_links_without_rewriting(self) -> None:
        self.store.write("agent-a", title="Target", content="Target body.", scope="notes")
        self.store.write(
            "agent-a",
            title="Caller",
            content="See [Target](../notes/target.md).",
            scope="app",
        )
        res = self.store.delete("agent-a", rel_path="notes/target.md", mode="delete")
        self.assertIsNone(res["archived_to"])
        self.assertEqual(res["incoming_links"], ["app/caller.md"])
        self.assertEqual(res["incoming_files_updated"], [])
        self.assertIsNone(res["incoming_rewrite_target"])
        self.assertIn("[Target](../notes/target.md)", self.store.read("app/caller.md")["body"])

    def test_move_rewrites_incoming_and_outgoing_links_skips_code(self) -> None:
        self.store.write("agent-a", title="Target", content="Shared target.", scope="shared")
        self.store.write(
            "agent-a",
            title="Mover",
            content=(
                "See [Target](../shared/target.md#sec \"Title\").\n\n"
                "Inline code `[Not a link](../shared/target.md)`.\n\n"
                "```markdown\n[Code block link](../shared/target.md)\n```\n"
            ),
            scope="old",
        )
        self.store.write(
            "agent-a",
            title="Referrer",
            content="Check [Mover](../old/mover.md#top).",
            scope="ref",
        )

        res = self.store.move("agent-a", from_path="old/mover.md", to_path="deep/sub/renamed.md")
        self.assertEqual(res["outgoing_links_rewritten"], 1)
        self.assertEqual(res["incoming_files_updated"], ["ref/referrer.md"])
        self.assertIn("old", res["pruned_dirs"])
        self.assertFalse((self.root / "old").exists())

        moved_body = self.store.read("deep/sub/renamed.md")["body"]
        self.assertIn('[Target](../../shared/target.md#sec "Title")', moved_body)
        # Code spans & fenced blocks MUST stay untouched
        self.assertIn("`[Not a link](../shared/target.md)`", moved_body)
        self.assertIn("[Code block link](../shared/target.md)", moved_body)

        ref_body = self.store.read("ref/referrer.md")["body"]
        self.assertIn("[Mover](../deep/sub/renamed.md#top)", ref_body)

    def test_archive_with_link_redirect_and_audit(self) -> None:
        self.store.write("agent-a", title="New Doc", content="Canonical.", scope="global")
        self.store.write("agent-a", title="Old Doc", content="Legacy.", scope="old")
        self.store.write("agent-a", title="Caller", content="See [Old](../old/old-doc.md).", scope="app")

        res = self.store.delete(
            "agent-a",
            rel_path="old/old-doc.md",
            mode="archive",
            reason="Merged into New Doc",
            replace_links_with="global/new-doc.md",
        )
        self.assertEqual(res["archived_to"], "_archive/old/old-doc.md")
        self.assertEqual(res["incoming_files_updated"], ["app/caller.md"])
        caller = self.store.read("app/caller.md")
        self.assertIn("[Old](../global/new-doc.md)", caller["body"])

        # Archived docs excluded by default, visible with include_archived=True
        self.assertEqual(len(self.store.search("Legacy")), 0)
        self.assertEqual(len(self.store.search("Legacy", include_archived=True)), 1)

        # Create broken link, orphan, duplicate title, bad YAML, and empty dir for audit
        (self.root / "empty-dir").mkdir()
        self.store.write("agent-a", title="New Doc", content="Duplicate title.", scope="other")
        (self.root / "broken.md").write_text("---\ntitle: [unclosed\n---\n\nSee [Ghost](nope.md).\n", encoding="utf-8")

        report = self.store.audit()
        self.assertTrue(any(b["target"] == "nope.md" for b in report["broken_links"]))
        bad_yaml_issues = [i for i in report["frontmatter_issues"] if i["path"] == "broken.md"]
        self.assertEqual(len(bad_yaml_issues), 1)
        self.assertTrue(bad_yaml_issues[0]["issue"].startswith("Invalid YAML frontmatter"))
        self.assertEqual(bad_yaml_issues[0]["severity"], "error")
        self.assertTrue(bad_yaml_issues[0]["detail"])
        for issue in report["frontmatter_issues"]:
            self.assertEqual(set(issue), {"path", "issue", "severity", "detail"})
        self.assertTrue(any(d["normalized_title"] == "new-doc" for d in report["duplicate_titles"]))
        self.assertIn("empty-dir", report["empty_dirs"])
        self.assertIn("broken.md", report["orphans"])

    def test_archive_bumps_updated_at_and_sets_archive_fields(self) -> None:
        write_ts = "2026-01-01T10:00:00Z"
        archive_ts = "2026-06-15T12:34:56Z"
        with mock.patch("okf_store._utc_now_iso", return_value=write_ts):
            self.store.write("agent-a", title="Old Doc", content="Legacy.", scope="old")

        with mock.patch("okf_store._utc_now_iso", return_value=archive_ts):
            res = self.store.delete(
                "agent-a",
                rel_path="old/old-doc.md",
                mode="archive",
                reason="Superseded by new doc",
            )

        self.assertEqual(res["archived_to"], "_archive/old/old-doc.md")
        fm = self.store.read("_archive/old/old-doc.md")["frontmatter"]
        self.assertEqual(fm["status"], "archived")
        self.assertEqual(fm["archived_at"], archive_ts)
        self.assertEqual(fm["archived_reason"], "Superseded by new doc")
        self.assertEqual(fm["created_at"], write_ts)
        # updated_at reflects the archive moment (consistent with archived_at)
        self.assertEqual(fm["updated_at"], archive_ts)
        self.assertNotEqual(fm["updated_at"], write_ts)

    def test_archive_without_reason_leaves_no_archived_reason(self) -> None:
        archive_ts = "2026-06-15T12:34:56Z"
        self.store.write("agent-a", title="Old Doc", content="Legacy.", scope="old")

        with mock.patch("okf_store._utc_now_iso", return_value=archive_ts):
            self.store.delete("agent-a", rel_path="old/old-doc.md", mode="archive")

        fm = self.store.read("_archive/old/old-doc.md")["frontmatter"]
        self.assertEqual(fm["status"], "archived")
        self.assertEqual(fm["archived_at"], archive_ts)
        self.assertEqual(fm["updated_at"], archive_ts)
        self.assertNotIn("archived_reason", fm)

    def test_archive_then_restore_round_trip_links_index_log_and_audit(self) -> None:
        write_ts = "2026-01-01T10:00:00Z"
        archive_ts = "2026-06-15T12:34:56Z"
        restore_ts = "2026-07-01T08:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=write_ts):
            self.store.write("agent-a", title="Target", content="Target body.", scope="notes")
            self.store.write(
                "agent-a",
                title="Caller",
                content="See [Target](../notes/target.md).",
                scope="app",
            )
        with mock.patch("okf_store._utc_now_iso", return_value=archive_ts):
            archived = self.store.delete(
                "agent-a", rel_path="notes/target.md", mode="archive", reason="Temporary"
            )
        self.assertEqual(archived["archived_to"], "_archive/notes/target.md")
        self.assertEqual(self.store.search("Target body"), [])
        self.assertIn(
            "[Target](../_archive/notes/target.md)",
            self.store.read("app/caller.md")["body"],
        )
        self.assertEqual(len(self.store.audit()["stale_links_to_archive"]), 1)

        with mock.patch("okf_store._utc_now_iso", return_value=restore_ts):
            res = self.store.restore("agent-b", path="_archive/notes/target.md")

        self.assertEqual(res["from_path"], "_archive/notes/target.md")
        self.assertEqual(res["to_path"], "notes/target.md")
        self.assertEqual(res["path"], "notes/target.md")
        self.assertFalse(res["overwritten"])
        self.assertTrue(res["rewrite_incoming"])
        self.assertEqual(res["incoming_rewrite_target"], "notes/target.md")
        self.assertEqual(res["incoming_links"], ["app/caller.md"])
        self.assertEqual(res["rewritten_back"], ["app/caller.md"])
        self.assertEqual(res["incoming_files_updated"], ["app/caller.md"])
        self.assertTrue(res["index_updated"])
        self.assertIsNone(res["index_warning"])

        # File moved back, archive copy gone, archive frontmatter markers cleared.
        self.assertFalse((self.root / "_archive/notes/target.md").exists())
        doc = self.store.read("notes/target.md")
        self.assertEqual(res["etag"], doc["etag"])
        self.assertEqual(res["updated_at"], restore_ts)
        fm = doc["frontmatter"]
        self.assertEqual(fm["created_at"], write_ts)
        self.assertEqual(fm["updated_at"], restore_ts)
        self.assertNotIn("status", fm)
        self.assertNotIn("archived_at", fm)
        self.assertNotIn("archived_reason", fm)

        # Search and audit treat the document as active again.
        hits = self.store.search("Target body")
        self.assertEqual([h["path"] for h in hits], ["notes/target.md"])
        report = self.store.audit()
        self.assertEqual(report["stale_links_to_archive"], [])
        self.assertEqual(report["broken_links"], [])

        # Incoming link points back at the live path; auto-index reflects the restore.
        self.assertIn("[Target](../notes/target.md)", self.store.read("app/caller.md")["body"])
        notes_index = (self.root / "notes/index.md").read_text(encoding="utf-8")
        self.assertIn("[Target](target.md)", notes_index)
        root_index = (self.root / "index.md").read_text(encoding="utf-8")
        self.assertIn("[notes/](notes/index.md)", root_index)
        self.assertNotIn("_archive", root_index)

        # log.md carries a RESTORE entry under the restore date heading, with the
        # restored file's fingerprint; the server's index/link rewrites are logged
        # too, so the audit right after the restore reports no unlogged changes.
        log_txt = (self.root / "log.md").read_text(encoding="utf-8")
        self.assertIn(f"## {restore_ts[:10]}", log_txt)
        restore_items = self.store.read_log_page(limit=50, action="RESTORE")["items"]
        self.assertEqual(len(restore_items), 1)
        self.assertEqual(restore_items[0]["ts"], restore_ts)
        self.assertEqual(restore_items[0]["agent"], "agent-b")
        self.assertEqual(restore_items[0]["from_path"], "_archive/notes/target.md")
        self.assertEqual(restore_items[0]["to_path"], "notes/target.md")
        self.assertEqual(restore_items[0]["path"], "notes/target.md")
        self.assertIsNotNone(restore_items[0]["fingerprint"])
        self.assertIn(
            f"- {restore_ts} [agent-b] RESTORE _archive/notes/target.md -> notes/target.md [size=",
            log_txt,
        )
        # ARCHIVE rewrote the incoming link into _archive/ and RESTORE rewrote it
        # back: one LINKS entry each, newest first.
        link_items = self.store.read_log_page(limit=50, action="LINKS")["items"]
        self.assertEqual([i["path"] for i in link_items], ["app/caller.md", "app/caller.md"])
        self.assertTrue(all(i["fingerprint"] for i in link_items))
        self.assertEqual([i["ts"] for i in link_items], [restore_ts, archive_ts])
        self.assertEqual(report["unlogged_changes"], [])
        self.assertFalse(report["unlogged_audit_skipped"])

    def test_restore_clears_all_archive_markers_from_shared_constant(self) -> None:
        self.store.write("agent-a", title="New", content="New.", scope="g")
        self.store.write("agent-a", title="Old", content="Old.", scope="o")
        self.store.delete(
            "agent-a",
            rel_path="o/old.md",
            mode="archive",
            reason="Merge",
            replace_links_with="g/new.md",
        )
        archived = self.store.read("_archive/o/old.md")["frontmatter"]
        self.assertTrue(set(ARCHIVE_MARKER_FIELDS).issubset(archived))
        self.store.restore("agent-a", path="_archive/o/old.md")
        fm = self.store.read("o/old.md")["frontmatter"]
        for key in ARCHIVE_MARKER_FIELDS:
            self.assertNotIn(key, fm)

    def test_restore_conflict_leaves_both_files_untouched_and_overwrite_replaces(self) -> None:
        self.store.write("agent-a", title="Target", content="Original body.", scope="notes")
        self.store.delete("agent-a", rel_path="notes/target.md", mode="archive")
        # A new live document now occupies the original path.
        self.store.write("agent-a", title="Target", content="Replacement body.", scope="notes")

        before = self._tree_snapshot()
        with self.assertRaises(OKFConflictError) as ctx:
            self.store.restore("agent-a", path="_archive/notes/target.md")
        self.assertIn("Destination already exists", str(ctx.exception))
        self.assertEqual(self._tree_snapshot(), before)
        self.assertIn("Replacement body.", self.store.read("notes/target.md")["body"])
        self.assertTrue((self.root / "_archive/notes/target.md").is_file())

        res = self.store.restore("agent-a", path="_archive/notes/target.md", overwrite=True)
        self.assertTrue(res["overwritten"])
        doc = self.store.read("notes/target.md")
        self.assertIn("Original body.", doc["body"])
        self.assertNotIn("Replacement body.", doc["body"])
        self.assertNotIn("status", doc["frontmatter"])
        self.assertFalse((self.root / "_archive/notes/target.md").exists())

    def test_restore_without_rewrite_reports_incoming_links_only(self) -> None:
        self.store.write("agent-a", title="Target", content="Target body.", scope="notes")
        self.store.write(
            "agent-a",
            title="Caller",
            content="See [Target](../notes/target.md).",
            scope="app",
        )
        self.store.delete("agent-a", rel_path="notes/target.md", mode="archive")
        res = self.store.restore(
            "agent-a", path="_archive/notes/target.md", rewrite_incoming=False
        )
        self.assertFalse(res["rewrite_incoming"])
        self.assertIsNone(res["incoming_rewrite_target"])
        self.assertEqual(res["incoming_links"], ["app/caller.md"])
        self.assertEqual(res["rewritten_back"], [])
        self.assertEqual(res["incoming_files_updated"], [])
        self.assertIn(
            "[Target](../_archive/notes/target.md)",
            self.store.read("app/caller.md")["body"],
        )
        self.assertTrue((self.root / "notes/target.md").is_file())

    def test_restore_to_custom_path_rebases_links_and_honours_expected_version(self) -> None:
        self.store.write("agent-a", title="Base", content="Base body.", scope="global")
        self.store.write(
            "agent-a",
            title="Mover",
            content="See [Base](../global/base.md).",
            scope="notes",
        )
        self.store.write(
            "agent-a",
            title="Caller",
            content="See [Mover](../notes/mover.md).",
            scope="app",
        )
        self.store.delete("agent-a", rel_path="notes/mover.md", mode="archive")
        archived_copy = self.store.read("_archive/notes/mover.md")
        # Archived copies keep outgoing links relative to their original notes/ location.
        self.assertIn("[Base](../global/base.md)", archived_copy["body"])

        # Stale etag / timestamp: rejected before any file, link, index or log change.
        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.restore(
                "agent-a",
                path="_archive/notes/mover.md",
                to_path="deep/moved/mover.md",
                expected_etag="sha256:deadbeefdeadbeef",
            )
        self.assertEqual(self._tree_snapshot(), before)
        with self.assertRaises(OKFStaleVersionError):
            self.store.restore(
                "agent-a",
                path="_archive/notes/mover.md",
                to_path="deep/moved/mover.md",
                expected_updated_at="1999-01-01T00:00:00Z",
            )
        self.assertEqual(self._tree_snapshot(), before)
        self.assertTrue((self.root / "_archive/notes/mover.md").is_file())
        self.assertFalse((self.root / "deep/moved/mover.md").exists())

        res = self.store.restore(
            "agent-a",
            path="_archive/notes/mover.md",
            to_path="deep/moved/mover.md",
            expected_etag=archived_copy["etag"],
            expected_updated_at=archived_copy["updated_at"],
        )
        self.assertEqual(res["to_path"], "deep/moved/mover.md")
        self.assertEqual(res["incoming_links"], ["app/caller.md"])
        self.assertEqual(res["rewritten_back"], ["app/caller.md"])
        moved = self.store.read("deep/moved/mover.md")
        self.assertIn("[Base](../../global/base.md)", moved["body"])
        self.assertNotIn("_archive", moved["body"])
        self.assertIn(
            "[Mover](../deep/moved/mover.md)",
            self.store.read("app/caller.md")["body"],
        )
        self.assertFalse((self.root / "_archive/notes/mover.md").exists())
        deep_index = (self.root / "deep/moved/index.md").read_text(encoding="utf-8")
        self.assertIn("[Mover](mover.md)", deep_index)
        root_index = (self.root / "index.md").read_text(encoding="utf-8")
        self.assertIn("[deep/](deep/index.md)", root_index)

    def test_restore_rejects_non_archive_or_reserved_paths(self) -> None:
        self.store.write("agent-a", title="Live Doc", content="Live body.", scope="notes")
        with self.assertRaises(OKFError):
            self.store.restore("agent-a", path="notes/live-doc.md")
        with self.assertRaises(OKFNotFoundError):
            self.store.restore("agent-a", path="_archive/notes/missing.md")

        self.store.delete("agent-a", rel_path="notes/live-doc.md", mode="archive")
        with self.assertRaises(OKFSecurityError):
            self.store.restore(
                "agent-a", path="_archive/notes/live-doc.md", to_path="_archive/elsewhere.md"
            )
        with self.assertRaises(OKFSecurityError):
            self.store.restore(
                "agent-a", path="_archive/notes/live-doc.md", to_path="index.md"
            )
        # Rejected calls moved nothing.
        self.assertTrue((self.root / "_archive/notes/live-doc.md").is_file())
        self.assertFalse((self.root / "notes/live-doc.md").exists())

    def test_manual_index_preserved_and_reindex_dry_run(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        manual_idx = self.root / "index.md"
        manual_idx.write_text("# Hand-Written Index\n\nDo not touch!\n", encoding="utf-8")
        (self.root / "a.md").write_text("---\ntype: note\ntitle: Alpha\n---\n\nHi.\n", encoding="utf-8")
        (self.root / "empty").mkdir()

        preview = self.store.reindex("agent-a", dry_run=True)
        self.assertTrue(preview["dry_run"])
        self.assertIn("empty", preview["pruned_dirs"])
        self.assertTrue((self.root / "empty").exists())
        self.assertEqual(manual_idx.read_text(encoding="utf-8"), "# Hand-Written Index\n\nDo not touch!\n")

        self.store.reindex("agent-a", dry_run=False, add_markers=False, prune_empty=True)
        self.assertFalse((self.root / "empty").exists())
        self.assertEqual(manual_idx.read_text(encoding="utf-8"), "# Hand-Written Index\n\nDo not touch!\n")

        self.store.reindex("agent-a", dry_run=False, add_markers=True, prune_empty=True)
        txt = manual_idx.read_text(encoding="utf-8")
        self.assertIn("Do not touch!", txt)
        self.assertIn(AUTO_START, txt)
        self.assertIn(AUTO_END, txt)
        self.assertIn("[Alpha](a.md)", txt)

    def test_reindex_creates_subdir_index_without_frontmatter(self) -> None:
        ref = self.root / "references"
        ref.mkdir(parents=True, exist_ok=True)
        (ref / "foo.md").write_text(
            "---\ntype: note\ntitle: Foo\ndescription: First ref\n---\n\nBody.\n",
            encoding="utf-8",
        )

        preview = self.store.reindex("agent-a", dry_run=True)
        create_action = next(
            a for a in preview["actions"] if a["path"] == "references/index.md"
        )
        self.assertEqual(create_action["status"], "would_create")
        self.assertTrue(
            any("Foo" in line and "foo.md" in line for line in create_action["would_add"])
        )
        self.assertFalse((ref / "index.md").exists())

        self.store.reindex("agent-a", dry_run=False)
        sub_txt = (ref / "index.md").read_text(encoding="utf-8")
        self.assertFalse(sub_txt.startswith("---"))
        self.assertTrue(sub_txt.startswith("# references"))
        self.assertIn(AUTO_START, sub_txt)
        self.assertIn(AUTO_END, sub_txt)
        self.assertIn("[Foo](foo.md)", sub_txt)

        # Bundle-root index.md keeps its frontmatter (§8.1)
        root_txt = (self.root / "index.md").read_text(encoding="utf-8")
        self.assertTrue(root_txt.startswith("---\n"))
        self.assertIn("okf_version:", root_txt)

        # okf_write into a fresh scope also creates a frontmatter-free subdir index
        self.store.write("agent-a", title="Bar", content="Body.", scope="notes")
        notes_txt = (self.root / "notes" / "index.md").read_text(encoding="utf-8")
        self.assertFalse(notes_txt.startswith("---"))
        self.assertIn(AUTO_START, notes_txt)
        self.assertIn("[Bar](bar.md)", notes_txt)

    def test_audit_flags_subdir_index_with_frontmatter(self) -> None:
        self.store.write("agent-a", title="Doc", content="Body.", scope="references")
        idx = self.root / "references" / "index.md"
        idx.write_text(
            "---\ntype: index\ntitle: references\n---\n\n# references\n\n"
            f"{AUTO_START}\n- [Doc](doc.md)\n{AUTO_END}\n",
            encoding="utf-8",
        )

        report = self.store.audit()
        subdir_issues = [
            i for i in report["frontmatter_issues"] if i["path"] == "references/index.md"
        ]
        self.assertEqual(
            [i["issue"] for i in subdir_issues],
            ["subdirectory_index_has_frontmatter"],
        )
        for issue in subdir_issues:
            self.assertEqual(set(issue), {"path", "issue", "severity", "detail"})
            self.assertEqual(issue["severity"], "warning")
            self.assertTrue(issue["detail"])
        # Bundle-root index.md with frontmatter is allowed
        self.assertTrue((self.root / "index.md").read_text(encoding="utf-8").startswith("---\n"))
        self.assertFalse(any(i["path"] == "index.md" for i in report["frontmatter_issues"]))

    def test_reindex_strips_frontmatter_from_subdir_indexes(self) -> None:
        self.store.write("agent-a", title="Doc", content="Body.", scope="references")
        idx = self.root / "references" / "index.md"
        idx.write_text(
            "---\ntype: index\ntitle: references\n---\n\n# references\n\n"
            "Hand-written intro.\n\n"
            f"{AUTO_START}\n- stale\n{AUTO_END}\n",
            encoding="utf-8",
        )

        preview = self.store.reindex("agent-a", dry_run=True)
        update_action = next(
            a for a in preview["actions"] if a["path"] == "references/index.md"
        )
        self.assertEqual(update_action["status"], "would_update")
        self.assertTrue(
            any("Doc" in line and "doc.md" in line for line in update_action["would_add"])
        )
        self.assertIn("- stale", update_action["would_remove"])
        self.assertTrue(idx.read_text(encoding="utf-8").startswith("---"))

        res = self.store.reindex("agent-a", dry_run=False)
        self.assertIn(
            {"path": "references/index.md", "status": "updated"},
            res["actions"],
        )
        txt = idx.read_text(encoding="utf-8")
        self.assertFalse(txt.startswith("---"))
        self.assertIn("# references", txt)
        self.assertIn("Hand-written intro.", txt)
        self.assertIn(AUTO_START, txt)
        self.assertIn(AUTO_END, txt)
        self.assertIn("[Doc](doc.md)", txt)
        self.assertNotIn("- stale", txt)

        again = self.store.reindex("agent-a", dry_run=False)
        self.assertIn(
            {"path": "references/index.md", "status": "unchanged"},
            again["actions"],
        )

        # Manual subdir index without markers: strip frontmatter, keep prose, no markers added
        manual = self.root / "manual"
        manual.mkdir()
        (manual / "note.md").write_text(
            "---\ntype: note\ntitle: Note\n---\n\nHi.\n", encoding="utf-8"
        )
        mindex = manual / "index.md"
        mindex.write_text(
            "---\ntype: index\ntitle: manual\n---\n\n# Manual Index\n\nKeep me.\n",
            encoding="utf-8",
        )
        res2 = self.store.reindex("agent-a", dry_run=False)
        self.assertIn({"path": "manual/index.md", "status": "updated"}, res2["actions"])
        mtxt = mindex.read_text(encoding="utf-8")
        self.assertFalse(mtxt.startswith("---"))
        self.assertIn("# Manual Index", mtxt)
        self.assertIn("Keep me.", mtxt)
        self.assertNotIn(AUTO_START, mtxt)

    def test_reindex_preserves_bundle_root_index_frontmatter(self) -> None:
        self.store.write("agent-a", title="Doc", content="Body.", scope="global")
        root_idx = self.root / "index.md"
        before = root_idx.read_text(encoding="utf-8")
        self.assertTrue(before.startswith("---\n"))
        self.assertIn("okf_version:", before)

        self.store.reindex("agent-a", dry_run=False)
        after = root_idx.read_text(encoding="utf-8")
        self.assertTrue(after.startswith("---\n"))
        self.assertIn("okf_version:", after)
        self.assertIn("title: test", after)

    def test_write_update_move_delete_report_index_updated_for_auto_index(self) -> None:
        created = self.store.write(
            "agent-a", title="Auto Indexed", content="Body.", scope="auto"
        )
        self.assertTrue(created["index_updated"])
        self.assertIsNone(created["index_warning"])

        updated = self.store.update(
            "agent-a", rel_path="auto/auto-indexed.md", title="Auto Indexed 2"
        )
        self.assertTrue(updated["index_updated"])
        self.assertIsNone(updated["index_warning"])

        moved = self.store.move(
            "agent-a", from_path="auto/auto-indexed.md", to_path="auto/renamed.md"
        )
        self.assertTrue(moved["index_updated"])
        self.assertIsNone(moved["index_warning"])

        archived = self.store.delete("agent-a", rel_path="auto/renamed.md", mode="archive")
        self.assertTrue(archived["index_updated"])
        self.assertIsNone(archived["index_warning"])

    def test_manual_index_reports_warning_and_index_updated_false(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        manual_idx = self.root / "index.md"
        manual_text = "# Hand-Written Index\n\n- Old manual list\n"
        manual_idx.write_text(manual_text, encoding="utf-8")

        created = self.store.write("agent-a", title="Manual Doc", content="Body.")
        self.assertFalse(created["index_updated"])
        self.assertIsNotNone(created["index_warning"])
        self.assertIn("manual index.md", created["index_warning"])
        self.assertIn("okf_reindex(add_markers=true)", created["index_warning"])
        self.assertEqual(manual_idx.read_text(encoding="utf-8"), manual_text)

        moved = self.store.move(
            "agent-a", from_path="manual-doc.md", to_path="renamed-doc.md"
        )
        self.assertFalse(moved["index_updated"])
        self.assertIn("manual index.md", moved["index_warning"])

        archived = self.store.delete("agent-a", rel_path="renamed-doc.md", mode="archive")
        self.assertFalse(archived["index_updated"])
        self.assertIn("manual index.md", archived["index_warning"])
        self.assertEqual(manual_idx.read_text(encoding="utf-8"), manual_text)

    def test_unindexed_documents_reported_by_browse_and_audit(self) -> None:
        self.store.write("agent-a", title="Listed Doc", content="Listed.", scope="docs")
        # A document placed on disk without updating docs/index.md
        (self.root / "docs" / "loose-doc.md").write_text(
            "---\ntype: note\ntitle: Loose Doc\n---\n\nLoose.\n", encoding="utf-8"
        )

        scope_browse = self.store.browse("docs")
        self.assertIn("docs/loose-doc.md", scope_browse["unindexed_documents"])
        self.assertNotIn("docs/listed-doc.md", scope_browse["unindexed_documents"])
        root_browse = self.store.browse("")
        self.assertEqual(root_browse["unindexed_documents"], [])

        report = self.store.audit()
        self.assertIn("docs/loose-doc.md", report["unindexed_documents"])
        self.assertNotIn("docs/listed-doc.md", report["unindexed_documents"])
        self.assertIn("docs/index.md", report["index_stale"])

    def test_audit_reports_index_missing_markers_and_stale(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        manual_idx = self.root / "index.md"
        manual_idx.write_text(
            "# Hand-Written Index\n\nEverything is here.\n", encoding="utf-8"
        )
        (self.root / "alpha.md").write_text(
            "---\ntype: note\ntitle: Alpha\n---\n\nAlpha.\n", encoding="utf-8"
        )

        report = self.store.audit()
        self.assertIn("index.md", report["index_missing_markers"])
        self.assertIn("alpha.md", report["unindexed_documents"])
        self.assertNotIn("index.md", report["index_stale"])

        self.store.reindex("agent-a", dry_run=False, add_markers=True)
        report2 = self.store.audit()
        self.assertNotIn("index.md", report2["index_missing_markers"])
        self.assertEqual(report2["index_stale"], [])
        self.assertEqual(report2["unindexed_documents"], [])

        # Break the auto block (drop the end marker) -> reported, not silent
        txt = manual_idx.read_text(encoding="utf-8")
        manual_idx.write_text(txt.replace(AUTO_END, ""), encoding="utf-8")
        report3 = self.store.audit()
        self.assertIn("index.md", report3["index_missing_markers"])

    def test_reindex_dry_run_lists_entries_to_add_and_remove(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "index.md").write_text(
            "# Hand-Written Index\n\nManual prose.\n", encoding="utf-8"
        )
        (self.root / "alpha.md").write_text(
            "---\ntype: note\ntitle: Alpha\n---\n\nAlpha.\n", encoding="utf-8"
        )

        # Manual index + add_markers: preview lists the entries it would add
        preview = self.store.reindex("agent-a", dry_run=True, add_markers=True)
        root_action = next(a for a in preview["actions"] if a["path"] == "index.md")
        self.assertEqual(root_action["status"], "would_append_markers")
        self.assertTrue(
            any("Alpha" in line and "alpha.md" in line for line in root_action["would_add"])
        )
        self.assertEqual(root_action["would_remove"], [])

        # Without add_markers the manual index is skipped and no diff is promised
        skipped = self.store.reindex("agent-a", dry_run=True, add_markers=False)
        skipped_action = next(a for a in skipped["actions"] if a["path"] == "index.md")
        self.assertEqual(skipped_action["status"], "would_skip_manual_index")
        self.assertNotIn("would_add", skipped_action)

        # Auto-index scope: dry run lists both added and removed rows
        self.store.reindex("agent-a", dry_run=False, add_markers=True)
        self.store.write("agent-a", title="Beta", content="Beta.", scope="auto")
        self.store.write("agent-a", title="Gamma", content="Gamma.", scope="auto")
        (self.root / "auto" / "delta.md").write_text(
            "---\ntype: note\ntitle: Delta\n---\n\nDelta.\n", encoding="utf-8"
        )
        (self.root / "auto" / "gamma.md").unlink()

        preview2 = self.store.reindex("agent-a", dry_run=True)
        auto_action = next(a for a in preview2["actions"] if a["path"] == "auto/index.md")
        self.assertEqual(auto_action["status"], "would_update")
        self.assertTrue(
            any("Delta" in line and "delta.md" in line for line in auto_action["would_add"])
        )
        self.assertTrue(
            any("Gamma" in line and "gamma.md" in line for line in auto_action["would_remove"])
        )
        # Nothing was written during the dry run
        auto_index = (self.root / "auto" / "index.md").read_text(encoding="utf-8")
        self.assertNotIn("delta.md", auto_index)
        self.assertIn("gamma.md", auto_index)

        # Missing scope index: would_create lists the entries it would add
        loose_dir = self.root / "loose"
        loose_dir.mkdir()
        (loose_dir / "epsilon.md").write_text(
            "---\ntype: note\ntitle: Epsilon\n---\n\nEpsilon.\n", encoding="utf-8"
        )
        preview3 = self.store.reindex("agent-a", dry_run=True)
        create_action = next(a for a in preview3["actions"] if a["path"] == "loose/index.md")
        self.assertEqual(create_action["status"], "would_create")
        self.assertTrue(any("Epsilon" in line for line in create_action["would_add"]))

    def test_security_and_windows_guards(self) -> None:
        with self.assertRaises(OKFSecurityError):
            normalize_rel_path("../secret.md")
        with self.assertRaises(OKFSecurityError):
            normalize_rel_path("C:/Windows/System32/cmd.exe")
        with self.assertRaises(OKFSecurityError):
            normalize_rel_path(".obsidian/app.json")
        with self.assertRaises(OKFSecurityError):
            normalize_rel_path("docs/CON.md")
        self.assertEqual(slugify("nul"), "nul-note")

        with self.assertRaises(OKFSecurityError):
            self.store.write("agent-a", title="Bad", content="x", scope="_archive")
        with self.assertRaises(OKFSecurityError):
            self.store.delete("agent-a", rel_path="index.md")
        with self.assertRaises(OKFSecurityError):
            self.store.delete("agent-a", rel_path="log.md")

    def test_audit_reports_missing_timestamps_and_non_canonical_type(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        # Hand-written document with no frontmatter at all
        (self.root / "welcome.md").write_text(
            "# Tervetuloa\n\nHand-written body.\n", encoding="utf-8"
        )
        # Hand-written frontmatter without timestamps and with a capitalized type
        (self.root / "generated.md").write_text(
            "---\ntitle: Generated\ntype: Reference\n---\n\nGenerated body.\n",
            encoding="utf-8",
        )
        # Frontmatter with only created_at -> only updated_at is missing
        (self.root / "created-only.md").write_text(
            "---\ntitle: Created Only\ntype: note\n"
            "created_at: '2024-01-02T03:04:05Z'\n---\n\nCreated only body.\n",
            encoding="utf-8",
        )
        # Document written through the MCP path: timestamps + canonical type
        self.store.write("agent-a", title="MCP Note", content="Written via MCP.", scope="mcp")

        report = self.store.audit()

        # Every frontmatter_issues entry has the uniform {path, issue, severity, detail} shape
        for issue in report["frontmatter_issues"]:
            self.assertEqual(set(issue), {"path", "issue", "severity", "detail"})
            self.assertIn(issue["severity"], {"warning", "error"})
            self.assertTrue(issue["detail"])

        welcome = [i for i in report["frontmatter_issues"] if i["path"] == "welcome.md"]
        welcome_codes = [i["issue"] for i in welcome]
        self.assertIn("Missing frontmatter field(s): title, type", welcome_codes)
        self.assertIn("missing_created_at", welcome_codes)
        self.assertIn("missing_updated_at", welcome_codes)
        missing_fm = [i for i in welcome if i["issue"].startswith("Missing frontmatter")][0]
        self.assertEqual(missing_fm["severity"], "warning")
        self.assertIn("title, type", missing_fm["detail"])
        for issue in welcome:
            if issue["issue"].startswith("missing_"):
                self.assertEqual(issue["severity"], "warning")
                self.assertTrue(issue["detail"])

        generated = [i for i in report["frontmatter_issues"] if i["path"] == "generated.md"]
        self.assertEqual(
            sorted(i["issue"] for i in generated),
            ["missing_created_at", "missing_updated_at", "non_canonical_doc_type"],
        )
        type_issue = [i for i in generated if i["issue"] == "non_canonical_doc_type"][0]
        self.assertEqual(type_issue["severity"], "warning")
        self.assertIn("'Reference'", type_issue["detail"])
        self.assertIn("'reference'", type_issue["detail"])

        created_only = [i for i in report["frontmatter_issues"] if i["path"] == "created-only.md"]
        self.assertEqual([i["issue"] for i in created_only], ["missing_updated_at"])

        # MCP-written documents stay clean (existing behaviour unchanged)
        self.assertEqual(
            [i for i in report["frontmatter_issues"] if i["path"] == "mcp/mcp-note.md"], []
        )

        # strict_frontmatter=False restores the legacy, timestamp-blind report
        legacy = self.store.audit(strict_frontmatter=False)
        legacy_codes = {
            (i["path"], i["issue"]) for i in legacy["frontmatter_issues"]
        }
        self.assertEqual(
            legacy_codes, {("welcome.md", "Missing frontmatter field(s): title, type")}
        )
        # Legacy mode drops timestamp warnings but keeps the uniform entry shape
        for issue in legacy["frontmatter_issues"]:
            self.assertEqual(set(issue), {"path", "issue", "severity", "detail"})
            self.assertEqual(issue["severity"], "warning")
            self.assertTrue(issue["detail"])
        # Other report sections keep their existing shape (new additive keys below)
        self.assertEqual(
            sorted(legacy.keys()),
            [
                "broken_links",
                "bundle",
                "document_count",
                "duplicate_titles",
                "empty_dirs",
                "frontmatter_issues",
                "index_missing_markers",
                "index_stale",
                "log_integrity",
                "orphans",
                "stale_documents",
                "stale_links_to_archive",
                "unindexed_documents",
                "unlogged_audit_skipped",
                "unlogged_audit_skipped_reason",
                "unlogged_baseline_written",
                "unlogged_changes",
            ],
        )

    def test_search_updated_at_falls_back_to_mtime(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        legacy = self.root / "welcome.md"
        legacy.write_text("# Tervetuloa\n\nKumiankka legacy body.\n", encoding="utf-8")
        os.utime(legacy, (1700000000, 1700000000))  # 2023-11-14T22:13:20Z
        (self.root / "created-only.md").write_text(
            "---\ntitle: Created Only\ntype: note\n"
            "created_at: '2024-01-02T03:04:05Z'\n---\n\nKumiankka created only.\n",
            encoding="utf-8",
        )
        self.store.write("agent-a", title="MCP Note", content="Kumiankka via MCP.", scope="mcp")

        hits = {h["path"]: h for h in self.store.search("kumiankka")}
        self.assertEqual(set(hits), {"welcome.md", "created-only.md", "mcp/mcp-note.md"})

        # Legacy doc without timestamps: falls back to file mtime, never ""
        self.assertEqual(hits["welcome.md"]["updated_at"], "2023-11-14T22:13:20Z")
        self.assertEqual(hits["welcome.md"]["updated_at_source"], "mtime")

        # created_at used as fallback from frontmatter
        self.assertEqual(hits["created-only.md"]["updated_at"], "2024-01-02T03:04:05Z")
        self.assertEqual(hits["created-only.md"]["updated_at_source"], "frontmatter")

        # MCP-written doc: unchanged frontmatter value
        fm_mcp = self.store.read("mcp/mcp-note.md")["frontmatter"]
        self.assertEqual(hits["mcp/mcp-note.md"]["updated_at"], fm_mcp["updated_at"])
        self.assertEqual(hits["mcp/mcp-note.md"]["updated_at_source"], "frontmatter")

        # Every hit has a non-empty timestamp and recency sorting is deterministic
        all_hits = self.store.search("")
        self.assertEqual(len(all_hits), 3)
        for hit in all_hits:
            self.assertNotEqual(hit["updated_at"], "")
            self.assertRegex(hit["updated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        # Newest (mtime fallback vs frontmatter) first; tie on score
        self.assertEqual(
            [h["path"] for h in all_hits],
            ["mcp/mcp-note.md", "created-only.md", "welcome.md"],
        )

    def test_archive_backfills_timestamps_for_legacy_documents(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        legacy = self.root / "legacy.md"
        legacy.write_text("# Legacy\n\nOld hand-written doc.\n", encoding="utf-8")
        os.utime(legacy, (1700000000, 1700000000))
        archive_ts = "2026-12-26T11:27:26Z"

        with mock.patch("okf_store._utc_now_iso", return_value=archive_ts):
            res = self.store.delete("agent-a", rel_path="legacy.md", mode="archive", reason="cleanup")
        self.assertEqual(res["archived_to"], "_archive/legacy.md")
        archived_fm = parse_document(
            (self.root / "_archive/legacy.md").read_text(encoding="utf-8")
        ).frontmatter
        self.assertEqual(archived_fm["status"], "archived")
        self.assertEqual(archived_fm["archived_at"], archive_ts)
        # #12: missing created_at is backfilled from the file's mtime
        self.assertEqual(archived_fm["created_at"], "2023-11-14T22:13:20Z")
        # #9 wins in archive: updated_at is the archive moment (== archived_at)
        self.assertEqual(archived_fm["updated_at"], archive_ts)

        hits = self.store.search("Old hand-written", include_archived=True)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["updated_at"], archive_ts)

        # Archiving an MCP-written document keeps created_at and bumps updated_at (#9)
        write_ts = "2026-01-01T10:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=write_ts):
            self.store.write("agent-a", title="MCP Archive", content="Archived via MCP.", scope="mcp")
        before = self.store.read("mcp/mcp-archive.md")["frontmatter"]
        with mock.patch("okf_store._utc_now_iso", return_value=archive_ts):
            self.store.delete("agent-a", rel_path="mcp/mcp-archive.md", mode="archive")
        after = parse_document(
            (self.root / "_archive/mcp/mcp-archive.md").read_text(encoding="utf-8")
        ).frontmatter
        self.assertEqual(after["created_at"], before["created_at"])
        self.assertEqual(after["created_at"], write_ts)
        self.assertEqual(after["updated_at"], archive_ts)

    def test_update_backfills_created_at_from_mtime(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        legacy = self.root / "raw.md"
        legacy.write_text("# Raaka dokumentti\n\nBody.\n", encoding="utf-8")
        os.utime(legacy, (1700000000, 1700000000))

        self.store.update("agent-a", rel_path="raw.md", content="Lisäys.", mode="append")
        fm = self.store.read("raw.md")["frontmatter"]
        self.assertEqual(fm["created_at"], "2023-11-14T22:13:20Z")
        self.assertRegex(fm["updated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertNotEqual(fm["updated_at"], fm["created_at"])

    # --- Optimistic concurrency (issue #10) ---

    def _tree_snapshot(self) -> dict:
        """Byte snapshot of every file in the bundle (documents, indexes, log)."""
        return {
            p.relative_to(self.root).as_posix(): p.read_bytes()
            for p in sorted(self.root.rglob("*"))
            if p.is_file()
        }

    def test_read_exposes_etag_and_updated_at_version_handle(self) -> None:
        res = self.store.write(
            "agent-a", title="Version Handle", content="First body.", scope="oc", links=[]
        )
        self.assertRegex(res["etag"], r"^sha256:[0-9a-f]{16}$")
        self.assertRegex(res["updated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

        path = "oc/version-handle.md"
        raw = (self.root / path).read_text(encoding="utf-8")
        doc = self.store.read(path)
        # New version fields are present and derived from the stored bytes...
        self.assertEqual(doc["etag"], document_etag(raw))
        self.assertEqual(doc["etag"], res["etag"])
        self.assertEqual(doc["updated_at"], doc["frontmatter"]["updated_at"])
        self.assertEqual(doc["updated_at"], res["updated_at"])
        # ...while every historical field is unchanged.
        self.assertEqual(doc["bundle"], "test")
        self.assertEqual(doc["path"], path)
        self.assertEqual(doc["title"], "Version Handle")
        self.assertEqual(doc["frontmatter"]["title"], "Version Handle")
        self.assertIsNone(doc["frontmatter_error"])
        self.assertIn("First body.", doc["body"])
        self.assertEqual(doc["links"], [])
        # Stable as long as the file is untouched.
        self.assertEqual(self.store.read(path)["etag"], doc["etag"])

        # Legacy documents without timestamps still report an updated_at (mtime).
        legacy_path = self.root / "legacy-version.md"
        legacy_path.write_text("# Legacy\n\nNo timestamps.\n", encoding="utf-8")
        os.utime(legacy_path, (1700000000, 1700000000))
        legacy = self.store.read("legacy-version.md")
        self.assertEqual(legacy["updated_at"], "2023-11-14T22:13:20Z")
        self.assertRegex(legacy["etag"], r"^sha256:[0-9a-f]{16}$")

    # --- Batch reads (issue #35) ---

    def test_read_many_batch_matches_individual_reads_and_reports_errors(self) -> None:
        self.store.write("agent-a", title="Alpha Doc", content="Alpha body.", scope="notes", slug="alpha")
        self.store.write("agent-a", title="Beta Doc", content="Beta body.", scope="notes", slug="beta")
        log_before = (self.root / "log.md").read_text(encoding="utf-8")
        index_before = (self.root / "index.md").read_text(encoding="utf-8")

        paths = [
            "notes/beta.md",
            "notes/missing.md",
            "notes/alpha.md",
            "../../escape.md",
            "notes/alpha.md",  # duplicate: read once
        ]
        result = self.store.read_many(paths)

        self.assertEqual(result["bundle"], "test")
        self.assertEqual(result["count"], 2)
        self.assertEqual([item["path"] for item in result["items"]], ["notes/beta.md", "notes/alpha.md"])
        # Same payload shape and values as individual okf_read calls.
        self.assertEqual(result["items"][0], self.store.read("notes/beta.md"))
        self.assertEqual(result["items"][1], self.store.read("notes/alpha.md"))
        self.assertFalse(result["truncated"])
        self.assertEqual(result["limits"], {"max_paths": 50, "max_bytes": 1024 * 1024})
        self.assertEqual(
            [(err["path"], err["code"]) for err in result["errors"]],
            [("notes/missing.md", "not_found"), ("../../escape.md", "access_denied")],
        )
        for err in result["errors"]:
            self.assertTrue(err["message"])

        # Read-only and side-effect free: log.md and index.md untouched.
        self.assertEqual((self.root / "log.md").read_text(encoding="utf-8"), log_before)
        self.assertEqual((self.root / "index.md").read_text(encoding="utf-8"), index_before)
        # Empty request is valid and empty.
        empty = self.store.read_many([])
        self.assertEqual(empty["count"], 0)
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["errors"], [])
        self.assertFalse(empty["truncated"])

    def test_read_many_caps_paths_bytes_and_is_deterministic(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        for i in range(55):
            (self.root / f"doc-{i:02d}.md").write_text(
                f"---\ntype: note\ntitle: Doc {i:02d}\ndescription: d\n---\n\nBody {i:02d}.\n",
                encoding="utf-8",
            )
        paths = [f"doc-{i:02d}.md" for i in range(55)]

        capped = self.store.read_many(paths)
        self.assertTrue(capped["truncated"])
        self.assertEqual(capped["count"], 50)
        self.assertEqual([item["path"] for item in capped["items"]], paths[:50])
        self.assertEqual([err["path"] for err in capped["errors"]], paths[50:])
        self.assertTrue(all(err["code"] == "limit_exceeded" for err in capped["errors"]))
        # Deterministic: the same request yields the identical subset.
        self.assertEqual(capped, self.store.read_many(paths))

        # Byte cap: whole items only, deterministic, skipped items reported.
        one = self.store.read_many(["doc-00.md"])
        item_bytes = len(json.dumps(one["items"][0], ensure_ascii=False).encode("utf-8"))
        budget = item_bytes * 2 + 10
        byte_capped = self.store.read_many(paths[:4], max_bytes=budget)
        self.assertTrue(byte_capped["truncated"])
        self.assertEqual(byte_capped["count"], 2)
        self.assertEqual([item["path"] for item in byte_capped["items"]], ["doc-00.md", "doc-01.md"])
        self.assertEqual([err["code"] for err in byte_capped["errors"]], ["truncated", "truncated"])
        self.assertEqual(byte_capped["limits"]["max_bytes"], budget)
        self.assertEqual(byte_capped, self.store.read_many(paths[:4], max_bytes=budget))

        # max_bytes and max_paths are clamped to their hard caps.
        clamped = self.store.read_many(["doc-00.md"], max_paths=999, max_bytes=10**9)
        self.assertEqual(clamped["limits"], {"max_paths": 50, "max_bytes": 1024 * 1024})
        self.assertEqual(clamped["count"], 1)
        self.assertFalse(clamped["truncated"])

    def test_browse_include_body_and_default_response_unchanged(self) -> None:
        self.store.write("agent-a", title="Root One", content="First body.", slug="root-one")
        self.store.write("agent-a", title="Root Two", content="Second body.", slug="root-two")
        self.store.write("agent-a", title="Nested", content="Nested body.", scope="sub", slug="nested")

        default_view = self.store.browse("")
        self.assertEqual(default_view, self.store.browse("", include_body=False))
        self.assertEqual(
            set(default_view.keys()),
            {
                "bundle",
                "scope",
                "exists",
                "has_index",
                "index",
                "folders",
                "documents",
                "unindexed_documents",
            },
        )
        self.assertEqual([doc["path"] for doc in default_view["documents"]], ["root-one.md", "root-two.md"])
        for doc in default_view["documents"]:
            self.assertEqual(set(doc.keys()), {"path", "type", "title", "description"})

        with_bodies = self.store.browse("", include_body=True)
        self.assertFalse(with_bodies["truncated"])
        self.assertEqual(
            {k: v for k, v in with_bodies.items() if k not in ("documents", "truncated")},
            {k: v for k, v in default_view.items() if k != "documents"},
        )
        docs = {doc["path"]: doc for doc in with_bodies["documents"]}
        for rel in ("root-one.md", "root-two.md"):
            full = self.store.read(rel)
            self.assertEqual(docs[rel]["body"], full["body"])
            self.assertEqual(docs[rel]["etag"], full["etag"])
            self.assertEqual(docs[rel]["title"], full["title"])
            self.assertEqual(docs[rel]["type"], full["frontmatter"]["type"])
            self.assertEqual(docs[rel]["description"], str(full["frontmatter"].get("description", "")))

        # Byte cap: metadata and etag stay, body becomes null, truncated is set.
        tiny = self.store.browse("", include_body=True, max_bytes=1)
        self.assertTrue(tiny["truncated"])
        self.assertEqual([doc["path"] for doc in tiny["documents"]], ["root-one.md", "root-two.md"])
        self.assertTrue(all(doc["body"] is None for doc in tiny["documents"]))
        self.assertTrue(all(doc["etag"] for doc in tiny["documents"]))
        self.assertEqual(tiny, self.store.browse("", include_body=True, max_bytes=1))
        # A subdirectory scope works the same way.
        scope_view = self.store.browse("sub", include_body=True)
        self.assertEqual(len(scope_view["documents"]), 1)
        self.assertIn("Nested body.", scope_view["documents"][0]["body"])

    def test_update_honours_expected_etag_and_updated_at(self) -> None:
        self.store.write("agent-a", title="Concurrent Update", content="Body v1.", scope="oc")
        path = "oc/concurrent-update.md"
        v1 = self.store.read(path)

        # Matching etag succeeds and returns the new version handle.
        upd = self.store.update(
            "agent-a", rel_path=path, content="Body v2.", expected_etag=v1["etag"]
        )
        v2 = self.store.read(path)
        self.assertEqual(upd["etag"], v2["etag"])
        self.assertNotEqual(upd["etag"], v1["etag"])
        self.assertEqual(upd["updated_at"], v2["updated_at"])
        self.assertIn("Body v2.", v2["body"])

        # Stale etag: rejected, and no file/index/log is touched at all.
        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError) as ctx:
            self.store.update(
                "agent-a", rel_path=path, content="Stale write.", expected_etag=v1["etag"]
            )
        self.assertIn("Stale version", str(ctx.exception))
        self.assertIn(v1["etag"], str(ctx.exception))
        self.assertEqual(self._tree_snapshot(), before)
        self.assertNotIn("Stale write.", self.store.read(path)["body"])

        # Matching expected_updated_at succeeds; a stale timestamp is rejected.
        with mock.patch("okf_store._utc_now_iso", return_value="2030-01-01T00:00:00Z"):
            self.store.update(
                "agent-a", rel_path=path, content="Body v3.", expected_updated_at=v2["updated_at"]
            )
        v3 = self.store.read(path)
        self.assertEqual(v3["updated_at"], "2030-01-01T00:00:00Z")

        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.update(
                "agent-a", rel_path=path, content="Stale ts write.", expected_updated_at=v2["updated_at"]
            )
        self.assertEqual(self._tree_snapshot(), before)

        # Both given: both must match (correct etag + stale timestamp -> rejected).
        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.update(
                "agent-a",
                rel_path=path,
                content="Partially stale.",
                expected_etag=v3["etag"],
                expected_updated_at=v2["updated_at"],
            )
        self.assertEqual(self._tree_snapshot(), before)

        # Omitted (or blank) preconditions keep the old last-write-wins behaviour.
        self.store.update("agent-a", rel_path=path, content="Blind write.", expected_etag="   ")
        self.assertIn("Blind write.", self.store.read(path)["body"])
        self.store.update("agent-a", rel_path=path, content="Blind write 2.")
        self.assertIn("Blind write 2.", self.store.read(path)["body"])
        self.store.update(
            "agent-a", rel_path=path, content="Blind write 3.", expected_updated_at=None
        )
        self.assertIn("Blind write 3.", self.store.read(path)["body"])

    def test_etag_detects_same_second_update_that_updated_at_misses(self) -> None:
        ts = "2031-05-05T12:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=ts):
            self.store.write("agent-a", title="Same Second", content="One.", scope="oc")
            path = "oc/same-second.md"
            v1 = self.store.read(path)
            self.store.update("agent-a", rel_path=path, content="Two.")
        v2 = self.store.read(path)
        # updated_at has 1-second resolution, the content hash does not.
        self.assertEqual(v1["updated_at"], v2["updated_at"])
        self.assertNotEqual(v1["etag"], v2["etag"])

        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.update("agent-a", rel_path=path, content="Three.", expected_etag=v1["etag"])
        self.assertEqual(self._tree_snapshot(), before)
        self.assertIn("Two.", self.store.read(path)["body"])

    def test_delete_honours_expected_version(self) -> None:
        self.store.write("agent-a", title="Delete Guard", content="Body.", scope="oc")
        path = "oc/delete-guard.md"
        v1 = self.store.read(path)
        # Another agent updates the document behind our back.
        self.store.update("agent-a", rel_path=path, content="Body v2.")

        # Stale etag / stale timestamp: rejected, nothing archived or deleted.
        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.delete("agent-a", rel_path=path, mode="archive", expected_etag=v1["etag"])
        self.assertEqual(self._tree_snapshot(), before)
        with self.assertRaises(OKFStaleVersionError):
            self.store.delete(
                "agent-a", rel_path=path, mode="delete", expected_updated_at="1999-01-01T00:00:00Z"
            )
        self.assertEqual(self._tree_snapshot(), before)
        self.assertTrue((self.root / path).is_file())

        # Matching version archives successfully; no version param works as before.
        v2 = self.store.read(path)
        archived = self.store.delete(
            "agent-a", rel_path=path, mode="archive", expected_etag=v2["etag"]
        )
        self.assertEqual(archived["archived_to"], "_archive/oc/delete-guard.md")
        self.assertFalse((self.root / path).exists())

        # Hard delete: stale rejected, matching etag succeeds.
        self.store.write("agent-a", title="Hard Delete Guard", content="Body.", scope="oc")
        p2 = "oc/hard-delete-guard.md"
        v = self.store.read(p2)
        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.delete(
                "agent-a", rel_path=p2, mode="delete", expected_etag="sha256:deadbeefdeadbeef"
            )
        self.assertEqual(self._tree_snapshot(), before)
        self.store.delete("agent-a", rel_path=p2, mode="delete", expected_etag=v["etag"])
        self.assertFalse((self.root / p2).exists())

        # Legacy callers without any precondition still delete (old behaviour).
        self.store.write("agent-a", title="Unguarded Delete", content="Body.", scope="oc")
        p3 = "oc/unguarded-delete.md"
        res = self.store.delete("agent-a", rel_path=p3, mode="delete")
        self.assertEqual(res["path"], p3)
        self.assertFalse((self.root / p3).exists())

    def test_move_honours_expected_version(self) -> None:
        self.store.write("agent-a", title="Move Guard", content="Body.", scope="oc")
        path = "oc/move-guard.md"
        v1 = self.store.read(path)
        self.store.update("agent-a", rel_path=path, content="Changed by someone else.")
        v2 = self.store.read(path)
        self.assertNotEqual(v1["etag"], v2["etag"])

        before = self._tree_snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.move(
                "agent-a", from_path=path, to_path="oc/moved.md", expected_etag=v1["etag"]
            )
        self.assertEqual(self._tree_snapshot(), before)
        with self.assertRaises(OKFStaleVersionError):
            self.store.move(
                "agent-a",
                from_path=path,
                to_path="oc/moved.md",
                expected_updated_at="1999-01-01T00:00:00Z",
            )
        self.assertEqual(self._tree_snapshot(), before)
        self.assertTrue((self.root / path).is_file())
        self.assertFalse((self.root / "oc/moved.md").exists())

        moved = self.store.move(
            "agent-a",
            from_path=path,
            to_path="oc/moved.md",
            expected_etag=v2["etag"],
            expected_updated_at=v2["updated_at"],
        )
        self.assertEqual(moved["to_path"], "oc/moved.md")
        self.assertFalse((self.root / path).exists())
        after = self.store.read("oc/moved.md")
        self.assertEqual(moved["etag"], after["etag"])
        self.assertEqual(moved["updated_at"], after["updated_at"])

        # Move without any precondition keeps working (old behaviour).
        unguarded = self.store.move(
            "agent-a", from_path="oc/moved.md", to_path="oc/moved-again.md"
        )
        self.assertEqual(unguarded["to_path"], "oc/moved-again.md")
        self.assertTrue((self.root / "oc/moved-again.md").is_file())

    def test_search_finnish_inflection_prefix_match(self) -> None:
        res = self.store.write(
            "agent-a",
            title="Welcome to OKF Memory",
            content=("Täyte " * 30) + "Työkalut: `okf_bundles`, `okf_browse`, `okf_search`.",
            doc_type="reference",
            tags=["opas"],
            description="Pikaopas",
        )
        self.assertEqual(res["path"], "welcome-to-okf-memory.md")

        exact = self.store.search("työkalu")
        inflected = self.store.search("työkaluja")
        self.assertEqual(len(exact), 1)
        self.assertEqual(len(inflected), 1)
        self.assertEqual(exact[0]["path"], inflected[0]["path"])
        self.assertEqual(exact[0]["match"], "exact")
        self.assertEqual(inflected[0]["match"], "fuzzy")
        # Exact body-only hit keeps the original weight (2); the prefix-stem hit is lower (1).
        self.assertEqual(exact[0]["score"], 2)
        self.assertEqual(inflected[0]["score"], 1)
        self.assertGreater(exact[0]["score"], inflected[0]["score"])
        # The fuzzy snippet is anchored on the shared stem, not on the start of the body.
        self.assertIn("Työkalut", inflected[0]["snippet"])
        self.assertNotIn("Welcome", inflected[0]["snippet"])
        # fuzzy=False restores the original exact-substring-only matching.
        self.assertEqual(self.store.search("työkaluja", fuzzy=False), [])
        self.assertEqual(len(self.store.search("työkalu", fuzzy=False)), 1)

    def test_search_exact_ranks_above_fuzzy_for_same_query(self) -> None:
        # Title-only prefix hit: score 4 (title) + 1 (body heading) = 5, match "fuzzy"
        self.store.write("agent-a", title="Työkalut", content="Lista.", slug="fuzzy-title")
        # Literal inflected form in the body: score 2, match "exact"
        self.store.write(
            "agent-a",
            title="Muistilista",
            content="Näitä työkaluja tarvitaan päivittäin.",
            slug="exact-body",
        )
        hits = self.store.search("työkaluja")
        self.assertEqual([h["path"] for h in hits], ["exact-body.md", "fuzzy-title.md"])
        self.assertEqual(hits[0]["match"], "exact")
        self.assertEqual(hits[1]["match"], "fuzzy")
        self.assertEqual(hits[0]["score"], 2)
        self.assertEqual(hits[1]["score"], 5)
        # Even though the fuzzy hit has the higher raw score, exact matches rank first.

    def test_search_fuzzy_typo_edit_distance(self) -> None:
        self.store.write(
            "agent-a",
            title="Komennot",
            content="Työkalut: okf_search ja muut.",
            slug="komennot",
        )
        # Edit inside the 6-char stem: not a prefix hit, but edit distance 1.
        hits = self.store.search("työkelut")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["path"], "komennot.md")
        self.assertEqual(hits[0]["match"], "fuzzy")
        self.assertEqual(self.store.search("työkelut", fuzzy=False), [])
        # Tokens of 6 chars or fewer never use edit-distance matching.
        self.assertEqual(self.store.search("työkel"), [])

    def test_search_mixed_exact_and_inflected_tokens(self) -> None:
        self.store.write(
            "agent-a",
            title="Postilaatikko",
            content="Sähköpostin arkistointi toimii automaattisesti.",
            slug="arkisto",
        )
        self.assertEqual(len(self.store.search("arkistointi")), 1)
        self.assertEqual(len(self.store.search("arkistoinnissa")), 1)
        mixed = self.store.search("arkistoinnissa postilaatikko")
        self.assertEqual(len(mixed), 1)
        self.assertEqual(mixed[0]["path"], "arkisto.md")
        self.assertEqual(mixed[0]["match"], "fuzzy")  # one token needed the stem match
        # AND semantics are kept: an unmatched token still drops the document.
        self.assertEqual(self.store.search("arkistoinnissa olematon"), [])

    def test_search_filters_and_exact_results_unchanged(self) -> None:
        self.store.write(
            "agent-a",
            title="OKF Memory perusteet",
            content="okf_search ja okf_read.",
            doc_type="concept",
            tags=["okf"],
            scope="perusteet",
            slug="okf-perusteet",
        )
        self.store.write(
            "agent-a",
            title="OKF auditointi",
            content="okf_audit työkalu.",
            doc_type="howto",
            tags=["okf", "audit"],
            scope="perusteet",
            slug="okf-audit",
        )
        self.store.write(
            "agent-a",
            title="OKF muistiinpano",
            content="okf_search vinkki.",
            doc_type="note",
            tags=["muistio"],
            scope="muut",
            slug="okf-muistiinpano",
        )

        all_hits = self.store.search("okf")
        self.assertEqual(len(all_hits), 3)
        self.assertTrue(all(h["match"] == "exact" for h in all_hits))
        by_path = {h["path"]: h for h in all_hits}
        # Exact weights are unchanged: title 8 + tags 6 + path 3 + body 2.
        self.assertEqual(by_path["perusteet/okf-audit.md"]["score"], 8 + 6 + 3 + 2)
        self.assertEqual(by_path["muut/okf-muistiinpano.md"]["score"], 8 + 3 + 2)

        self.assertEqual(
            [h["path"] for h in self.store.search("okf", doc_type="howto")],
            ["perusteet/okf-audit.md"],
        )
        self.assertEqual(
            {h["path"] for h in self.store.search("okf", tags=["okf"])},
            {"perusteet/okf-perusteet.md", "perusteet/okf-audit.md"},
        )
        self.assertEqual(
            [h["path"] for h in self.store.search("okf", scope="muut")],
            ["muut/okf-muistiinpano.md"],
        )
        # An empty query still lists everything (unchanged behaviour).
        self.assertEqual(len(self.store.search("")), 3)

    def test_search_offset_pagination(self) -> None:
        for i in range(7):
            self.store.write(
                "agent-a",
                title=f"Muistiinpano {i}",
                content=f"Yhteinen aihe: sivutus testi numero {i}.",
                scope="sivut",
                slug=f"note-{i}",
            )

        page1 = self.store.search_page("yhteinen", limit=3)
        self.assertEqual(page1["count"], 3)
        self.assertEqual(page1["total"], 7)
        self.assertEqual(page1["offset"], 0)
        self.assertEqual(page1["limit"], 3)
        self.assertTrue(page1["has_more"])
        self.assertEqual(page1["next_offset"], 3)

        page2 = self.store.search_page("yhteinen", limit=3, offset=page1["next_offset"])
        self.assertEqual(page2["count"], 3)
        self.assertEqual(page2["offset"], 3)
        self.assertTrue(page2["has_more"])
        self.assertEqual(page2["next_offset"], 6)

        page3 = self.store.search_page("yhteinen", limit=3, offset=page2["next_offset"])
        self.assertEqual(page3["count"], 1)
        self.assertFalse(page3["has_more"])
        self.assertIsNone(page3["next_offset"])

        seen = [h["path"] for p in (page1, page2, page3) for h in p["results"]]
        self.assertEqual(len(seen), 7)
        self.assertEqual(len(set(seen)), 7)
        self.assertEqual(seen, [h["path"] for h in self.store.search("yhteinen", limit=50)])

        # offset beyond the end yields an empty page instead of an error
        beyond = self.store.search_page("yhteinen", limit=5, offset=100)
        self.assertEqual(beyond["count"], 0)
        self.assertEqual(beyond["total"], 7)
        self.assertFalse(beyond["has_more"])
        self.assertIsNone(beyond["next_offset"])

        # limit keeps its 1..50 clamp and a negative offset is treated as 0
        clamped = self.store.search_page("yhteinen", limit=999)
        self.assertEqual(clamped["limit"], 50)
        self.assertEqual(clamped["count"], 7)
        self.assertFalse(clamped["has_more"])
        self.assertEqual(self.store.search_page("yhteinen", offset=-5)["offset"], 0)
        self.assertEqual(
            [h["path"] for h in self.store.search("yhteinen", limit=2, offset=6)],
            [seen[6]],
        )

    # --- dry_run previews (#37) ---

    FIXED_NOW = "2026-12-27T12:00:00Z"

    def _snapshot(self) -> dict:
        """Every path under the bundle root -> bytes (None for directories)."""
        snap = {}
        for p in self.root.rglob("*"):
            rel = p.relative_to(self.root).as_posix()
            snap[rel] = p.read_bytes() if p.is_file() else None
        return snap

    def _assert_parity(self, preview: dict, real: dict) -> None:
        """A dry-run preview and the identical real call differ only in ``dry_run``."""
        self.assertIs(preview["dry_run"], True)
        self.assertIs(real["dry_run"], False)
        self.assertEqual(
            {k: v for k, v in preview.items() if k != "dry_run"},
            {k: v for k, v in real.items() if k != "dry_run"},
        )

    def _seed_link_fixture(self) -> None:
        """shared/other.md <- notes/target.md <- notes/caller.md (outgoing + incoming links)."""
        self.store.write(
            "agent-a", title="Other Doc", content="Other.\n", scope="shared", slug="other"
        )
        self.store.write(
            "agent-a",
            title="Target Doc",
            content="Target.\n",
            scope="notes",
            slug="target",
            links=["shared/other.md"],
        )
        self.store.write(
            "agent-a",
            title="Caller Doc",
            content="Caller.\n",
            scope="notes",
            slug="caller",
            links=["notes/target.md"],
        )

    def test_dry_run_write_previews_without_writing_and_matches_real_call(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            before = self._snapshot()
            preview = self.store.write(
                "agent-a",
                title="Draft Idea",
                content="Body.\n",
                scope="drafts",
                description="A previewed note",
                dry_run=True,
            )
            self.assertEqual(self._snapshot(), before)
            self.assertFalse(self.root.exists())  # not even the bundle dir is created
            self.assertEqual(preview["path"], "drafts/draft-idea.md")
            self.assertEqual(preview["action"], "write")
            self.assertEqual(preview["title"], "Draft Idea")
            self.assertEqual(preview["type"], "note")
            self.assertRegex(preview["etag"], r"^sha256:[0-9a-f]{16}$")
            self.assertEqual(preview["updated_at"], self.FIXED_NOW)
            self.assertTrue(preview["index_updated"])
            self.assertIsNone(preview["index_warning"])

            real = self.store.write(
                "agent-a",
                title="Draft Idea",
                content="Body.\n",
                scope="drafts",
                description="A previewed note",
            )
            self._assert_parity(preview, real)

        doc = self.store.read("drafts/draft-idea.md")
        self.assertEqual(doc["etag"], real["etag"])
        self.assertEqual(doc["updated_at"], self.FIXED_NOW)
        self.assertIn(
            "draft-idea.md", (self.root / "drafts" / "index.md").read_text(encoding="utf-8")
        )
        log_entries = self.store.read_log(limit=10)
        self.assertTrue(
            any("[agent-a] WRITE drafts/draft-idea.md" in e for e in log_entries)
        )
        # The newest line is the INDEX entry for the index.md rewrite it logged.
        self.assertIn("[agent-a] INDEX index.md (created)", log_entries[0])

        # Duplicate write without overwrite: same conflict in dry-run, nothing written.
        before = self._snapshot()
        with self.assertRaises(OKFConflictError):
            self.store.write(
                "agent-a", title="Draft Idea", content="Dup", scope="drafts", dry_run=True
            )
        self.assertEqual(self._snapshot(), before)

        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview_ow = self.store.write(
                "agent-a",
                title="Draft Idea",
                content="Replaced.\n",
                scope="drafts",
                overwrite=True,
                dry_run=True,
            )
            self.assertEqual(self._snapshot(), before)
            self.assertEqual(preview_ow["action"], "overwrite")
            self.assertTrue(preview_ow["index_updated"])
            real_ow = self.store.write(
                "agent-a",
                title="Draft Idea",
                content="Replaced.\n",
                scope="drafts",
                overwrite=True,
            )
            self._assert_parity(preview_ow, real_ow)

    def test_dry_run_write_manual_index_warning_and_validation_errors(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        manual_text = "# Hand-Written Index\n\n- Old manual list\n"
        (self.root / "index.md").write_text(manual_text, encoding="utf-8")
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.write("agent-a", title="Manual Doc", content="Body.", dry_run=True)
            self.assertEqual(self._snapshot(), before)
            self.assertFalse(preview["index_updated"])
            self.assertIn("manual index.md", preview["index_warning"])
            real = self.store.write("agent-a", title="Manual Doc", content="Body.")
            self._assert_parity(preview, real)
        self.assertEqual((self.root / "index.md").read_text(encoding="utf-8"), manual_text)

        with self.assertRaises(OKFSecurityError):
            self.store.write("agent-a", title="Bad", content="x", scope="_archive", dry_run=True)
        with self.assertRaises(OKFError):
            self.store.write("agent-a", title="   ", content="x", dry_run=True)
        with self.assertRaises(OKFConflictError):
            self.store.write("agent-a", title="Manual Doc", content="x", dry_run=True)

    def test_dry_run_update_previews_without_writing_and_matches_real_call(self) -> None:
        created = self.store.write(
            "agent-a",
            title="Original",
            content="Original body.\n",
            scope="notes",
            description="Old desc",
        )
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.update(
                "agent-a",
                rel_path="notes/original.md",
                content="New body.\n",
                title="Updated title",
                dry_run=True,
            )
            self.assertEqual(self._snapshot(), before)
            self.assertEqual(preview["path"], "notes/original.md")
            self.assertEqual(preview["title"], "Updated title")
            self.assertEqual(preview["mode"], "replace")
            self.assertEqual(preview["updated_at"], self.FIXED_NOW)
            self.assertNotEqual(preview["etag"], created["etag"])
            self.assertTrue(preview["index_updated"])
            self.assertIsNone(preview["index_warning"])

            real = self.store.update(
                "agent-a",
                rel_path="notes/original.md",
                content="New body.\n",
                title="Updated title",
            )
            self._assert_parity(preview, real)

        doc = self.store.read("notes/original.md")
        self.assertIn("New body.", doc["body"])
        self.assertEqual(doc["etag"], real["etag"])
        self.assertIn(
            "- [Updated title](original.md)",
            (self.root / "notes" / "index.md").read_text(encoding="utf-8"),
        )

        # A body-only update leaves the index row identical: preview predicts index_updated=false.
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            no_index_preview = self.store.update(
                "agent-a", rel_path="notes/original.md", content="Body only.\n", dry_run=True
            )
            self.assertEqual(self._snapshot(), before)
            self.assertFalse(no_index_preview["index_updated"])
            self.assertIsNone(no_index_preview["index_warning"])
            no_index_real = self.store.update(
                "agent-a", rel_path="notes/original.md", content="Body only.\n"
            )
            self._assert_parity(no_index_preview, no_index_real)
        doc = self.store.read("notes/original.md")

        # Optimistic concurrency: stale precondition fails in dry-run too, writes nothing.
        before = self._snapshot()
        with self.assertRaises(OKFStaleVersionError):
            self.store.update(
                "agent-a",
                rel_path="notes/original.md",
                content="Stale.\n",
                expected_etag="sha256:0000000000000000",
                dry_run=True,
            )
        self.assertEqual(self._snapshot(), before)

        ok_preview = self.store.update(
            "agent-a",
            rel_path="notes/original.md",
            content="Appended.\n",
            mode="append",
            expected_etag=doc["etag"],
            expected_updated_at=doc["updated_at"],
            dry_run=True,
        )
        self.assertEqual(self._snapshot(), before)
        self.assertIs(ok_preview["dry_run"], True)
        self.assertEqual(ok_preview["mode"], "append")
        self.assertNotIn("Appended.", self.store.read("notes/original.md")["body"])

        with self.assertRaises(OKFNotFoundError):
            self.store.update("agent-a", rel_path="missing.md", content="x", dry_run=True)
        with self.assertRaises(OKFSecurityError):
            self.store.update("agent-a", rel_path="index.md", content="x", dry_run=True)
        with self.assertRaises(OKFError):
            self.store.update(
                "agent-a", rel_path="notes/original.md", mode="bogus", dry_run=True
            )

    def test_dry_run_update_manual_index_warning(self) -> None:
        notes = self.root / "m"
        notes.mkdir(parents=True, exist_ok=True)
        manual_text = "# Manual\n\n- hand list\n"
        (notes / "index.md").write_text(manual_text, encoding="utf-8")
        (self.root / "index.md").write_text(manual_text, encoding="utf-8")
        (notes / "doc.md").write_text(
            "---\ntype: note\ntitle: Doc\n---\n\nBody.\n", encoding="utf-8"
        )
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.update("agent-a", rel_path="m/doc.md", title="Doc 2", dry_run=True)
            self.assertEqual(self._snapshot(), before)
            self.assertFalse(preview["index_updated"])
            self.assertIn("manual indexes not updated (m/index.md, index.md)", preview["index_warning"])
            real = self.store.update("agent-a", rel_path="m/doc.md", title="Doc 2")
            self._assert_parity(preview, real)
        self.assertEqual((notes / "index.md").read_text(encoding="utf-8"), manual_text)
        self.assertEqual((self.root / "index.md").read_text(encoding="utf-8"), manual_text)

    def test_dry_run_move_previews_link_rewrites_and_matches_real_call(self) -> None:
        self._seed_link_fixture()
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.move(
                "agent-a", from_path="notes/target.md", to_path="moved/sub/renamed.md", dry_run=True
            )
            self.assertEqual(self._snapshot(), before)
            self.assertFalse((self.root / "moved").exists())
            self.assertEqual(preview["from_path"], "notes/target.md")
            self.assertEqual(preview["to_path"], "moved/sub/renamed.md")
            self.assertEqual(preview["outgoing_links_rewritten"], 1)
            self.assertEqual(preview["incoming_files_updated"], ["notes/caller.md"])
            self.assertEqual(preview["pruned_dirs"], [])
            self.assertEqual(preview["updated_at"], self.FIXED_NOW)
            self.assertRegex(preview["etag"], r"^sha256:[0-9a-f]{16}$")
            self.assertTrue(preview["index_updated"])
            self.assertIsNone(preview["index_warning"])

            real = self.store.move(
                "agent-a", from_path="notes/target.md", to_path="moved/sub/renamed.md"
            )
            self._assert_parity(preview, real)

        self.assertTrue((self.root / "moved" / "sub" / "renamed.md").is_file())
        self.assertFalse((self.root / "notes" / "target.md").exists())
        caller = self.store.read("notes/caller.md")
        self.assertTrue(any(l["target"] == "moved/sub/renamed.md" for l in caller["links"]))
        moved_doc = self.store.read("moved/sub/renamed.md")
        self.assertTrue(any(l["target"] == "shared/other.md" for l in moved_doc["links"]))
        self.assertIn(
            "renamed.md",
            (self.root / "moved" / "sub" / "index.md").read_text(encoding="utf-8"),
        )

        with self.assertRaises(OKFNotFoundError):
            self.store.move("agent-a", from_path="missing.md", to_path="x.md", dry_run=True)
        with self.assertRaises(OKFConflictError):
            self.store.move(
                "agent-a",
                from_path="moved/sub/renamed.md",
                to_path="notes/caller.md",
                dry_run=True,
            )
        with self.assertRaises(OKFSecurityError):
            self.store.move("agent-a", from_path="index.md", to_path="x.md", dry_run=True)
        with self.assertRaises(OKFStaleVersionError):
            self.store.move(
                "agent-a",
                from_path="moved/sub/renamed.md",
                to_path="other.md",
                expected_etag="sha256:0000000000000000",
                dry_run=True,
            )
        self.assertTrue((self.root / "moved" / "sub" / "renamed.md").is_file())

    def test_dry_run_move_predicts_pruned_dirs_and_new_folder_indexes(self) -> None:
        self.store.write("agent-a", title="Solo Doc", content="Solo.\n", scope="solo/deep")
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.move(
                "agent-a", from_path="solo/deep/solo-doc.md", to_path="kept.md", dry_run=True
            )
            self.assertEqual(self._snapshot(), before)
            self.assertEqual(preview["pruned_dirs"], ["solo/deep", "solo"])
            self.assertTrue(preview["index_updated"])
            self.assertIsNone(preview["index_warning"])
            real = self.store.move("agent-a", from_path="solo/deep/solo-doc.md", to_path="kept.md")
            self._assert_parity(preview, real)
        self.assertFalse((self.root / "solo").exists())
        self.assertTrue((self.root / "kept.md").is_file())

    def test_dry_run_delete_reports_incoming_links_without_touching_disk(self) -> None:
        self._seed_link_fixture()
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.delete(
                "agent-a", rel_path="notes/target.md", mode="archive", reason="obsolete", dry_run=True
            )
            self.assertEqual(self._snapshot(), before)
            self.assertFalse((self.root / "_archive").exists())
            self.assertEqual(preview["mode"], "archive")
            self.assertEqual(preview["archived_to"], "_archive/notes/target.md")
            self.assertTrue(preview["rewrite_incoming"])
            self.assertEqual(preview["incoming_rewrite_target"], "_archive/notes/target.md")
            self.assertIsNone(preview["links_redirected_to"])
            self.assertEqual(preview["incoming_links"], ["notes/caller.md"])
            self.assertEqual(preview["incoming_files_updated"], ["notes/caller.md"])
            self.assertEqual(preview["pruned_dirs"], [])
            self.assertTrue(preview["index_updated"])
            self.assertIsNone(preview["index_warning"])

            real = self.store.delete(
                "agent-a", rel_path="notes/target.md", mode="archive", reason="obsolete"
            )
            self._assert_parity(preview, real)

        self.assertFalse((self.root / "notes" / "target.md").exists())
        self.assertTrue((self.root / "_archive" / "notes" / "target.md").is_file())
        caller = self.store.read("notes/caller.md")
        self.assertTrue(any(l["target"] == "_archive/notes/target.md" for l in caller["links"]))

    def test_dry_run_delete_rewrite_incoming_false_and_replace_links_with(self) -> None:
        self._seed_link_fixture()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            before = self._snapshot()
            preview = self.store.delete(
                "agent-a",
                rel_path="notes/target.md",
                mode="archive",
                rewrite_incoming=False,
                dry_run=True,
            )
            self.assertEqual(self._snapshot(), before)
            self.assertEqual(preview["incoming_links"], ["notes/caller.md"])
            self.assertEqual(preview["incoming_files_updated"], [])
            self.assertIsNone(preview["incoming_rewrite_target"])
            real = self.store.delete(
                "agent-a", rel_path="notes/target.md", mode="archive", rewrite_incoming=False
            )
            self._assert_parity(preview, real)

        # Fresh fixture for the redirect variant.
        self._tmp.cleanup()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "bundle"
        self.store = OKFStore(BundleConfig(name="test", path=self.root, description="Test bundle"))
        self._seed_link_fixture()
        before = self._snapshot()
        redirect_preview = self.store.delete(
            "agent-a",
            rel_path="notes/target.md",
            mode="archive",
            replace_links_with="shared/other.md",
            dry_run=True,
        )
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(redirect_preview["links_redirected_to"], "shared/other.md")
        self.assertEqual(redirect_preview["incoming_rewrite_target"], "shared/other.md")
        self.assertEqual(redirect_preview["incoming_files_updated"], ["notes/caller.md"])
        self.assertEqual(redirect_preview["archived_to"], "_archive/notes/target.md")

        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            hard_preview = self.store.delete(
                "agent-a", rel_path="notes/target.md", mode="delete", dry_run=True
            )
            self.assertEqual(self._snapshot(), before)
            self.assertIsNone(hard_preview["archived_to"])
            self.assertIsNone(hard_preview["incoming_rewrite_target"])
            self.assertEqual(hard_preview["incoming_links"], ["notes/caller.md"])
            self.assertEqual(hard_preview["incoming_files_updated"], [])
            hard_real = self.store.delete("agent-a", rel_path="notes/target.md", mode="delete")
            self._assert_parity(hard_preview, hard_real)
        self.assertFalse((self.root / "notes" / "target.md").exists())
        # Permanent delete leaves no archived copy, but it does keep a revision snapshot.
        self.assertFalse((self.root / "_archive" / "notes" / "target.md").exists())
        self.assertTrue(
            (self.root / "_archive" / "revisions" / "notes" / "target.md").is_dir()
        )

    def test_dry_run_delete_predicts_pruned_dirs_and_errors(self) -> None:
        self.store.write("agent-a", title="Keep", content="Keep.\n")
        self.store.write("agent-a", title="Solo Doc", content="Solo.\n", scope="solo/deep")
        before = self._snapshot()
        with mock.patch("okf_store._utc_now_iso", return_value=self.FIXED_NOW):
            preview = self.store.delete(
                "agent-a", rel_path="solo/deep/solo-doc.md", mode="archive", dry_run=True
            )
            self.assertEqual(self._snapshot(), before)
            self.assertEqual(preview["archived_to"], "_archive/solo/deep/solo-doc.md")
            self.assertEqual(preview["incoming_links"], [])
            self.assertEqual(preview["pruned_dirs"], ["solo/deep", "solo"])
            self.assertTrue(preview["index_updated"])
            real = self.store.delete("agent-a", rel_path="solo/deep/solo-doc.md", mode="archive")
            self._assert_parity(preview, real)
        self.assertFalse((self.root / "solo").exists())
        self.assertTrue((self.root / "_archive" / "solo" / "deep" / "solo-doc.md").is_file())

        with self.assertRaises(OKFNotFoundError):
            self.store.delete("agent-a", rel_path="missing.md", dry_run=True)
        with self.assertRaises(OKFStaleVersionError):
            self.store.delete(
                "agent-a", rel_path="keep.md", expected_etag="sha256:0000000000000000", dry_run=True
            )
        with self.assertRaises(OKFSecurityError):
            self.store.delete("agent-a", rel_path="index.md", dry_run=True)
        with self.assertRaises(OKFSecurityError):
            self.store.delete("agent-a", rel_path="../escape.md", dry_run=True)
        with self.assertRaises(OKFError):
            self.store.delete("agent-a", rel_path="keep.md", mode="bogus", dry_run=True)
        self.assertTrue((self.root / "keep.md").is_file())

    def _seed_import_source(self, src: Path) -> Path:
        (src / "Sub Folder").mkdir(parents=True)
        (src / ".obsidian").mkdir()
        (src / ".git").mkdir()
        (src / "Note One.md").write_text(
            "# Source One\n\nSource body.\n", encoding="utf-8"
        )
        (src / "Sub Folder" / "Deep Note.md").write_text(
            "---\ntags: [alpha, beta]\ntype: Reference\ncustom_key: keep me\n---\n\n"
            "Body paragraph for the deep note.\n\n## Details\n\nMore text.\n",
            encoding="utf-8",
        )
        (src / "no-heading.md").write_text(
            "Just a paragraph without a heading.\n", encoding="utf-8"
        )
        old = src / "2024-01-02_Old.md"
        old.write_text("# Old Note\n\nOld body.\n", encoding="utf-8")
        old_ts = 1704164645.0  # 2024-01-02T03:04:05Z
        os.utime(old, (old_ts, old_ts))
        (src / ".obsidian" / "hidden.md").write_text("# Hidden\n", encoding="utf-8")
        (src / ".git" / "head.md").write_text("# Git\n", encoding="utf-8")
        (src / "image.png").write_bytes(b"\x89PNG\r\n")
        (src / "index.md").write_text(
            "# Manual index that must not be imported\n", encoding="utf-8"
        )
        (src / "log.md").write_text("# Manual log that must not be imported\n", encoding="utf-8")
        (src / "_archive").mkdir()
        (src / "_archive" / "old.md").write_text("# Archived note\n", encoding="utf-8")
        (src / "bad.md").write_text(
            "---\ntitle: [unclosed\n---\n\nBroken.\n", encoding="utf-8"
        )
        return src

    def _seed_existing_import_target(self) -> Path:
        existing = self.root / "imported" / "Note One.md"
        existing.parent.mkdir(parents=True, exist_ok=True)
        existing.write_text(
            "---\ntype: note\ntitle: Existing Title\ndescription: Keep me.\n"
            'created_at: "2020-01-01T00:00:00Z"\nupdated_at: "2020-01-01T00:00:00Z"\n---\n\n'
            "# Existing body\n",
            encoding="utf-8",
        )
        return existing

    def test_import_markdown_folder_dry_run_then_clean_audit(self) -> None:
        vault = Path(self._tmp.name) / "vault"
        self._seed_import_source(vault)

        plan = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imported",
            doc_type="howto",
            dry_run=True,
            import_id="batch-clean",
            allowed_roots=[vault],
        )
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["import_id"], "batch-clean")
        self.assertEqual(plan["source_dir"], str(vault.resolve()))
        self.assertEqual(plan["conflicts"], [])
        self.assertEqual(
            [e["path"] for e in plan["would_create"]],
            [
                "imported/2024-01-02_Old.md",
                "imported/no-heading.md",
                "imported/Note One.md",
                "imported/Sub Folder/Deep Note.md",
            ],
        )
        skip_reasons = {e["path"]: e["reason"] for e in plan["would_skip"]}
        self.assertEqual(skip_reasons["imported/index.md"], "reserved_name")
        self.assertEqual(skip_reasons["imported/log.md"], "reserved_name")
        self.assertTrue(skip_reasons["imported/bad.md"].startswith("invalid_frontmatter"))
        self.assertNotIn("imported/.obsidian/hidden.md", skip_reasons)
        self.assertNotIn("imported/.git/head.md", skip_reasons)
        self.assertNotIn("imported/image.png", skip_reasons)
        self.assertNotIn("imported/_archive/old.md", skip_reasons)
        self.assertRegex(plan["content_hash"], r"^[0-9a-f]{64}$")
        # Dry run is deterministic: same input -> same order and content hash.
        plan2 = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imported",
            doc_type="howto",
            dry_run=True,
            import_id="batch-clean",
            allowed_roots=[vault],
        )
        self.assertEqual(plan2["content_hash"], plan["content_hash"])
        self.assertEqual(
            [e["path"] for e in plan2["would_create"]],
            [e["path"] for e in plan["would_create"]],
        )
        # Dry run writes nothing at all
        self.assertFalse((self.root / "imported" / "no-heading.md").exists())
        self.assertFalse((self.root / "imported" / "index.md").exists())
        self.assertFalse((self.root / "log.md").exists())
        self.assertFalse((self.root / "_archive" / "imports" / "batch-clean.json").exists())
        self.assertEqual(plan["created"], [])
        self.assertEqual(plan["overwritten"], [])
        self.assertEqual(plan["skipped"], [])
        self.assertIsNone(plan["manifest_path"])
        self.assertFalse(plan["index_updated"])
        self.assertEqual(plan["log_entries"], 0)

        res = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imported",
            doc_type="howto",
            dry_run=False,
            import_id="batch-clean",
            allowed_roots=[vault],
        )
        # Dry run and real run return the same response shape.
        self.assertEqual(set(res.keys()), set(plan.keys()))
        self.assertFalse(res["dry_run"])
        self.assertEqual(res["content_hash"], plan["content_hash"])
        self.assertEqual(
            [e["path"] for e in res["created"]],
            [e["path"] for e in plan["would_create"]],
        )
        self.assertEqual(res["overwritten"], [])
        self.assertEqual(res["conflicts"], [])
        skip_reasons = {e["path"]: e["reason"] for e in res["skipped"]}
        self.assertEqual(skip_reasons["imported/index.md"], "reserved_name")
        self.assertEqual(skip_reasons["imported/log.md"], "reserved_name")
        self.assertTrue(skip_reasons["imported/bad.md"].startswith("invalid_frontmatter"))
        self.assertTrue(res["index_updated"])
        self.assertEqual(res["log_entries"], 4)
        self.assertEqual(res["manifest_path"], "_archive/imports/batch-clean.json")
        self.assertTrue((self.root / "_archive" / "imports" / "batch-clean.json").is_file())

        deep = self.store.read("imported/Sub Folder/Deep Note.md")
        fm = deep["frontmatter"]
        self.assertEqual(fm["title"], "Deep Note")  # no H1 -> filename fallback
        self.assertEqual(fm["type"], "reference")  # existing type preserved/normalized
        self.assertEqual(fm["tags"], ["alpha", "beta"])
        self.assertEqual(fm["custom_key"], "keep me")
        self.assertEqual(fm["description"], "Body paragraph for the deep note.")
        self.assertEqual(fm["import_id"], "batch-clean")
        self.assertRegex(fm["created_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(fm["updated_at"], fm["created_at"])

        plain = self.store.read("imported/no-heading.md")
        self.assertEqual(plain["frontmatter"]["title"], "no heading")
        self.assertEqual(plain["frontmatter"]["type"], "howto")
        self.assertEqual(
            plain["frontmatter"]["description"], "Just a paragraph without a heading."
        )

        old = self.store.read("imported/2024-01-02_Old.md")
        self.assertEqual(old["frontmatter"]["title"], "Old Note")
        self.assertEqual(old["frontmatter"]["type"], "howto")
        self.assertEqual(old["frontmatter"]["created_at"], "2024-01-02T03:04:05Z")
        self.assertEqual(old["frontmatter"]["updated_at"], "2024-01-02T03:04:05Z")

        audit = self.store.audit()
        self.assertEqual(audit["unindexed_documents"], [])
        self.assertEqual(audit["index_stale"], [])
        self.assertEqual(audit["index_missing_markers"], [])
        self.assertEqual(audit["frontmatter_issues"], [])
        self.assertEqual(self.store.browse("imported")["unindexed_documents"], [])
        self.assertEqual(
            self.store.browse("imported/Sub Folder")["unindexed_documents"], []
        )

        hits = self.store.search("deep note")
        self.assertIn("imported/Sub Folder/Deep Note.md", [h["path"] for h in hits])
        hits = self.store.search("paragraph without heading")
        self.assertIn("imported/no-heading.md", [h["path"] for h in hits])

        # 4 IMPORT entries + 3 INDEX entries (imported/, imported/Sub Folder/,
        # root) + 7 BASELINE entries written by the audit above = 14 log lines.
        page = self.store.read_log_page(limit=50)
        self.assertEqual(page["total"], 14)
        import_items = [i for i in page["items"] if i["action"] == "IMPORT"]
        self.assertEqual(len(import_items), 4)
        self.assertTrue(
            any("[agent-a] IMPORT imported/no-heading.md" in i["raw"] for i in import_items)
        )
        self.assertTrue(all(i["fingerprint"] for i in import_items))
        self.assertEqual(
            sum(1 for i in page["items"] if i["action"] == "INDEX"), 3
        )
        # The first audit of a pre-baseline bundle skips the comparison and writes
        # the baseline; a second audit then has nothing to report.
        self.assertTrue(audit["unlogged_audit_skipped"])
        self.assertEqual(audit["unlogged_audit_skipped_reason"], "baseline_initialized")
        self.assertEqual(audit["unlogged_baseline_written"], 7)
        self.assertEqual(audit["unlogged_changes"], [])
        again = self.store.audit()
        self.assertFalse(again["unlogged_audit_skipped"])
        self.assertIsNone(again["unlogged_audit_skipped_reason"])
        self.assertEqual(again["unlogged_changes"], [])
        self.assertEqual(again["unlogged_baseline_written"], 0)
        self.assertTrue(again["log_integrity"]["baseline_present"])

    def test_import_whole_batch_conflict_rejected_in_dry_run_and_real_run(self) -> None:
        vault = Path(self._tmp.name) / "vault"
        self._seed_import_source(vault)
        existing = self._seed_existing_import_target()
        before_existing = existing.read_text(encoding="utf-8")
        before_tree = self._tree_snapshot()

        for dry_run in (True, False):
            with self.assertRaises(OKFImportConflictError) as ctx:
                self.store.import_markdown_folder(
                    "agent-a",
                    source_dir=str(vault),
                    scope="imported",
                    dry_run=dry_run,
                    import_id="batch-conflict",
                    allowed_roots=[vault],
                )
            details = ctx.exception.details
            self.assertTrue(details["rejected"])
            self.assertEqual(details["dry_run"], dry_run)
            self.assertEqual(
                [e["path"] for e in details["would_create"]],
                [
                    "imported/2024-01-02_Old.md",
                    "imported/no-heading.md",
                    "imported/Sub Folder/Deep Note.md",
                ],
            )
            reasons = {e["path"]: e["reason"] for e in details["would_skip"]}
            self.assertEqual(reasons["imported/index.md"], "reserved_name")
            self.assertTrue(reasons["imported/bad.md"].startswith("invalid_frontmatter"))
            self.assertEqual(
                details["conflicts"],
                [
                    {
                        "source": "Note One.md",
                        "path": "imported/Note One.md",
                        "reason": "exists",
                    }
                ],
            )
            self.assertEqual(details["created"], [])
            self.assertEqual(details["overwritten"], [])
            self.assertIsNone(details["manifest_path"])
            self.assertFalse(details["index_updated"])
            # Whole-batch rejection wrote nothing at all.
            self.assertEqual(self._tree_snapshot(), before_tree)
            self.assertEqual(existing.read_text(encoding="utf-8"), before_existing)
            self.assertFalse((self.root / "imported" / "no-heading.md").exists())
            self.assertFalse((self.root / "log.md").exists())
            self.assertFalse((self.root / "_archive").exists())

        # overwrite=True is the explicit opt-in
        plan = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imported",
            overwrite=True,
            dry_run=True,
            import_id="batch-ow",
            allowed_roots=[vault],
        )
        self.assertEqual(plan["conflicts"], [])
        self.assertEqual(len(plan["would_create"]), 3)
        self.assertEqual(len(plan["would_overwrite"]), 1)
        self.assertEqual(
            [e["path"] for e in plan["would_overwrite"]], ["imported/Note One.md"]
        )

        res = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imported",
            overwrite=True,
            dry_run=False,
            import_id="batch-ow",
            allowed_roots=[vault],
        )
        self.assertEqual(len(res["created"]), 3)
        self.assertEqual([e["path"] for e in res["overwritten"]], ["imported/Note One.md"])
        self.assertEqual(res["content_hash"], plan["content_hash"])
        self.assertEqual(res["log_entries"], 4)
        self.assertTrue(
            (
                self.root
                / "_archive"
                / "imports"
                / "batch-ow"
                / "imported"
                / "Note One.md"
            ).is_file()
        )
        doc = self.store.read("imported/Note One.md")
        self.assertEqual(doc["frontmatter"]["title"], "Source One")
        # Existing created_at preserved, updated_at bumped to the import time
        self.assertEqual(doc["frontmatter"]["created_at"], "2020-01-01T00:00:00Z")
        self.assertNotEqual(doc["frontmatter"]["updated_at"], "2020-01-01T00:00:00Z")
        self.assertRegex(
            doc["frontmatter"]["updated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        )
        self.assertEqual(doc["frontmatter"]["import_id"], "batch-ow")
        self.assertIn("Source body.", doc["body"])

    def test_import_shared_constants_and_sanitizes_untrusted_frontmatter(self) -> None:
        # Single shared lists for server-owned keys and reserved names.
        self.assertEqual(RESERVED_NAMES, {"index.md", "log.md", "_archive"})
        self.assertTrue(
            {
                "status",
                "archived_at",
                "archived_reason",
                "replaced_by",
                "generated",
                "created_at",
                "updated_at",
                "import_id",
            }.issubset(SERVER_OWNED_FRONTMATTER_KEYS)
        )
        self.assertEqual(
            set(ARCHIVE_MARKER_FIELDS),
            {"status", "archived_at", "archived_reason", "replaced_by"},
        )

        vault = Path(self._tmp.name) / "vault"
        vault.mkdir()
        tainted = vault / "tainted.md"
        tainted.write_text(
            "---\n"
            "title: Tainted\n"
            "type: note\n"
            "tags: [keep]\n"
            "aliases: [Alias]\n"
            "custom_key: keep me\n"
            "status: archived\n"
            "archived_at: '1999-01-01T00:00:00Z'\n"
            "archived_reason: forged\n"
            "replaced_by: other.md\n"
            "generated: forged\n"
            "created_at: '1999-01-01T00:00:00Z'\n"
            "updated_at: '1999-01-01T00:00:00Z'\n"
            "import_id: forged\n"
            "owner: attacker\n"
            "owner_id: x\n"
            "acl: read\n"
            "agent_id: evil\n"
            "x-acl: write\n"
            "superseded_by: x.md\n"
            "---\n\n# Tainted\n\nBody text.\n",
            encoding="utf-8",
        )
        os.utime(tainted, (1704164645.0, 1704164645.0))
        (vault / "index.md").write_text("# Manual index\n", encoding="utf-8")
        (vault / "log.md").write_text("# Manual log\n", encoding="utf-8")

        plan = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imp",
            dry_run=True,
            import_id="batch-strip",
            allowed_roots=[vault],
        )
        self.assertEqual([e["path"] for e in plan["would_create"]], ["imp/tainted.md"])
        entry = plan["would_create"][0]
        self.assertEqual(
            set(entry["stripped_keys"]),
            {
                "status",
                "archived_at",
                "archived_reason",
                "replaced_by",
                "generated",
                "created_at",
                "updated_at",
                "import_id",
                "owner",
                "owner_id",
                "acl",
                "agent_id",
                "x-acl",
                "superseded_by",
            },
        )
        reasons = {e["path"]: e["reason"] for e in plan["would_skip"]}
        self.assertEqual(reasons["imp/index.md"], "reserved_name")
        self.assertEqual(reasons["imp/log.md"], "reserved_name")

        self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imp",
            dry_run=False,
            import_id="batch-strip",
            allowed_roots=[vault],
        )
        fm = self.store.read("imp/tainted.md")["frontmatter"]
        self.assertEqual(fm["title"], "Tainted")
        self.assertEqual(fm["type"], "note")
        self.assertEqual(fm["tags"], ["keep"])
        self.assertEqual(fm["aliases"], ["Alias"])
        self.assertEqual(fm["custom_key"], "keep me")
        self.assertEqual(fm["description"], "Body text.")
        self.assertEqual(fm["created_at"], "2024-01-02T03:04:05Z")
        self.assertEqual(fm["updated_at"], "2024-01-02T03:04:05Z")
        self.assertEqual(fm["import_id"], "batch-strip")
        # Client-supplied generated was stripped (above); the server sets its own (#48).
        self.assertEqual(
            fm["generated"], {"by": "process:agent-a", "at": "2024-01-02T03:04:05Z"}
        )
        for forbidden in (
            "status",
            "archived_at",
            "archived_reason",
            "replaced_by",
            "owner",
            "owner_id",
            "acl",
            "agent_id",
            "x-acl",
            "superseded_by",
        ):
            self.assertNotIn(forbidden, fm)
        # Reserved source names were never imported; only auto-index/log were written.
        index_text = (self.root / "imp" / "index.md").read_text(encoding="utf-8")
        self.assertIn("<!-- okf:auto-index:start -->", index_text)
        self.assertNotIn("Manual index", index_text)
        log_text = (self.root / "log.md").read_text(encoding="utf-8")
        self.assertNotIn("Manual log", log_text)

    def test_import_overwrite_preserves_created_at_and_reverts_cleanly(self) -> None:
        created_src = Path(self._tmp.name) / "created_src"
        (created_src / "nested").mkdir(parents=True)
        (created_src / "fresh.md").write_text("# Fresh\n\nFresh body.\n", encoding="utf-8")
        (created_src / "nested" / "deep.md").write_text("# Deep\n\nDeep body.\n", encoding="utf-8")

        res1 = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(created_src),
            scope="imp",
            dry_run=False,
            import_id="batch-create",
            allowed_roots=[created_src],
        )
        self.assertEqual(len(res1["created"]), 2)

        ow_src = Path(self._tmp.name) / "ow_src"
        ow_src.mkdir()
        (ow_src / "legacy.md").write_text("# New Legacy\n\nNew body.\n", encoding="utf-8")
        existing = self.root / "imp2" / "legacy.md"
        existing.parent.mkdir(parents=True)
        existing.write_text(
            "---\ntype: note\ntitle: Old Legacy\ndescription: Old.\n"
            'created_at: "2020-01-01T00:00:00Z"\nupdated_at: "2020-01-01T00:00:00Z"\n---\n\n'
            "# Old Legacy\n\nOld body.\n",
            encoding="utf-8",
        )
        original_text = existing.read_text(encoding="utf-8")
        res2 = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(ow_src),
            scope="imp2",
            overwrite=True,
            dry_run=False,
            import_id="batch-overwrite",
            allowed_roots=[ow_src],
        )
        self.assertEqual(len(res2["overwritten"]), 1)
        self.assertEqual(
            self.store.read("imp2/legacy.md")["frontmatter"]["title"], "New Legacy"
        )

        # Dry-run revert reports the plan and changes nothing.
        before = self._tree_snapshot()
        plan = self.store.revert_import("agent-a", import_id="batch-create")
        self.assertTrue(plan["dry_run"])
        self.assertEqual(
            sorted(e["path"] for e in plan["would_archive"]),
            ["imp/fresh.md", "imp/nested/deep.md"],
        )
        self.assertEqual(self._tree_snapshot(), before)

        reverted = self.store.revert_import(
            "agent-a", import_id="batch-create", dry_run=False
        )
        self.assertEqual(
            sorted(e["path"] for e in reverted["archived"]),
            ["imp/fresh.md", "imp/nested/deep.md"],
        )
        self.assertFalse((self.root / "imp" / "fresh.md").exists())
        self.assertFalse((self.root / "imp" / "nested" / "deep.md").exists())
        archived_copy = self.store.read("_archive/imp/fresh.md")
        self.assertEqual(archived_copy["frontmatter"]["status"], "archived")
        self.assertIn(
            "import batch-create reverted", archived_copy["frontmatter"]["archived_reason"]
        )
        # Revert is okf_restore-style: the archived copy can be restored live again.
        self.store.restore("agent-a", path="_archive/imp/fresh.md")
        self.assertTrue((self.root / "imp" / "fresh.md").is_file())
        audit = self.store.audit()
        self.assertEqual(audit["unindexed_documents"], [])
        self.assertEqual(audit["index_stale"], [])

        # A batch cannot be reverted twice.
        with self.assertRaises(OKFError) as ctx:
            self.store.revert_import("agent-a", import_id="batch-create", dry_run=False)
        self.assertIn("already reverted", str(ctx.exception))

        # Overwritten batch: original content comes back from the backup.
        reverted2 = self.store.revert_import(
            "agent-a", import_id="batch-overwrite", dry_run=False
        )
        self.assertEqual([e["path"] for e in reverted2["restored"]], ["imp2/legacy.md"])
        self.assertEqual(existing.read_text(encoding="utf-8"), original_text)
        self.assertFalse(
            (
                self.root
                / "_archive"
                / "imports"
                / "batch-overwrite"
                / "imp2"
                / "legacy.md"
            ).exists()
        )
        self.assertIn("REVERT_IMPORT", "\n".join(self.store.read_log(limit=10)))

    def test_import_revert_skips_modified_files_and_rejects_duplicate_targets(self) -> None:
        src = Path(self._tmp.name) / "src"
        src.mkdir()
        (src / "mod.md").write_text("# Mod\n\nOriginal body.\n", encoding="utf-8")
        (src / "keep.md").write_text("# Keep\n\nKeep body.\n", encoding="utf-8")
        res = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(src),
            scope="imp",
            dry_run=False,
            import_id="batch-mod",
            allowed_roots=[src],
        )
        self.assertEqual(len(res["created"]), 2)
        self.store.update("agent-a", rel_path="imp/mod.md", content="Edited after import.")
        reverted = self.store.revert_import("agent-a", import_id="batch-mod", dry_run=False)
        self.assertEqual([e["path"] for e in reverted["archived"]], ["imp/keep.md"])
        self.assertEqual(
            reverted["skipped"],
            [{"path": "imp/mod.md", "action": "created", "reason": "modified_since_import"}],
        )
        self.assertTrue((self.root / "imp" / "mod.md").is_file())
        self.assertIn("Edited after import.", self.store.read("imp/mod.md")["body"])

        for bad_id in ("../evil", "", "bad id!", "a/b"):
            with self.assertRaises(OKFError):
                self.store.revert_import("agent-a", import_id=bad_id)
        with self.assertRaises(OKFNotFoundError):
            self.store.revert_import("agent-a", import_id="missing-batch")

        # Duplicate target (case-insensitive) rejects the whole batch.
        dup = Path(self._tmp.name) / "dup"
        dup.mkdir()
        (dup / "Note.md").write_text("# Note A\n", encoding="utf-8")
        (dup / "note.md").write_text("# Note B\n", encoding="utf-8")
        for overwrite in (False, True):
            with self.assertRaises(OKFImportConflictError) as ctx:
                self.store.import_markdown_folder(
                    "agent-a",
                    source_dir=str(dup),
                    scope="dup",
                    overwrite=overwrite,
                    dry_run=True,
                    allowed_roots=[dup],
                )
            self.assertEqual(
                ctx.exception.details["conflicts"][0]["reason"], "duplicate_target"
            )

        # Invalid explicit import_id is a validation error surfaced in dry run too.
        for bad_id in ("../evil", "", "bad id!"):
            with self.assertRaises(OKFError) as ctx:
                self.store.import_markdown_folder(
                    "agent-a", source_dir=str(src), dry_run=True, import_id=bad_id
                )
            self.assertNotIsInstance(ctx.exception, OKFImportConflictError)

        # A non-reverted manifest id cannot be reused for a new batch.
        self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(src),
            scope="imp3",
            dry_run=False,
            import_id="batch-live",
            allowed_roots=[src],
        )
        with self.assertRaises(OKFImportConflictError) as ctx:
            self.store.import_markdown_folder(
                "agent-a",
                source_dir=str(src),
                scope="imp4",
                dry_run=True,
                import_id="batch-live",
                allowed_roots=[src],
            )
        self.assertEqual(
            ctx.exception.details["conflicts"],
            [
                {
                    "source": str(src.resolve()),
                    "path": "_archive/imports/batch-live.json",
                    "reason": "import_id_exists",
                }
            ],
        )

    def test_import_source_security_and_allowed_roots(self) -> None:
        vault = Path(self._tmp.name) / "vault"
        (vault / "notes").mkdir(parents=True)
        (vault / "notes" / "note.md").write_text("# Note\n\nBody.\n", encoding="utf-8")
        secret = Path(self._tmp.name) / "secret.md"
        secret.write_text("# Secret\n\nMust not be imported.\n", encoding="utf-8")
        os.symlink(secret, vault / "notes" / "link.md")
        # A symlink to a file inside the source is skipped too (no implicity copies).
        os.symlink(vault / "notes" / "note.md", vault / "notes" / "alias.md")

        # Outside the bundle root and not in allowed_roots -> security error
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder("agent-a", source_dir=str(vault))
        # Explicitly allowed root works; symlinks are ignored
        res = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault / "notes"),
            scope="imported",
            dry_run=False,
            allowed_roots=[vault],
        )
        self.assertEqual([e["path"] for e in res["created"]], ["imported/note.md"])
        self.assertFalse((self.root / "imported" / "link.md").exists())
        self.assertFalse((self.root / "imported" / "alias.md").exists())

        # Traversal, reserved source/target, and missing source are rejected
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder("agent-a", source_dir="../vault")
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder("agent-a", source_dir="_archive")
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder(
                "agent-a", source_dir=str(self.root / "_archive"), dry_run=True
            )
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder("agent-a", source_dir="index.md")
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder(
                "agent-a", source_dir=str(vault), scope="_archive", allowed_roots=[vault]
            )
        with self.assertRaises(OKFSecurityError):
            self.store.import_markdown_folder(
                "agent-a", source_dir=str(vault), scope="log.md", allowed_roots=[vault]
            )
        with self.assertRaises(OKFNotFoundError):
            self.store.import_markdown_folder("agent-a", source_dir="missing")
        with self.assertRaises(OKFNotFoundError):
            self.store.import_markdown_folder(
                "agent-a", source_dir=str(vault / "nope"), allowed_roots=[vault]
            )

        # A source folder inside the bundle root needs no allowed_roots entry
        staging = self.root / "staging"
        staging.mkdir(parents=True)
        (staging / "Staged.md").write_text("# Staged\n\nStaged body.\n", encoding="utf-8")
        inside = self.store.import_markdown_folder(
            "agent-a", source_dir="staging", scope="imported", dry_run=False
        )
        self.assertEqual(inside["source_dir"], "staging")
        self.assertEqual([e["path"] for e in inside["created"]], ["imported/Staged.md"])

class TestUnloggedAudit(unittest.TestCase):
    """okf_audit unlogged_changes / log fingerprints / baseline / log_integrity (#47)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "bundle"
        self.store = OKFStore(BundleConfig(name="test", path=self.root, description="Test bundle"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_log(self, body: str) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "log.md").write_text("# Change Log\n\n" + body, encoding="utf-8")

    def _write_file(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_fingerprint_suffix_emitted_and_parsed(self) -> None:
        self.store.write("agent-a", title="Doc", content="Body.\n", scope="notes")
        size, sha = okf_store.content_fingerprint(self.root / "notes" / "doc.md")
        raw = (self.root / "log.md").read_text(encoding="utf-8")
        # Suffix sits directly before the anchored [seq=N] suffix.
        self.assertIn(f"[size={size} sha256={sha}] [seq=1]", raw)
        self.assertRegex(raw, r"\[size=\d+ sha256=[0-9a-f]{64}\] \[seq=\d+\]")
        page = self.store.read_log_page(limit=10)
        write_item = next(i for i in page["items"] if i["action"] == "WRITE")
        self.assertEqual(write_item["fingerprint"], {"size": size, "sha256": sha})
        self.assertEqual(write_item["path"], "notes/doc.md")
        self.assertNotIn("[size=", write_item["reason"] or "")
        # The index.md rewrite is logged as its own fingerprinted INDEX entry.
        idx_item = next(
            i for i in page["items"] if i["action"] == "INDEX" and i["path"] == "index.md"
        )
        idx_size, idx_sha = okf_store.content_fingerprint(self.root / "index.md")
        self.assertEqual(idx_item["fingerprint"], {"size": idx_size, "sha256": idx_sha})
        self.assertEqual(len(self.store.read_log_page(limit=10, action="INDEX")["items"]), 2)
        # Action filter accepts the new INDEX / BASELINE names (case-insensitive).
        self.assertEqual(len(self.store.read_log_page(limit=10, action="index")["items"]), 2)
        self.assertEqual(self.store.read_log_page(limit=10, action="BASELINE")["items"], [])

    def test_legacy_and_abbreviated_fingerprint_parsing(self) -> None:
        self._write_log(
            "## 2026-12-26\n"
            "- 2026-12-26T10:00:00Z [agent-a] WRITE legacy.md — Legacy\n"
            "- 2026-12-26T10:00:01Z [agent-a] WRITE notes/short.md — Short "
            "[size=3 sha256=abcdef0123456789] [seq=7]\n"
        )
        items = self.store.read_log_page(limit=10)["items"]
        legacy = next(i for i in items if i["path"] == "legacy.md")
        self.assertIsNone(legacy["fingerprint"])
        short = next(i for i in items if i["path"] == "notes/short.md")
        self.assertEqual(short["seq"], 7)
        self.assertEqual(short["fingerprint"], {"size": 3, "sha256": "abcdef0123456789"})
        self.assertNotIn("sha256", short["raw"].split("[size=")[0])

    def test_audit_clean_after_baseline_and_server_writes(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.\n", scope="notes")
        self.store.write("agent-a", title="Beta", content="Two.\n", scope="notes")
        self.store.update("agent-a", rel_path="notes/alpha.md", content="More.\n", mode="append")

        first = self.store.audit()
        self.assertTrue(first["unlogged_audit_skipped"])
        self.assertEqual(first["unlogged_audit_skipped_reason"], "baseline_initialized")
        self.assertEqual(first["unlogged_changes"], [])
        # Candidates: the two documents plus notes/index.md and the root index.md.
        self.assertEqual(first["unlogged_baseline_written"], 4)
        self.assertTrue(first["log_integrity"]["baseline_present"])
        baseline = self.store.read_log_page(limit=50, action="BASELINE")["items"]
        self.assertEqual(
            sorted(i["path"] for i in baseline),
            ["index.md", "notes/alpha.md", "notes/beta.md", "notes/index.md"],
        )
        # Baseline continues the seq counter (writes + SNAPSHOT used seq 1..7)
        # instead of resetting it.
        self.assertEqual(sorted(i["seq"] for i in baseline), [8, 9, 10, 11])
        self.assertTrue(all(i["fingerprint"] for i in baseline))
        self.assertEqual(
            first["log_integrity"]["explicit_seq_count"], 11
        )
        self.assertEqual(first["log_integrity"]["seq_gaps"], [])
        self.assertEqual(first["log_integrity"]["seq_missing_count"], 0)

        second = self.store.audit()
        self.assertFalse(second["unlogged_audit_skipped"])
        self.assertIsNone(second["unlogged_audit_skipped_reason"])
        self.assertEqual(second["unlogged_baseline_written"], 0)
        self.assertEqual(second["unlogged_changes"], [])

        # Every kind of server write stays clean: write, move, archive, restore,
        # link rewrite, index rewrite and reindex.
        self.store.write("agent-a", title="Gamma", content="Three.\n", scope="notes")
        self.store.move("agent-a", from_path="notes/beta.md", to_path="notes/beta-moved.md")
        self.store.delete("agent-a", rel_path="notes/alpha.md", mode="archive", reason="Done")
        self.store.restore("agent-b", path="_archive/notes/alpha.md")
        self.store.write("agent-a", title="Delta", content="See [Alpha](alpha.md).\n", scope="notes")
        self.store.write("agent-b", title="Beta", content="New body.\n", scope="other")
        self.store.reindex("agent-a", dry_run=False, prune_empty=True)
        report = self.store.audit()
        self.assertFalse(report["unlogged_audit_skipped"])
        self.assertEqual(report["unlogged_changes"], [])
        self.assertEqual(report["log_integrity"]["duplicate_seq"], [])
        self.assertEqual(report["log_integrity"]["malformed"], [])
        self.assertEqual(report["log_integrity"]["hand_edited"], [])

    def test_audit_clean_after_snapshots_and_revision_restore(self) -> None:
        self.store.write("agent-a", title="Versioned", content="v1.\n", scope="notes")
        self.assertEqual(
            self.store.audit()["unlogged_audit_skipped_reason"], "baseline_initialized"
        )
        # Destructive update logs SNAPSHOT (old content) + UPDATE (new content):
        # the newest fingerprint for the path is the post-write UPDATE one.
        upd = self.store.update(
            "agent-a", rel_path="notes/versioned.md", content="v2.\n", mode="replace"
        )
        self.assertTrue(upd["snapshot"])
        self.assertEqual(self.store.audit()["unlogged_changes"], [])

        # okf_restore(revision=...) snapshots the current file and then logs a
        # RESTORE line carrying the restored content's fingerprint + INDEX entries.
        res = self.store.restore_revision(
            "agent-b", rel_path="notes/versioned.md", revision="latest", overwrite=True
        )
        self.assertEqual(res["action"], "restore_revision")
        restores = self.store.read_log_page(limit=50, action="RESTORE")["items"]
        self.assertEqual(restores[0]["path"], "notes/versioned.md")
        self.assertIsNotNone(restores[0]["fingerprint"])
        self.assertEqual(
            restores[0]["fingerprint"]["sha256"],
            okf_store.content_fingerprint(self.root / "notes" / "versioned.md")[1],
        )
        self.assertEqual(self.store.audit()["unlogged_changes"], [])

        # Permanent delete snapshots then removes the live file: nothing left to flag,
        # and snapshots under _archive/ stay out of the audit and its counts.
        self.store.delete("agent-a", rel_path="notes/versioned.md", mode="delete")
        report = self.store.audit()
        self.assertFalse(report["unlogged_audit_skipped"])
        self.assertEqual(report["unlogged_changes"], [])
        self.assertTrue(
            any(
                i["action"] == "SNAPSHOT" for i in self.store.read_log_page(limit=50)["items"]
            )
        )
        self.assertNotIn(
            "_archive/revisions/notes/versioned.md",
            {p for p in report["unindexed_documents"]} | set(report["orphans"]),
        )

    def test_hand_edited_never_logged_and_reserved_file_reasons(self) -> None:
        self.store.write("agent-a", title="Tracked", content="Original.\n", scope="notes")
        first = self.store.audit()
        self.assertTrue(first["unlogged_audit_skipped"])
        self.assertEqual(self.store.audit()["unlogged_changes"], [])

        # A hand edit to a tracked document -> hand_edited.
        tracked = self.root / "notes" / "tracked.md"
        tracked.write_text(tracked.read_text(encoding="utf-8") + "\nHand edit.\n", encoding="utf-8")
        report = self.store.audit()
        self.assertEqual(
            report["unlogged_changes"],
            [{"path": "notes/tracked.md", "reason": "hand_edited"}],
        )

        # A hand edit to the reserved notes/index.md -> reserved_file.
        idx = self.root / "notes" / "index.md"
        idx.write_text(
            idx.read_text(encoding="utf-8").replace("Tracked", "Tracked!") + "\n- [Extra](extra.md)\n",
            encoding="utf-8",
        )
        report = self.store.audit()
        self.assertEqual(
            sorted((c["path"], c["reason"]) for c in report["unlogged_changes"]),
            [("notes/index.md", "reserved_file"), ("notes/tracked.md", "hand_edited")],
        )

        # A file dropped in by hand has no logged fingerprint -> never_logged.
        self._write_file(
            "notes/stray.md",
            "---\ntype: note\ntitle: Stray\n---\n\nStray.\n",
        )
        report = self.store.audit()
        self.assertEqual(
            {c["path"]: c["reason"] for c in report["unlogged_changes"]},
            {
                "notes/index.md": "reserved_file",
                "notes/tracked.md": "hand_edited",
                "notes/stray.md": "never_logged",
            },
        )

        # log.md and _archive/ are excluded from the comparison (documented exception).
        log_path = self.root / "log.md"
        log_path.write_text(
            log_path.read_text(encoding="utf-8")
            + "- 2026-12-27T21:00:00Z [human] WRITE notes/ghost.md — Ghost\n",
            encoding="utf-8",
        )
        self.store.write("agent-a", title="Old", content="Old.\n", scope="other")
        self.store.delete("agent-a", rel_path="other/old.md", mode="archive", reason="Old")
        archived = self.root / "_archive" / "other" / "old.md"
        archived.write_text(
            archived.read_text(encoding="utf-8") + "\nHand edit inside the archive.\n",
            encoding="utf-8",
        )
        report = self.store.audit()
        paths = {c["path"] for c in report["unlogged_changes"]}
        self.assertNotIn("log.md", paths)
        self.assertNotIn("_archive/notes/old.md", paths)
        self.assertEqual(
            {c["path"]: c["reason"] for c in report["unlogged_changes"]},
            {
                "notes/index.md": "reserved_file",
                "notes/tracked.md": "hand_edited",
                "notes/stray.md": "never_logged",
            },
        )

    def test_reindex_add_markers_preview_and_conversion_not_flagged(self) -> None:
        manual = "# Manual Index\n\nHand-written notes list.\n"
        self._write_file("index.md", manual)
        self._write_file("alpha.md", "---\ntype: note\ntitle: Alpha\n---\n\nAlpha.\n")

        preview = self.store.reindex("agent-a", dry_run=True, add_markers=True)
        action = next(a for a in preview["actions"] if a["path"] == "index.md")
        self.assertEqual(action["status"], "would_append_markers")
        marker_rows = action["would_add_markers"]
        self.assertTrue(marker_rows)
        self.assertEqual(marker_rows, action["would_add"])
        self.assertEqual(action["would_remove_manual"], [])

        # Put one of those rows into the manual index: the next preview lists it
        # under would_remove_manual (it would duplicate the appended marker row).
        manual_with_row = "# Manual Index\n\n" + marker_rows[0] + "\n\nHand-written notes list.\n"
        self._write_file("index.md", manual_with_row)
        preview = self.store.reindex("agent-a", dry_run=True, add_markers=True)
        action = next(a for a in preview["actions"] if a["path"] == "index.md")
        self.assertEqual(action["would_remove_manual"], [marker_rows[0]])
        self.assertEqual(
            (self.root / "index.md").read_text(encoding="utf-8"), manual_with_row
        )

        # First audit baselines the manual index (and the document).
        base = self.store.audit()
        self.assertEqual(base["unlogged_audit_skipped_reason"], "baseline_initialized")
        self.assertEqual(base["unlogged_baseline_written"], 2)

        # A hand edit of the manual reserved index.md -> reserved_file.
        self._write_file("index.md", manual_with_row + "\n- [Stray](stray.md)\n")
        flagged = self.store.audit()
        self.assertEqual(
            flagged["unlogged_changes"], [{"path": "index.md", "reason": "reserved_file"}]
        )

        # okf_reindex(add_markers=true) converts it to server ownership; the
        # rewrite is logged as a fingerprinted INDEX entry, so it is not flagged.
        converted = self.store.reindex("agent-a", dry_run=False, add_markers=True)
        conv_action = next(a for a in converted["actions"] if a["path"] == "index.md")
        self.assertEqual(conv_action["status"], "markers_appended")
        idx_items = self.store.read_log_page(limit=50, action="INDEX")["items"]
        self.assertTrue(any(i["path"] == "index.md" for i in idx_items))
        isize, isha = okf_store.content_fingerprint(self.root / "index.md")
        self.assertEqual(idx_items[0]["fingerprint"], {"size": isize, "sha256": isha})
        self.assertTrue(
            any(
                i["action"] == "REINDEX" and "1 index(es) updated" in (i["reason"] or "")
                for i in self.store.read_log_page(limit=50)["items"]
            )
        )
        report = self.store.audit()
        self.assertEqual(
            [c for c in report["unlogged_changes"] if c["path"] == "index.md"], []
        )
        # Later server writes keep the now server-owned index.md clean.
        self.store.write("agent-a", title="Beta", content="Beta.\n")
        self.assertEqual(self.store.audit()["unlogged_changes"], [])

    def test_audit_without_baseline_baselines_legacy_bundle(self) -> None:
        self._write_file("alpha.md", "---\ntype: note\ntitle: Alpha\n---\n\nAlpha.\n")
        self._write_file("notes/beta.md", "---\ntype: note\ntitle: Beta\n---\n\nBeta.\n")
        self._write_file("index.md", "# Hand Index\n\nManual.\n")
        self._write_log(
            "## 2026-12-24\n"
            "- 2026-12-24T08:00:00Z [legacy] WRITE alpha.md — Alpha\n"
        )
        legacy_text = (self.root / "log.md").read_text(encoding="utf-8")

        # A read-only caller cannot write the baseline: skip with no_baseline.
        ro = self.store.audit(baseline_write=False)
        self.assertTrue(ro["unlogged_audit_skipped"])
        self.assertEqual(ro["unlogged_audit_skipped_reason"], "no_baseline")
        self.assertEqual(ro["unlogged_changes"], [])
        self.assertEqual(ro["unlogged_baseline_written"], 0)
        self.assertFalse(ro["log_integrity"]["baseline_present"])
        self.assertEqual((self.root / "log.md").read_text(encoding="utf-8"), legacy_text)

        # An rw caller writes one BASELINE entry per path, continuing max(seq)+1.
        rw = self.store.audit(agent_name="tester")
        self.assertTrue(rw["unlogged_audit_skipped"])
        self.assertEqual(rw["unlogged_audit_skipped_reason"], "baseline_initialized")
        self.assertEqual(rw["unlogged_changes"], [])
        self.assertEqual(rw["unlogged_baseline_written"], 3)
        baseline = self.store.read_log_page(limit=50, action="BASELINE")["items"]
        self.assertEqual(
            sorted(i["path"] for i in baseline), ["alpha.md", "index.md", "notes/beta.md"]
        )
        self.assertEqual(sorted(i["seq"] for i in baseline), [2, 3, 4])
        self.assertTrue(all(i["agent"] == "tester" for i in baseline))
        integrity = rw["log_integrity"]
        self.assertTrue(integrity["baseline_present"])
        self.assertEqual(integrity["total_records"], 4)
        self.assertEqual(integrity["max_seq"], 4)
        self.assertEqual(integrity["explicit_seq_count"], 3)
        self.assertEqual(integrity["seq_gaps"], [])
        self.assertEqual(integrity["seq_missing_count"], 0)

        # The next audit compares instead of re-baselining, and sees later hand edits.
        self.assertEqual(self.store.audit()["unlogged_changes"], [])
        beta = self.root / "notes" / "beta.md"
        beta.write_text(beta.read_text(encoding="utf-8") + "\nEdited by hand.\n", encoding="utf-8")
        later = self.store.audit()
        self.assertFalse(later["unlogged_audit_skipped"])
        self.assertEqual(later["unlogged_baseline_written"], 0)
        self.assertEqual(
            later["unlogged_changes"], [{"path": "notes/beta.md", "reason": "hand_edited"}]
        )

    def test_audit_empty_bundle_baseline_sentinel_then_never_logged(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        empty = self.store.audit()
        self.assertTrue(empty["unlogged_audit_skipped"])
        self.assertEqual(empty["unlogged_audit_skipped_reason"], "baseline_initialized")
        self.assertEqual(empty["unlogged_baseline_written"], 1)
        self.assertEqual(empty["unlogged_changes"], [])
        items = self.store.read_log_page(limit=10, action="BASELINE")["items"]
        self.assertEqual(len(items), 1)
        self.assertIsNone(items[0]["path"])
        self.assertIsNone(items[0]["fingerprint"])
        self.assertIn("(empty bundle)", items[0]["raw"])

        # A document dropped in after the empty baseline is never_logged.
        self._write_file("stray.md", "---\ntype: note\ntitle: Stray\n---\n\nStray.\n")
        report = self.store.audit()
        self.assertFalse(report["unlogged_audit_skipped"])
        self.assertEqual(report["unlogged_changes"], [{"path": "stray.md", "reason": "never_logged"}])

    def test_audit_log_truncated_skips_the_comparison(self) -> None:
        self.store.write("agent-a", title="Doc", content="Body.\n")
        log_path = self.root / "log.md"
        # No baseline yet + truncated log scan -> skipped, nothing written.
        with mock.patch("okf_store.BUNDLE_STATS_LOG_MAX_BYTES", 32):
            okf_store.reset_bundle_stats_cache()
            report = self.store.audit()
        self.assertTrue(report["unlogged_audit_skipped"])
        self.assertEqual(report["unlogged_audit_skipped_reason"], "log_truncated")
        self.assertEqual(report["unlogged_changes"], [])
        self.assertEqual(report["unlogged_baseline_written"], 0)
        self.assertTrue(report["log_integrity"]["log_truncated"])
        self.assertFalse(report["log_integrity"]["baseline_present"])
        self.assertNotIn("BASELINE", log_path.read_text(encoding="utf-8"))

        # With a baseline present a truncated scan still skips (never a partial verdict).
        okf_store.reset_bundle_stats_cache()
        self.assertTrue(self.store.audit()["log_integrity"]["baseline_present"])
        doc = self.root / "doc.md"
        doc.write_text(doc.read_text(encoding="utf-8") + "\nHand edit.\n", encoding="utf-8")
        with mock.patch("okf_store.BUNDLE_STATS_LOG_MAX_BYTES", 32):
            okf_store.reset_bundle_stats_cache()
            truncated = self.store.audit()
        self.assertTrue(truncated["unlogged_audit_skipped"])
        self.assertEqual(truncated["unlogged_audit_skipped_reason"], "log_truncated")
        self.assertEqual(truncated["unlogged_changes"], [])
        okf_store.reset_bundle_stats_cache()
        self.assertEqual(
            self.store.audit()["unlogged_changes"], [{"path": "doc.md", "reason": "hand_edited"}]
        )

    def test_audit_no_baseline_in_window_rebaselines_without_flooding(self) -> None:
        self._write_file("doc.md", "---\ntype: note\ntitle: Doc\n---\n\nDoc.\n")
        self._write_file("index.md", "# Index\n\n# Manual.\n")
        # Simulate a rotated window: retained seqs start at 10 and no BASELINE survives.
        self._write_log(
            "## 2026-12-26\n"
            "- 2026-12-26T10:00:00Z [agent-a] WRITE doc.md — Doc "
            f"[size=1 sha256={'a' * 64}] [seq=10]\n"
            "- 2026-12-26T10:00:01Z [agent-a] INDEX index.md (updated) "
            f"[size=1 sha256={'b' * 64}] [seq=11]\n"
        )
        ro = self.store.audit(baseline_write=False)
        self.assertTrue(ro["unlogged_audit_skipped"])
        self.assertEqual(ro["unlogged_audit_skipped_reason"], "no_baseline_in_window")
        self.assertEqual(ro["unlogged_changes"], [])
        self.assertEqual(ro["log_integrity"]["window_min_seq"], 10)
        self.assertEqual(ro["log_integrity"]["max_seq"], 11)
        # Numbers below the retained window are rotation, not gaps.
        self.assertEqual(ro["log_integrity"]["seq_gaps"], [])

        rw = self.store.audit()
        self.assertEqual(rw["unlogged_audit_skipped_reason"], "no_baseline_in_window")
        self.assertEqual(rw["unlogged_baseline_written"], 2)
        self.assertEqual(rw["unlogged_changes"], [])
        baseline = self.store.read_log_page(limit=50, action="BASELINE")["items"]
        self.assertEqual(sorted(i["seq"] for i in baseline), [12, 13])
        self.assertEqual(sorted(i["path"] for i in baseline), ["doc.md", "index.md"])

        # Once the window holds a baseline the comparison works again.
        after = self.store.audit()
        self.assertFalse(after["unlogged_audit_skipped"])
        self.assertEqual(after["unlogged_changes"], [])
        doc = self.root / "doc.md"
        doc.write_text(doc.read_text(encoding="utf-8") + "\nHand edit.\n", encoding="utf-8")
        flagged = self.store.audit()
        self.assertEqual(flagged["unlogged_changes"], [{"path": "doc.md", "reason": "hand_edited"}])

    def test_log_integrity_reports_gaps_duplicates_malformed_and_hand_edited(self) -> None:
        self._write_log(
            "## 2026-12-26\n"
            "- 2026-12-26T10:00:00Z [agent-a] WRITE a.md — A [seq=1]\n"
            "- 2026-12-26T10:00:01Z [agent-a] WRITE b.md — B [seq=2]\n"
            "- 2026-12-26T10:00:02Z [agent-a] WRITE c.md — C [seq=2]\n"
            "- 2026-12-26T10:00:03Z [agent-a] WRITE d.md — D [seq=5]\n"
            "- 2026-12-26T10:00:04Z [agent-a] WRITE e.md — E [seq=bad]\n"
            "- 2026-12-26T10:00:05Z hand edited line without action\n"
            "* legacy bullet without timestamp\n"
        )
        report = self.store.audit(baseline_write=False)
        integrity = report["log_integrity"]
        self.assertEqual(integrity["total_records"], 7)
        self.assertEqual(integrity["explicit_seq_count"], 4)
        self.assertEqual(integrity["max_seq"], 6)
        self.assertEqual(integrity["window_min_seq"], 1)
        self.assertEqual(integrity["duplicate_seq"], [2])
        self.assertEqual(integrity["seq_gaps"], [])
        self.assertEqual(integrity["seq_missing_count"], 0)
        self.assertEqual(len(integrity["malformed"]), 1)
        self.assertIn("[seq=bad]", integrity["malformed"][0])
        self.assertEqual(len(integrity["hand_edited"]), 1)
        self.assertIn("hand edited line without action", integrity["hand_edited"][0])
        self.assertFalse(integrity["baseline_present"])
        self.assertFalse(integrity["log_truncated"])
        self.assertFalse(integrity["seq_gaps_truncated"])

        # Mixed log with a deleted line: the synthetic seq fills the lowest free
        # slot, so the reliable signal is max_seq > total_records (plus the gap).
        self._write_log(
            "## 2026-12-26\n"
            "- 2026-12-26T10:00:00Z [agent-a] WRITE x.md — X [seq=1]\n"
            "- 2026-12-26T10:00:01Z [agent-a] WRITE y.md — Y [seq=2]\n"
            "- 2026-12-26T10:00:02Z [agent-a] WRITE z.md — Z [seq=5]\n"
            "- legacy bullet without timestamp\n"
        )
        integrity = self.store.audit(baseline_write=False)["log_integrity"]
        self.assertEqual(integrity["total_records"], 4)
        self.assertEqual(integrity["explicit_seq_count"], 3)
        self.assertEqual(integrity["max_seq"], 5)
        self.assertGreater(integrity["max_seq"], integrity["total_records"])
        self.assertEqual(integrity["seq_gaps"], [4])
        self.assertEqual(integrity["seq_missing_count"], 1)
        self.assertEqual(integrity["malformed"], [])
        self.assertEqual(integrity["hand_edited"], [])

        # Pure legacy log (no explicit [seq=N] anywhere): synthetic 1..N is clean.
        self._write_log(
            "## 2026-12-24\n"
            "- 2026-12-24T08:00:00Z [agent-a] WRITE one.md — One\n"
            "- 2026-12-24T08:00:01Z [agent-a] WRITE two.md — Two\n"
            "- hand-written bullet\n"
        )
        integrity = self.store.audit(baseline_write=False)["log_integrity"]
        self.assertEqual(integrity["total_records"], 3)
        self.assertEqual(integrity["explicit_seq_count"], 0)
        self.assertEqual(integrity["max_seq"], 3)
        self.assertEqual(integrity["seq_gaps"], [])
        self.assertEqual(integrity["duplicate_seq"], [])
        self.assertEqual(integrity["malformed"], [])
        self.assertEqual(integrity["hand_edited"], [])

        # Rotated window: retained seqs start above 1, so lower numbers are not gaps.
        self._write_log(
            "## 2026-12-26\n"
            "- 2026-12-26T10:00:00Z [agent-a] WRITE a.md — A [seq=10]\n"
            "- 2026-12-26T10:00:01Z [agent-a] WRITE b.md — B [seq=12]\n"
        )
        integrity = self.store.audit(baseline_write=False)["log_integrity"]
        self.assertEqual(integrity["window_min_seq"], 10)
        self.assertEqual(integrity["max_seq"], 12)
        self.assertEqual(integrity["seq_gaps"], [11])
        self.assertEqual(integrity["seq_missing_count"], 1)

    def test_log_integrity_matches_legacy_live_log_shape(self) -> None:
        # A legacy log whose newest lines are server lines without [seq=N]
        # (the shape of pre-0.4.0 bundles): no gaps, duplicates or malformed lines.
        self._write_log(
            "## 2026-12-27\n"
            "- 2026-12-27T07:01:40Z [orchestrator] REINDEX 1 index(es) updated, 0 dir(s) pruned\n"
            "- 2026-12-27T07:49:45Z [orchestrator] WRITE access-probe.md — access-probe\n"
            "- 2026-12-27T07:49:48Z [orchestrator] ARCHIVE access-probe.md -> _archive/access-probe.md\n"
            "- **Creation**: Bundle seeded by hand\n"
        )
        integrity = self.store.audit(baseline_write=False)["log_integrity"]
        self.assertEqual(integrity["total_records"], 4)
        self.assertEqual(integrity["explicit_seq_count"], 0)
        self.assertEqual(integrity["max_seq"], 4)
        self.assertEqual(integrity["max_seq"], integrity["total_records"])
        self.assertEqual(integrity["seq_gaps"], [])
        self.assertEqual(integrity["seq_missing_count"], 0)
        self.assertEqual(integrity["duplicate_seq"], [])
        self.assertEqual(integrity["malformed"], [])
        self.assertEqual(integrity["hand_edited"], [])


class TestBundleStats(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.bundle_cfg = BundleConfig(
            name="stats", path=self.base / "b", description="Stats bundle"
        )
        reset_bundle_stats_cache()
        self.store = OKFStore(self.bundle_cfg, max_file_bytes=512 * 1024)

    def tearDown(self) -> None:
        reset_bundle_stats_cache()
        self._tmp.cleanup()

    @staticmethod
    def _newest_log_ts(store: OKFStore) -> str:
        entries = store.read_log(limit=100)
        return entries[0].split()[1]

    def test_empty_bundle_stats(self) -> None:
        self.assertEqual(
            self.store.bundle_stats(),
            {
                "document_count": 0,
                "archived_count": 0,
                "last_updated": None,
                "log_truncated": False,
            },
        )
        self.assertEqual(bundle_generation(self.bundle_cfg), 0)

    def test_stats_match_audit_and_update_on_write_archive_restore(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.", slug="alpha")
        self.store.write(
            "agent-a", title="Beta", content="Two.", scope="notes", slug="beta"
        )
        stats = self.store.bundle_stats()
        audit = self.store.audit()
        self.assertEqual(stats["document_count"], 2)
        self.assertEqual(stats["document_count"], audit["document_count"])
        self.assertEqual(stats["archived_count"], 0)
        self.assertFalse(stats["log_truncated"])
        self.assertEqual(stats["last_updated"], self._newest_log_ts(self.store))
        # Audit's document_count comes from the same memo: warm memo -> no new walk.
        self.assertEqual(self.store.bundle_stats(), stats)

        gen_before = bundle_generation(self.bundle_cfg)
        self.store.delete("agent-a", rel_path="alpha.md")
        self.assertGreater(bundle_generation(self.bundle_cfg), gen_before)
        archived = self.store.bundle_stats()
        self.assertEqual(archived["document_count"], 1)
        self.assertEqual(archived["archived_count"], 1)
        self.assertEqual(archived["document_count"], self.store.audit()["document_count"])
        self.assertEqual(archived["last_updated"], self._newest_log_ts(self.store))

        self.store.restore("agent-a", path="_archive/alpha.md")
        restored = self.store.bundle_stats()
        self.assertEqual(restored["document_count"], 2)
        self.assertEqual(restored["archived_count"], 0)

        self.store.update("agent-a", rel_path="alpha.md", content="Updated.")
        self.store.move("agent-a", from_path="alpha.md", to_path="moved/alpha.md")
        moved = self.store.bundle_stats()
        self.assertEqual(moved["document_count"], 2)
        self.assertEqual(moved["last_updated"], self._newest_log_ts(self.store))

    def test_memo_hit_avoids_rehashing_and_mtime_only_change_is_not_a_content_change(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.", slug="alpha")
        first = self.store.bundle_stats()
        # Second call with unchanged tree/generation is served from the memo
        # without reading any document content.
        with mock.patch.object(
            okf_store, "content_fingerprint", side_effect=AssertionError("memo should be used")
        ):
            self.assertEqual(self.store.bundle_stats(), first)

        # Out-of-band mtime change (git checkout / copy) is caught by the gate,
        # but identical (size, content_sha256) fingerprints prove nothing changed.
        doc = self.base / "b" / "alpha.md"
        st = doc.stat()
        os.utime(doc, (st.st_atime + 100, st.st_mtime + 100))
        with mock.patch.object(
            okf_store, "content_fingerprint", wraps=okf_store.content_fingerprint
        ) as fp:
            self.assertEqual(self.store.bundle_stats(), first)
        self.assertGreaterEqual(fp.call_count, 2)

        # Out-of-band new document (same generation, gate miss) recomputes counts.
        (self.base / "b" / "manual.md").write_text(
            "---\ntype: note\ntitle: Manual\n---\n\nBody.\n", encoding="utf-8"
        )
        self.assertEqual(self.store.bundle_stats()["document_count"], 2)
        # Out-of-band delete is reflected too.
        (self.base / "b" / "manual.md").unlink()
        self.assertEqual(self.store.bundle_stats()["document_count"], 1)

    def test_archived_count_matches_archive_rules(self) -> None:
        archive = self.base / "b" / "_archive"
        archive.mkdir(parents=True)
        (archive / "a.md").write_text("---\ntype: note\ntitle: A\n---\n\nx\n")
        (archive / "b.txt").write_text("not markdown")
        (archive / ".hidden.md").write_text("hidden")
        hidden_dir = archive / ".obsidian"
        hidden_dir.mkdir()
        (hidden_dir / "c.md").write_text("hidden dir")
        self.assertEqual(self.store.bundle_stats()["archived_count"], 1)
        self.assertEqual(len(self.store._iter_archived_docs()), 1)

    def test_last_updated_comes_from_log_not_file_mtime(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.", slug="alpha")
        (self.base / "b" / "log.md").write_text(
            "# Change Log\n\n## 2020-01-02\n\n"
            "- 2020-01-02T03:04:05Z [agent-a] WRITE alpha.md — Alpha\n",
            encoding="utf-8",
        )
        doc = self.base / "b" / "alpha.md"
        os.utime(doc, (2000000000, 2000000000))
        stats = self.store.bundle_stats()
        self.assertEqual(stats["last_updated"], "2020-01-02T03:04:05Z")
        self.assertFalse(stats["log_truncated"])

    def test_log_truncated_is_reported_instead_of_guessing(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.", slug="alpha")
        with mock.patch.object(okf_store, "BUNDLE_STATS_LOG_MAX_BYTES", 80):
            reset_bundle_stats_cache(self.bundle_cfg)
            stats = self.store.bundle_stats()
        self.assertTrue(stats["log_truncated"])
        # Truncated before reaching the entry: no timestamp is guessed.
        self.assertIsNone(stats["last_updated"])
        self.assertEqual(stats["document_count"], 1)

    def test_bundle_stats_shared_with_audit_after_manual_log_heading_only(self) -> None:
        self.store.write("agent-a", title="Alpha", content="One.", slug="alpha")
        (self.base / "b" / "log.md").write_text(
            "# Change Log\n\n## 2024-05-06\n\n* legacy entry without timestamp\n",
            encoding="utf-8",
        )
        stats = self.store.bundle_stats()
        self.assertEqual(stats["last_updated"], "2024-05-06T00:00:00Z")
        self.assertEqual(stats["document_count"], self.store.audit()["document_count"])

    def test_stats_invalidate_after_import_and_revert(self) -> None:
        src = self.base / "src"
        (src / "nested").mkdir(parents=True)
        (src / "one.md").write_text("# One\n\nBody one.\n", encoding="utf-8")
        (src / "nested" / "two.md").write_text("# Two\n\nBody two.\n", encoding="utf-8")
        self.assertEqual(self.store.bundle_stats()["document_count"], 0)

        gen_before = bundle_generation(self.bundle_cfg)
        dry = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(src),
            scope="in",
            dry_run=True,
            import_id="stats-batch",
            allowed_roots=[self.base],
        )
        self.assertTrue(dry["dry_run"])
        self.assertEqual(bundle_generation(self.bundle_cfg), gen_before)
        self.assertEqual(self.store.bundle_stats()["document_count"], 0)

        result = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(src),
            scope="in",
            dry_run=False,
            import_id="stats-batch",
            allowed_roots=[self.base],
        )
        self.assertEqual(len(result["created"]), 2)
        self.assertGreater(bundle_generation(self.bundle_cfg), gen_before)
        stats = self.store.bundle_stats()
        self.assertEqual(stats["document_count"], 2)
        self.assertEqual(stats["document_count"], self.store.audit()["document_count"])
        self.assertEqual(stats["last_updated"], self._newest_log_ts(self.store))

        gen_after_import = bundle_generation(self.bundle_cfg)
        reverted = self.store.revert_import(
            "agent-a", import_id="stats-batch", dry_run=False
        )
        self.assertEqual(len(reverted["archived"]), 2)
        self.assertGreater(bundle_generation(self.bundle_cfg), gen_after_import)
        after_revert = self.store.bundle_stats()
        self.assertEqual(after_revert["document_count"], 0)
        self.assertEqual(after_revert["archived_count"], 2)
        self.assertEqual(
            after_revert["document_count"], self.store.audit()["document_count"]
        )
        self.assertEqual(after_revert["last_updated"], self._newest_log_ts(self.store))


class TestRevisionSnapshots(unittest.TestCase):
    """Issue #49: snapshots before destructive writes + okf_history/restore(revision)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.bundle_cfg = BundleConfig(
            name="revs", path=self.base / "b", description="Revision bundle"
        )
        reset_bundle_stats_cache()
        self.store = OKFStore(self.bundle_cfg)

    def tearDown(self) -> None:
        reset_bundle_stats_cache()
        self._tmp.cleanup()

    def _doc_bytes(self, rel_path: str) -> bytes:
        return (self.store.root / rel_path).read_bytes()

    def _snap_files(self) -> List[Path]:
        rev_root = self.store.root / "_archive" / "revisions"
        if not rev_root.is_dir():
            return []
        return sorted(p for p in rev_root.rglob("*") if p.is_file())

    def test_replace_creates_snapshot_and_history_lists_it(self) -> None:
        written = self.store.write(
            "agent-a", title="Doc", content="Original body.\n", scope="notes"
        )
        self.assertEqual(written["path"], "notes/doc.md")
        self.assertEqual(self.store.history("notes/doc.md")["revisions"], [])
        old_bytes = self._doc_bytes("notes/doc.md")
        old_etag = self.store.read("notes/doc.md")["etag"]

        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            upd = self.store.update(
                "agent-a", rel_path="notes/doc.md", content="Replaced body.\n"
            )
        self.assertTrue(upd["changed"])
        snap = upd["snapshot"]
        self.assertIsNotNone(snap)
        self.assertEqual(snap["reason"], "update-replace")
        self.assertEqual(snap["agent"], "agent-a")
        self.assertEqual(snap["ts"], "2026-12-28T10:00:00Z")
        self.assertTrue(snap["revision"].startswith("20261228T100000Z_"))
        self.assertEqual(
            snap["revision_path"],
            f"_archive/revisions/notes/doc.md/{snap['revision']}.snapshot",
        )
        self.assertEqual(snap["size"], len(old_bytes))
        self.assertEqual(snap["sha256"], hashlib.sha256(old_bytes).hexdigest())
        self.assertEqual(snap["etag"], old_etag)

        # Snapshot holds the exact previous document bytes; sidecar carries metadata.
        snap_abs = self.store.root / snap["revision_path"]
        self.assertEqual(snap_abs.read_bytes(), old_bytes)
        sidecar_path = snap_abs.with_suffix(".json")
        self.assertTrue(sidecar_path.is_file())
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(sidecar.keys()),
            {"path", "ts", "size", "sha256", "agent", "etag", "reason"},
        )
        self.assertEqual(sidecar["path"], "notes/doc.md")
        self.assertEqual(sidecar["reason"], "update-replace")
        self.assertEqual(sidecar["sha256"], snap["sha256"])

        hist = self.store.history("notes/doc.md")
        self.assertEqual(hist["count"], 1)
        self.assertEqual(hist["total"], 1)
        item = hist["revisions"][0]
        for key in ("revision", "revision_path", "ts", "size", "sha256", "etag", "agent", "reason"):
            self.assertEqual(item[key], snap[key])

        page = self.store.read_log_page(limit=20, action="SNAPSHOT")
        self.assertEqual(page["count"], 1)
        entry = page["items"][0]
        self.assertEqual(entry["path"], "notes/doc.md")
        self.assertEqual(entry["to_path"], snap["revision_path"])
        self.assertEqual(entry["reason"], "update-replace")
        self.assertIn(f"[size={snap['size']} sha256={snap['sha256']}]", entry["raw"])

    def test_append_delete_and_overwrite_snapshot_rules(self) -> None:
        self.store.write("agent-a", title="Doc", content="One.\n", scope="notes")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:01Z"):
            appended = self.store.update(
                "agent-a", rel_path="notes/doc.md", content="Two.\n", mode="append"
            )
        self.assertEqual(appended["snapshot"]["reason"], "update-append")
        self.assertEqual(self.store.history("notes/doc.md")["total"], 1)

        # Permanent delete snapshots the removed content.
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:02Z"):
            deleted = self.store.delete("agent-a", rel_path="notes/doc.md", mode="delete")
        self.assertEqual(deleted["snapshot"]["reason"], "delete-permanent")
        self.assertFalse((self.store.root / "notes/doc.md").exists())
        hist = self.store.history("notes/doc.md")
        self.assertEqual(hist["total"], 2)
        newest = hist["revisions"][0]
        self.assertEqual(newest["reason"], "delete-permanent")
        self.assertEqual(newest["revision"], deleted["snapshot"]["revision"])

        # Recreate the document: archiving is itself reversible, so no snapshot;
        # write(overwrite=True) is not in the snapshot reason set either.
        self.store.write(
            "agent-a", title="Doc", content="Recreated body.\n", scope="notes", slug="doc"
        )
        archived = self.store.delete("agent-a", rel_path="notes/doc.md", mode="archive")
        self.assertIsNone(archived["snapshot"])
        self.assertEqual(self.store.history("notes/doc.md")["total"], 2)

        self.store.write(
            "agent-a", title="Doc", content="Second body.\n", scope="notes", slug="doc"
        )
        before = self.store.history("notes/doc.md")["total"]
        self.store.write(
            "agent-a",
            title="Doc",
            content="Overwritten body.\n",
            scope="notes",
            slug="doc",
            overwrite=True,
        )
        self.assertEqual(self.store.history("notes/doc.md")["total"], before)

    def test_noop_update_writes_nothing_and_reports_changed_false(self) -> None:
        self.store.write("agent-a", title="Doc", content="Stable body.\n", scope="notes")
        doc = self.store.read("notes/doc.md")
        hist_before = self.store.history("notes/doc.md")["total"]
        log_before = self.store.read_log_page(limit=100)["total"]

        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            same = self.store.update(
                "agent-a", rel_path="notes/doc.md", content="Stable body.\n"
            )
        self.assertFalse(same["changed"])
        self.assertIsNone(same["snapshot"])
        self.assertEqual(same["etag"], doc["etag"])
        self.assertEqual(same["updated_at"], doc["updated_at"])
        self.assertEqual(self.store.read("notes/doc.md")["etag"], doc["etag"])
        self.assertEqual(self.store.history("notes/doc.md")["total"], hist_before)
        self.assertEqual(self.store.read_log_page(limit=100)["total"], log_before)
        self.assertEqual(self._snap_files(), [])

        preview = self.store.update(
            "agent-a", rel_path="notes/doc.md", content="Stable body.\n", dry_run=True
        )
        self.assertFalse(preview["changed"])
        self.assertIsNone(preview["snapshot"])
        self.assertEqual(preview["etag"], doc["etag"])

    def test_restore_revision_round_trip_body_log_index_and_etag(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T09:00:00Z"):
            self.store.write("agent-a", title="Doc", content="Original body.\n", scope="notes")
        original = self.store.read("notes/doc.md")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            upd = self.store.update(
                "agent-a",
                rel_path="notes/doc.md",
                content="New body.\n",
                title="New title",
            )
        rev_id = upd["snapshot"]["revision"]
        current_before = self.store.read("notes/doc.md")
        current_before_sha = hashlib.sha256(self._doc_bytes("notes/doc.md")).hexdigest()

        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T11:00:00Z"):
            res = self.store.restore_revision(
                "agent-b", rel_path="notes/doc.md", revision="latest", overwrite=True
            )
        self.assertEqual(res["action"], "restore_revision")
        self.assertEqual(res["revision"], rev_id)
        self.assertEqual(res["from_path"], upd["snapshot"]["revision_path"])
        self.assertTrue(res["overwritten"])
        self.assertEqual(res["snapshot"]["reason"], "restore-overwrite")
        self.assertEqual(res["updated_at"], "2026-12-28T11:00:00Z")
        self.assertTrue(res["index_updated"])

        live = self.store.read("notes/doc.md")
        # Body and frontmatter match the snapshot, excluding updated_at.
        self.assertEqual(live["body"], original["body"])
        fm_live = {k: v for k, v in live["frontmatter"].items() if k != "updated_at"}
        fm_orig = {k: v for k, v in original["frontmatter"].items() if k != "updated_at"}
        self.assertEqual(fm_live, fm_orig)
        self.assertEqual(live["frontmatter"]["created_at"], "2026-12-28T09:00:00Z")
        self.assertEqual(live["frontmatter"]["updated_at"], "2026-12-28T11:00:00Z")
        self.assertEqual(res["etag"], live["etag"])
        live_bytes = self._doc_bytes("notes/doc.md")
        self.assertEqual(res["size"], len(live_bytes))
        self.assertEqual(res["sha256"], hashlib.sha256(live_bytes).hexdigest())
        self.assertNotEqual(live["etag"], current_before["etag"])

        # The overwritten content was snapshotted first.
        hist = self.store.history("notes/doc.md")
        self.assertEqual(hist["total"], 2)
        newest = hist["revisions"][0]
        self.assertEqual(newest["reason"], "restore-overwrite")
        self.assertEqual(newest["revision"], res["snapshot"]["revision"])
        self.assertEqual(newest["sha256"], current_before_sha)

        # RESTORE log entry: structuring + fingerprint.
        restores = self.store.read_log_page(limit=20, action="RESTORE")
        self.assertEqual(restores["count"], 1)
        item = restores["items"][0]
        self.assertEqual(item["from_path"], upd["snapshot"]["revision_path"])
        self.assertEqual(item["to_path"], "notes/doc.md")
        self.assertEqual(item["path"], "notes/doc.md")
        self.assertEqual(item["reason"], f"revision {rev_id}")
        self.assertIn(f"[size={res['size']} sha256={res['sha256']}]", item["raw"])

    def test_restore_revision_guards_conflict_stale_and_missing_doc(self) -> None:
        self.store.write("agent-a", title="Doc", content="Original.\n", scope="notes")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            upd = self.store.update("agent-a", rel_path="notes/doc.md", content="Changed.\n")
        rev_id = upd["snapshot"]["revision"]
        live = self.store.read("notes/doc.md")

        # Existing destination without overwrite or expected_etag -> conflict.
        with self.assertRaises(OKFConflictError) as cm:
            self.store.restore_revision("agent-a", rel_path="notes/doc.md", revision=rev_id)
        self.assertIn("Destination already exists", str(cm.exception))
        self.assertEqual(self.store.read("notes/doc.md")["etag"], live["etag"])
        self.assertEqual(self.store.history("notes/doc.md")["total"], 1)

        # Stale expected_etag -> stale_version, nothing written.
        with self.assertRaises(OKFStaleVersionError):
            self.store.restore_revision(
                "agent-a",
                rel_path="notes/doc.md",
                revision=rev_id,
                expected_etag="sha256:0000000000000000",
            )
        self.assertEqual(self.store.read("notes/doc.md")["etag"], live["etag"])

        # Matching expected_etag is enough (overwrite left False).
        ok = self.store.restore_revision(
            "agent-a", rel_path="notes/doc.md", revision=rev_id, expected_etag=live["etag"]
        )
        self.assertTrue(ok["overwritten"])
        self.assertIn("Original.", self.store.read("notes/doc.md")["body"])

        # Unknown revision / reserved path / archived path errors.
        with self.assertRaises(OKFNotFoundError):
            self.store.restore_revision(
                "agent-a", rel_path="notes/doc.md", revision="nope", overwrite=True
            )
        with self.assertRaises(OKFSecurityError):
            self.store.restore_revision(
                "agent-a", rel_path="index.md", revision=rev_id, overwrite=True
            )
        with self.assertRaises(OKFError):
            self.store.restore_revision(
                "agent-a", rel_path="_archive/notes/doc.md", revision=rev_id, overwrite=True
            )

        # Permanent delete then restore the original revision: no conflict, no overwrite snapshot.
        self.store.delete("agent-a", rel_path="notes/doc.md", mode="delete")
        self.assertFalse((self.store.root / "notes/doc.md").exists())
        with self.assertRaises(OKFStaleVersionError):
            self.store.restore_revision(
                "agent-a",
                rel_path="notes/doc.md",
                revision=rev_id,
                expected_etag=live["etag"],
            )
        recreated = self.store.restore_revision(
            "agent-a", rel_path="notes/doc.md", revision=rev_id
        )
        self.assertFalse(recreated["overwritten"])
        self.assertIsNone(recreated["snapshot"])
        self.assertIn("Original.", self.store.read("notes/doc.md")["body"])

    def test_retention_prunes_oldest_per_path(self) -> None:
        store = OKFStore(self.bundle_cfg, revisions_keep=3)
        store.write("agent-a", title="Doc", content="Init.\n", scope="notes")
        store.write("agent-a", title="Other", content="Other.\n", scope="notes")
        for i in range(5):
            with mock.patch(
                "okf_store._utc_now_iso", return_value=f"2026-12-28T10:00:0{i}Z"
            ):
                store.update("agent-a", rel_path="notes/doc.md", content=f"Body {i}.\n")
        hist = store.history("notes/doc.md")
        self.assertEqual(hist["total"], 3)
        self.assertEqual(hist["count"], 3)
        self.assertEqual(
            [item["ts"] for item in hist["revisions"]],
            ["2026-12-28T10:00:04Z", "2026-12-28T10:00:03Z", "2026-12-28T10:00:02Z"],
        )
        rev_dir = store.root / "_archive/revisions/notes/doc.md"
        self.assertEqual(len(list(rev_dir.glob("*.snapshot"))), 3)
        self.assertEqual(len(list(rev_dir.glob("*.json"))), 3)

        # Bundle-level count cap prunes oldest across paths.
        with mock.patch.object(okf_store, "REVISIONS_BUNDLE_MAX_COUNT", 4):
            with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T11:00:00Z"):
                store.update("agent-a", rel_path="notes/other.md", content="Other two.\n")
                store.update("agent-a", rel_path="notes/other.md", content="Other three.\n")
            all_items = store._all_revisions()
            self.assertEqual(len(all_items), 4)
            self.assertTrue(all(item["revision_path"].endswith(".snapshot") for item in all_items))
            self.assertEqual(store.history("notes/other.md")["total"], 2)
            self.assertEqual(store.history("notes/doc.md")["total"], 2)

        # Bundle-level byte cap keeps the newest snapshot and prunes older ones.
        big_store_root = self.base / "b_bytes"
        big_store = OKFStore(
            BundleConfig(name="bytes", path=big_store_root, description="Bytes"), revisions_keep=10
        )
        big_store.write("agent-a", title="Big", content="x" * 400 + "\n", scope="b")
        with mock.patch.object(okf_store, "REVISIONS_BUNDLE_MAX_BYTES", 600):
            with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T12:00:00Z"):
                big_store.update("agent-a", rel_path="b/big.md", content="y" * 400 + "\n")
            with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T12:00:01Z"):
                upd2 = big_store.update(
                    "agent-a", rel_path="b/big.md", content="z" * 400 + "\n"
                )
            items = big_store._all_revisions()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["revision"], upd2["snapshot"]["revision"])

    def test_revisions_keep_zero_disables_snapshots(self) -> None:
        store = OKFStore(self.bundle_cfg, revisions_keep=0)
        store.write("agent-a", title="Doc", content="One.\n", scope="notes")
        upd = store.update("agent-a", rel_path="notes/doc.md", content="Two.\n")
        self.assertIsNone(upd["snapshot"])
        self.assertTrue(upd["changed"])
        self.assertEqual(store.history("notes/doc.md")["revisions"], [])
        self.assertFalse((store.root / "_archive" / "revisions").exists())
        self.store = store

    def test_snapshots_invisible_to_search_audit_stats_and_browse(self) -> None:
        self.store.write(
            "agent-a",
            title="Doc",
            content="UNIQUESNAPSHOTMARKER original body.\n",
            scope="notes",
        )
        self.store.write("agent-a", title="Linker", content="See [Doc](doc.md).\n", scope="notes")
        self.store.update(
            "agent-a", rel_path="notes/doc.md", content="Fresh live body.\n"
        )
        self.assertEqual(self.store.search("UNIQUESNAPSHOTMARKER"), [])
        stats = self.store.bundle_stats()
        self.assertEqual(stats["document_count"], 2)
        self.assertEqual(stats["archived_count"], 0)
        report = self.store.audit()
        self.assertEqual(report["document_count"], 2)
        self.assertEqual(report["broken_links"], [])
        self.assertEqual(report["stale_links_to_archive"], [])
        serialized = json.dumps(report)
        self.assertNotIn("_archive/revisions", serialized)
        browse = self.store.browse()
        for doc in browse["documents"]:
            self.assertNotIn("_archive/revisions", doc["path"])
        self.assertNotIn("UNIQUESNAPSHOTMARKER", json.dumps(browse))
        self.assertTrue(self._snap_files())

        # Permanent delete: snapshot exists, archived_count still excludes it.
        self.store.delete("agent-a", rel_path="notes/doc.md", mode="delete")
        stats2 = self.store.bundle_stats()
        self.assertEqual(stats2["document_count"], 1)
        self.assertEqual(stats2["archived_count"], 0)

    def test_history_and_restore_reject_archive_paths_and_tolerate_bad_sidecar(self) -> None:
        self.store.write("agent-a", title="Doc", content="One.\n", scope="notes")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            upd = self.store.update("agent-a", rel_path="notes/doc.md", content="Two.\n")
        snap = upd["snapshot"]
        with self.assertRaises(OKFError):
            self.store.history("_archive/notes/doc.md")
        with self.assertRaises(OKFError):
            self.store.restore("agent-a", path="_archive/revisions/notes/doc.md")

        # A missing or corrupt sidecar never hides an existing snapshot.
        sidecar = (self.store.root / snap["revision_path"]).with_suffix(".json")
        sidecar.write_text("{not json", encoding="utf-8")
        hist = self.store.history("notes/doc.md")
        self.assertEqual(hist["count"], 1)
        item = hist["revisions"][0]
        self.assertEqual(item["revision"], snap["revision"])
        self.assertEqual(item["sha256"], snap["sha256"])
        self.assertEqual(item["size"], snap["size"])
        self.assertEqual(item["ts"], "2026-12-28T10:00:00Z")
        self.assertIsNone(item["reason"])
        sidecar.unlink()
        self.assertEqual(self.store.history("notes/doc.md")["count"], 1)

        # limit is clamped 1..100 and pages newest first.
        limited = self.store.history("notes/doc.md", limit=0)
        self.assertEqual(limited["limit"], 1)
        with self.assertRaises(OKFError):
            self.store.history("notes/doc.md", limit="many")  # type: ignore[arg-type]

    def test_dry_run_update_predicts_snapshot_without_writing_it(self) -> None:
        self.store.write("agent-a", title="Doc", content="One.\n", scope="notes")
        before_files = self._snap_files()
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            preview = self.store.update(
                "agent-a", rel_path="notes/doc.md", content="Two.\n", dry_run=True
            )
            self.assertEqual(self._snap_files(), before_files)
            self.assertTrue(preview["dry_run"])
            self.assertTrue(preview["changed"])
            self.assertIsNotNone(preview["snapshot"])
            real = self.store.update("agent-a", rel_path="notes/doc.md", content="Two.\n")
        self.assertEqual(
            {k: v for k, v in preview.items() if k != "dry_run"},
            {k: v for k, v in real.items() if k != "dry_run"},
        )
        self.assertEqual(real["snapshot"], preview["snapshot"])
        self.assertTrue((self.store.root / real["snapshot"]["revision_path"]).is_file())


class TestLifecycleProvenance(unittest.TestCase):
    """Issue #48: lifecycle/provenance frontmatter API + restore status semantics."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.bundle_cfg = BundleConfig(
            name="life", path=self.base / "b", description="Lifecycle bundle"
        )
        reset_bundle_stats_cache()
        self.store = OKFStore(self.bundle_cfg)

    def tearDown(self) -> None:
        reset_bundle_stats_cache()
        self._tmp.cleanup()

    def test_write_stores_lifecycle_and_provenance_fields(self) -> None:
        ts = "2026-12-28T10:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=ts):
            res = self.store.write(
                "agent-a",
                title="Lifecycle Doc",
                content="Alpha body.\n",
                scope="notes",
                status="draft",
                verified={"by": "human:reviewer", "at": "2026-12-28T09:00:00Z"},
                stale_after="2027-01-31",
                superseded_by="notes/next.md",
                verify=True,
            )
        self.assertEqual(res["path"], "notes/lifecycle-doc.md")
        fm = res["frontmatter"]
        self.assertEqual(fm["status"], "draft")
        # generated is always server-set from caller identity + server clock.
        self.assertEqual(fm["generated"], {"by": "process:agent-a", "at": ts})
        self.assertEqual(fm["created_at"], ts)
        self.assertEqual(fm["updated_at"], ts)
        self.assertEqual(
            fm["verified"],
            [
                {"by": "human:reviewer", "at": "2026-12-28T09:00:00Z"},
                {"by": "process:agent-a", "at": ts},
            ],
        )
        self.assertEqual(fm["stale_after"], "2027-01-31")
        self.assertEqual(fm["superseded_by"], "notes/next.md")

        stored = self.store.read("notes/lifecycle-doc.md")["frontmatter"]
        self.assertEqual(stored["status"], "draft")
        self.assertEqual(stored["generated"], {"by": "process:agent-a", "at": ts})
        self.assertEqual(stored["verified"], fm["verified"])
        self.assertEqual(stored["stale_after"], "2027-01-31")
        self.assertEqual(stored["superseded_by"], "notes/next.md")
        # Response echo matches what is on disk.
        self.assertEqual(res["frontmatter"], stored)

        # No lifecycle arguments: no status/verified/stale_after/superseded_by keys,
        # but generated is still set on create. Verified list input is normalized.
        with mock.patch("okf_store._utc_now_iso", return_value=ts):
            plain = self.store.write(
                "agent-b",
                title="Plain Doc",
                content="Beta.\n",
                verified=[
                    {"by": "process:nightly", "at": "2026-12-28T08:00:00+02:00"},
                    {"by": "team:arch"},
                ],
                stale_after="2027-02-01T12:00:00Z",
            )
        pfm = plain["frontmatter"]
        self.assertNotIn("status", pfm)
        self.assertNotIn("superseded_by", pfm)
        self.assertEqual(pfm["generated"], {"by": "process:agent-b", "at": ts})
        self.assertEqual(
            pfm["verified"],
            [
                {"by": "process:nightly", "at": "2026-12-28T08:00:00+02:00"},
                {"by": "team:arch", "at": ts},
            ],
        )
        self.assertEqual(pfm["stale_after"], "2027-02-01T12:00:00Z")

    def test_update_sets_replaces_clears_lifecycle_fields_and_verify_appends(self) -> None:
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            self.store.write("agent-a", title="Doc", content="Body.\n", scope="notes")

        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T11:00:00Z"):
            upd = self.store.update(
                "agent-b",
                rel_path="notes/doc.md",
                status="draft",
                verified={"by": "human:reviewer", "at": "2026-12-28T10:30:00Z"},
                stale_after="2027-01-01",
                superseded_by="notes/replacement.md",
            )
        fm = upd["frontmatter"]
        self.assertEqual(fm["status"], "draft")
        self.assertEqual(fm["stale_after"], "2027-01-01")
        self.assertEqual(fm["superseded_by"], "notes/replacement.md")
        self.assertEqual(
            fm["verified"], [{"by": "human:reviewer", "at": "2026-12-28T10:30:00Z"}]
        )
        # Metadata-only update: generated stays as created by agent-a.
        self.assertEqual(
            fm["generated"], {"by": "process:agent-a", "at": "2026-12-28T10:00:00Z"}
        )

        # verify=True appends an event from caller identity + server clock.
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T12:00:00Z"):
            ver = self.store.update("agent-b", rel_path="notes/doc.md", verify=True)
        self.assertEqual(
            ver["frontmatter"]["verified"],
            [
                {"by": "human:reviewer", "at": "2026-12-28T10:30:00Z"},
                {"by": "process:agent-b", "at": "2026-12-28T12:00:00Z"},
            ],
        )
        # verified= replaces the whole list; [] clears the key.
        replaced = self.store.update(
            "agent-b",
            rel_path="notes/doc.md",
            verified=[{"by": "human:reviewer", "at": "2026-12-28T12:30:00Z"}],
        )
        self.assertEqual(
            replaced["frontmatter"]["verified"],
            [{"by": "human:reviewer", "at": "2026-12-28T12:30:00Z"}],
        )
        cleared_verified = self.store.update("agent-b", rel_path="notes/doc.md", verified=[])
        self.assertNotIn("verified", cleared_verified["frontmatter"])

        # Empty strings clear status / stale_after / superseded_by.
        cleared = self.store.update(
            "agent-b",
            rel_path="notes/doc.md",
            status="",
            stale_after="",
            superseded_by="",
        )
        cfm = cleared["frontmatter"]
        self.assertNotIn("status", cfm)
        self.assertNotIn("stale_after", cfm)
        self.assertNotIn("superseded_by", cfm)
        # Explicit status: stable is stored (semantically equal to absent but present).
        stable = self.store.update("agent-b", rel_path="notes/doc.md", status="stable")
        self.assertEqual(stable["frontmatter"]["status"], "stable")
        deprecated = self.store.update("agent-b", rel_path="notes/doc.md", status="deprecated")
        self.assertEqual(deprecated["frontmatter"]["status"], "deprecated")

        stored = self.store.read("notes/doc.md")["frontmatter"]
        self.assertEqual(stored["status"], "deprecated")

    def test_validation_errors_for_bad_shapes_leave_document_unchanged(self) -> None:
        self.store.write("agent-a", title="Doc", content="Body.\n", scope="notes")
        before = (self.store.root / "notes/doc.md").read_bytes()

        bad_updates = [
            {"status": "archived"},
            {"status": "bogus"},
            {"status": 5},
            {"verified": "human:reviewer"},
            {"verified": [{"at": "2026-12-28T10:00:00Z"}]},
            {"verified": {"by": "human:reviewer", "at": "yesterday"}},
            {"verified": {"by": "human:reviewer", "at": "2026-12-28T10:00:00"}},
            {"verified": {"by": "human:reviewer", "extra": 1}},
            {"verified": {"by": "not an actor", "at": "2026-12-28T10:00:00Z"}},
            {"stale_after": "soon"},
            {"stale_after": "2026-13-40"},
            {"stale_after": "2027-01-01T10:00:00"},
            {"stale_after": True},
            {"stale_after": 20270101},
            {"superseded_by": ["a.md"]},
            {"superseded_by": 12},
            {"superseded_by": "../outside.md"},
            {"superseded_by": "a b.md"},
            {"verify": "2026-12-28T10:00:00Z"},
        ]
        for kwargs in bad_updates:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(OKFError):
                    self.store.update("agent-b", rel_path="notes/doc.md", **kwargs)
        self.assertEqual((self.store.root / "notes/doc.md").read_bytes(), before)

        bad_writes = [
            {"status": "archived"},
            {"status": "unknown"},
            {"verified": [{"by": ""}]},
            {"verified": [{"by": "human:reviewer", "at": "not-a-time"}]},
            {"stale_after": "not-a-date"},
            {"stale_after": ["2027-01-01"]},
            {"superseded_by": ["a.md"]},
            {"verify": 1},
        ]
        for kwargs in bad_writes:
            with self.subTest(write_kwargs=kwargs):
                with self.assertRaises(OKFError):
                    self.store.write("agent-b", title="Bad", content="x", **kwargs)
        self.assertFalse((self.store.root / "bad.md").exists())

        # Error messages for archived status are explicit about the reserved value.
        with self.assertRaises(OKFError) as ctx:
            self.store.update("agent-b", rel_path="notes/doc.md", status="archived")
        self.assertIn("archived", str(ctx.exception))

    def test_generated_bumped_only_on_meaningful_body_change(self) -> None:
        t0 = "2026-12-28T09:00:00Z"
        t1 = "2026-12-28T10:00:00Z"
        t2 = "2026-12-28T11:00:00Z"
        t3 = "2026-12-28T12:00:00Z"
        t4 = "2026-12-28T13:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=t0):
            written = self.store.write(
                "agent-a", title="Doc", content="Body text.\n", scope="notes"
            )
        self.assertEqual(written["frontmatter"]["generated"], {"by": "process:agent-a", "at": t0})

        # No-op update and metadata-only update keep generated untouched.
        with mock.patch("okf_store._utc_now_iso", return_value=t1):
            same = self.store.update(
                "agent-b", rel_path="notes/doc.md", content="Body text.\n"
            )
        self.assertFalse(same["changed"])
        self.assertEqual(same["frontmatter"]["generated"], {"by": "process:agent-a", "at": t0})
        with mock.patch("okf_store._utc_now_iso", return_value=t2):
            meta = self.store.update("agent-b", rel_path="notes/doc.md", title="Renamed")
        self.assertEqual(meta["frontmatter"]["generated"], {"by": "process:agent-a", "at": t0})

        # Whitespace-only edit: updated_at bumps, generated stays put (§5.2/§5.3).
        with mock.patch("okf_store._utc_now_iso", return_value=t3):
            ws = self.store.update(
                "agent-b", rel_path="notes/doc.md", content="# Doc\n\n  Body   text.  \n\n"
            )
        self.assertTrue(ws["changed"])
        self.assertEqual(ws["updated_at"], t3)
        self.assertEqual(ws["frontmatter"]["updated_at"], t3)
        self.assertEqual(ws["frontmatter"]["generated"], {"by": "process:agent-a", "at": t0})
        self.assertEqual(
            self.store.read("notes/doc.md")["frontmatter"]["generated"],
            {"by": "process:agent-a", "at": t0},
        )

        # Real content change by another agent bumps generated.at and generated.by.
        with mock.patch("okf_store._utc_now_iso", return_value=t4):
            real = self.store.update(
                "agent-b", rel_path="notes/doc.md", content="Completely new body.\n"
            )
        self.assertTrue(real["changed"])
        self.assertEqual(real["frontmatter"]["generated"], {"by": "process:agent-b", "at": t4})
        stored = self.store.read("notes/doc.md")["frontmatter"]
        self.assertEqual(stored["generated"], {"by": "process:agent-b", "at": t4})

        # Appending meaningful content also bumps generated.at.
        t5 = "2026-12-28T14:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=t5):
            app = self.store.update(
                "agent-c", rel_path="notes/doc.md", content="Extra paragraph.\n", mode="append"
            )
        self.assertEqual(app["frontmatter"]["generated"], {"by": "process:agent-c", "at": t5})

    def test_archive_restore_status_round_trip_for_explicit_and_absent_status(self) -> None:
        # Explicit draft status.
        self.store.write(
            "agent-a",
            title="Draft Doc",
            content="Draft.\n",
            scope="notes",
            status="draft",
            superseded_by="notes/next.md",
        )
        archived = self.store.delete("agent-a", rel_path="notes/draft-doc.md", mode="archive")
        self.assertEqual(archived["archived_to"], "_archive/notes/draft-doc.md")
        arch_fm = self.store.read("_archive/notes/draft-doc.md")["frontmatter"]
        self.assertEqual(arch_fm["status"], "archived")
        self.assertEqual(arch_fm["archived_from_status"], "draft")

        restored = self.store.restore("agent-b", path="_archive/notes/draft-doc.md")
        self.assertEqual(restored["status"], "draft")
        live_fm = self.store.read("notes/draft-doc.md")["frontmatter"]
        self.assertEqual(live_fm["status"], "draft")
        self.assertNotIn("archived_from_status", live_fm)
        self.assertNotIn("archived_at", live_fm)
        self.assertEqual(live_fm["superseded_by"], "notes/next.md")
        self.assertEqual(live_fm["generated"], {"by": "process:agent-a", "at": live_fm["created_at"]})

        # Explicit stable status is remembered as set.
        self.store.write(
            "agent-a", title="Stable Doc", content="Stable.\n", scope="notes", status="stable"
        )
        self.store.delete("agent-a", rel_path="notes/stable-doc.md", mode="archive")
        arch_stable = self.store.read("_archive/notes/stable-doc.md")["frontmatter"]
        self.assertEqual(arch_stable["archived_from_status"], "stable")
        self.store.restore("agent-a", path="_archive/notes/stable-doc.md")
        stable_fm = self.store.read("notes/stable-doc.md")["frontmatter"]
        self.assertEqual(stable_fm["status"], "stable")

        # No status set: archived copy has no archived_from_status and restore
        # removes the status key entirely (never writes status: stable).
        self.store.write("agent-a", title="Plain Doc", content="Plain.\n", scope="notes")
        self.store.delete("agent-a", rel_path="notes/plain-doc.md", mode="archive")
        arch_plain = self.store.read("_archive/notes/plain-doc.md")["frontmatter"]
        self.assertEqual(arch_plain["status"], "archived")
        self.assertNotIn("archived_from_status", arch_plain)
        restored_plain = self.store.restore("agent-a", path="_archive/notes/plain-doc.md")
        plain_fm = self.store.read("notes/plain-doc.md")["frontmatter"]
        self.assertNotIn("status", plain_fm)
        self.assertNotIn("archived_from_status", plain_fm)
        self.assertEqual(restored_plain["status"], "stable")

    def test_import_generated_block_and_overwrite_semantics(self) -> None:
        vault = self.base / "vault"
        vault.mkdir()
        src = vault / "note.md"
        src.write_text(
            "---\ntitle: Imported\ntype: note\nverified: forged\nstale_after: '1999-01-01'\n"
            "status: archived\narchived_from_status: draft\n---\n\nImported body.\n",
            encoding="utf-8",
        )
        os.utime(src, (1704164645.0, 1704164645.0))
        plan = self.store.import_markdown_folder(
            "agent-a",
            source_dir=str(vault),
            scope="imp",
            dry_run=False,
            import_id="gen-1",
            allowed_roots=[vault],
        )
        built_fm = self.store.read("imp/note.md")["frontmatter"]
        self.assertEqual(
            built_fm["generated"], {"by": "process:agent-a", "at": "2024-01-02T03:04:05Z"}
        )
        for forbidden in ("status", "archived_from_status", "verified", "stale_after"):
            self.assertNotIn(forbidden, built_fm)
        self.assertTrue(
            {"verified", "stale_after", "status", "archived_from_status"}.issubset(
                set(plan["created"][0]["stripped_keys"])
            )
        )

        # Overwriting with an unchanged body keeps the existing generated block.
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"):
            self.store.import_markdown_folder(
                "agent-b",
                source_dir=str(vault),
                scope="imp",
                overwrite=True,
                dry_run=False,
                import_id="gen-2",
                allowed_roots=[vault],
            )
        self.assertEqual(
            self.store.read("imp/note.md")["frontmatter"]["generated"],
            {"by": "process:agent-a", "at": "2024-01-02T03:04:05Z"},
        )

        # Overwriting with a meaningfully changed body bumps generated from the caller.
        src.write_text("---\ntitle: Imported\ntype: note\n---\n\nChanged body.\n", encoding="utf-8")
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-28T11:00:00Z"):
            self.store.import_markdown_folder(
                "agent-b",
                source_dir=str(vault),
                scope="imp",
                overwrite=True,
                dry_run=False,
                import_id="gen-3",
                allowed_roots=[vault],
            )
        self.assertEqual(
            self.store.read("imp/note.md")["frontmatter"]["generated"],
            {"by": "process:agent-b", "at": "2026-12-28T11:00:00Z"},
        )

    def test_audit_flags_live_archive_markers_and_ignores_valid_lifecycle(self) -> None:
        ts = "2026-12-28T10:00:00Z"
        with mock.patch("okf_store._utc_now_iso", return_value=ts):
            self.store.write(
                "agent-a",
                title="Valid Lifecycle",
                content="Body.\n",
                description="Valid doc.",
                status="draft",
                verified={"by": "human:reviewer", "at": ts},
                stale_after="2027-01-01",
                superseded_by="notes/next.md",
                verify=True,
            )
        report = self.store.audit()
        issues = [i for i in report["frontmatter_issues"] if i["path"] == "valid-lifecycle.md"]
        self.assertEqual(issues, [])

        # Hand-written invalid live documents carrying archive markers are flagged.
        (self.store.root / "bad-archived.md").write_text(
            "---\ntype: note\ntitle: Bad\nstatus: archived\narchived_from_status: draft\n"
            "created_at: '2026-01-01T00:00:00Z'\nupdated_at: '2026-01-01T00:00:00Z'\n---\n\nBody.\n",
            encoding="utf-8",
        )
        strict = self.store.audit()
        bad = {
            i["issue"]
            for i in strict["frontmatter_issues"]
            if i["path"] == "bad-archived.md"
        }
        self.assertIn("archived_status_on_live_document", bad)
        self.assertIn("archived_from_status_on_live_document", bad)
        self.assertTrue(all(i["severity"] == "warning" for i in strict["frontmatter_issues"] if i["path"] == "bad-archived.md"))
        relaxed = self.store.audit(strict_frontmatter=False)
        bad_relaxed = {
            i["issue"] for i in relaxed["frontmatter_issues"] if i["path"] == "bad-archived.md"
        }
        self.assertEqual(bad, bad_relaxed)

        # After archiving + restoring the valid doc, audit is clean again.
        self.store.delete("agent-a", rel_path="valid-lifecycle.md", mode="archive")
        self.store.restore("agent-a", path="_archive/valid-lifecycle.md")
        post = [
            i
            for i in self.store.audit()["frontmatter_issues"]
            if i["path"] == "valid-lifecycle.md"
        ]
        self.assertEqual(post, [])


class TestSearchLifecycleFilters(unittest.TestCase):
    """Issue #50: okf_search status/current + updated_since/updated_before filters."""

    def setUp(self) -> None:
        import calendar

        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.bundle_cfg = BundleConfig(name="srch", path=self.base / "b", description="Search")
        reset_bundle_stats_cache()
        self.store = OKFStore(self.bundle_cfg)
        self.root = self.bundle_cfg.path

        # Raw documents written out-of-band keep absent/unknown status values,
        # timezone offsets and legacy (timestamp-less) frontmatter realistic.
        self._raw_doc(
            "notes/stable-explicit.md",
            "type: note\ntitle: Stable Explicit\ntags: [ops]\nstatus: stable\n"
            "updated_at: '2026-11-01T10:00:00Z'\n",
            "Kumiankka explicit stable note.\n",
        )
        self._raw_doc(
            "notes/no-status.md",
            "type: note\ntitle: No Status\ntags: [ops]\n"
            "updated_at: '2026-11-10T10:00:00Z'\n",
            "Kumiankka note without a status key.\n",
        )
        self._raw_doc(
            "notes/draft-old.md",
            "type: note\ntitle: Draft Old\ntags: [ops]\nstatus: draft\n"
            "updated_at: '2026-10-01T08:00:00Z'\n",
            "Kumiankka draft note.\n",
        )
        self._raw_doc(
            "notes/deprecated-superseded.md",
            "type: decision\ntitle: Deprecated Superseded\ntags: [ops]\nstatus: deprecated\n"
            "superseded_by: notes/stable-explicit.md\n"
            "updated_at: '2026-12-01T12:00:00+02:00'\n",
            "Kumiankka deprecated note.\n",
        )
        # Unknown stored status value (§11.2): never stable, never current.
        self._raw_doc(
            "notes/unknown-status.md",
            "type: note\ntitle: Unknown Status\ntags: [ops]\nstatus: Reference\n"
            "updated_at: '2026-11-15T00:00:00Z'\n",
            "Kumiankka note with an unknown status.\n",
        )
        self._raw_doc(
            "guides/boundary-midnight.md",
            "type: guide\ntitle: Boundary Midnight\ntags: [ops]\nstatus: stable\n"
            "updated_at: '2026-11-10T00:00:00Z'\n",
            "Kumiankka boundary note at midnight.\n",
        )
        legacy = self._raw_doc(
            "legacy/legacy-mtime.md",
            "type: note\ntitle: Legacy No Timestamps\ntags: [ops]\n",
            "Kumiankka legacy body without timestamps.\n",
        )
        # 2026-11-20T00:00:00Z becomes the effective updated_at via mtime fallback.
        epoch = calendar.timegm((2026, 11, 20, 0, 0, 0, 0, 0, 0))
        os.utime(legacy, (epoch, epoch))

        # Archived document: status becomes archived and lives under _archive/.
        with mock.patch("okf_store._utc_now_iso", return_value="2026-12-05T10:00:00Z"):
            self.store.write(
                "agent-a",
                title="Archivable Draft",
                content="Kumiankka archivable draft.\n",
                scope="notes",
                slug="archivable",
                tags=["ops"],
                status="draft",
            )
            self.store.delete(
                "agent-a", rel_path="notes/archivable.md", mode="archive", reason="done"
            )

        self.live_paths = {
            "notes/stable-explicit.md",
            "notes/no-status.md",
            "notes/draft-old.md",
            "notes/deprecated-superseded.md",
            "notes/unknown-status.md",
            "guides/boundary-midnight.md",
            "legacy/legacy-mtime.md",
        }
        self.archived_path = "_archive/notes/archivable.md"
        self.stable_paths = {
            "notes/stable-explicit.md",
            "notes/no-status.md",
            "guides/boundary-midnight.md",
            "legacy/legacy-mtime.md",
        }

    def tearDown(self) -> None:
        reset_bundle_stats_cache()
        self._tmp.cleanup()

    def _raw_doc(self, rel: str, frontmatter: str, body: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"---\n{frontmatter}---\n\n{body}", encoding="utf-8")
        return path

    def _hits(self, query: str = "kumiankka", **kwargs) -> dict:
        return {h["path"]: h for h in self.store.search(query, **kwargs)}

    def test_status_filter_matches_effective_status(self) -> None:
        all_hits = self._hits()
        # Without a filter the result set is unchanged (all non-archived docs).
        self.assertEqual(set(all_hits), self.live_paths)

        stable = self._hits(status="stable")
        self.assertEqual(set(stable), self.stable_paths)
        # Explicit stable and an absent status key both count as stable.
        self.assertEqual(stable["notes/stable-explicit.md"]["status"], "stable")
        self.assertIsNone(stable["notes/no-status.md"]["status"])
        # Unknown stored status values are NOT stable; raw value stays visible.
        self.assertNotIn("notes/unknown-status.md", stable)
        self.assertEqual(all_hits["notes/unknown-status.md"]["status"], "Reference")
        self.assertNotIn("notes/draft-old.md", stable)
        self.assertNotIn("notes/deprecated-superseded.md", stable)

        draft = self._hits(status="draft")
        self.assertEqual(set(draft), {"notes/draft-old.md"})
        self.assertEqual(draft["notes/draft-old.md"]["status"], "draft")

        deprecated = self._hits(status="deprecated")
        self.assertEqual(set(deprecated), {"notes/deprecated-superseded.md"})
        self.assertEqual(deprecated["notes/deprecated-superseded.md"]["status"], "deprecated")
        # Raw superseded_by is exposed so clients can follow the replacement.
        self.assertEqual(
            deprecated["notes/deprecated-superseded.md"]["superseded_by"],
            "notes/stable-explicit.md",
        )
        self.assertIsNone(all_hits["notes/stable-explicit.md"]["superseded_by"])

        # Comma-separated list is a union; case and surrounding spaces are tolerated.
        self.assertEqual(set(self._hits(status="draft,stable")), self.stable_paths | {"notes/draft-old.md"})
        self.assertEqual(
            set(self._hits(status=" Draft , stable ")), self.stable_paths | {"notes/draft-old.md"}
        )
        # Blank status means no filter at all.
        self.assertEqual(set(self._hits(status="")), self.live_paths)
        self.assertEqual(set(self._hits(status="   ")), self.live_paths)

        # Existing hit fields are untouched (additive change).
        hit = all_hits["notes/stable-explicit.md"]
        for key in (
            "bundle",
            "path",
            "type",
            "title",
            "description",
            "tags",
            "updated_at",
            "updated_at_source",
            "archived",
            "snippet",
            "score",
            "match",
            "status",
            "superseded_by",
        ):
            self.assertIn(key, hit)

    def test_status_filter_validation_errors(self) -> None:
        for bad in ("bogus", "stable,bogus", "stable,,draft", ",", "archivedd", "current"):
            with self.assertRaises(OKFError):
                self.store.search("kumiankka", status=bad)
        with self.assertRaises(OKFError):
            self.store.search("kumiankka", status=42)  # type: ignore[arg-type]

    def test_current_filter_excludes_non_current(self) -> None:
        cur = self._hits(current=True)
        self.assertEqual(set(cur), self.stable_paths)
        # deprecated (even with superseded_by) is excluded and never swapped for
        # the replacement document.
        self.assertNotIn("notes/deprecated-superseded.md", cur)
        self.assertIn("notes/stable-explicit.md", cur)
        # draft, unknown status and archived are never current.
        self.assertNotIn("notes/draft-old.md", cur)
        self.assertNotIn("notes/unknown-status.md", cur)
        with_archived = self._hits(current=True, include_archived=True)
        self.assertEqual(set(with_archived), self.stable_paths)
        self.assertNotIn(self.archived_path, with_archived)

        # current combines with status as an intersection.
        self.assertEqual(self._hits(current=True, status="draft"), {})
        self.assertEqual(self._hits(current=True, status="draft,deprecated"), {})
        self.assertEqual(set(self._hits(current=True, status="stable")), self.stable_paths)

    def test_archived_status_filter_requires_include_archived(self) -> None:
        # Default behaviour: archived docs stay hidden (unchanged).
        self.assertNotIn(self.archived_path, self._hits())
        # status="archived" never matches live docs and needs include_archived.
        self.assertEqual(self._hits(status="archived"), {})
        archived = self._hits(status="archived", include_archived=True)
        self.assertEqual(set(archived), {self.archived_path})
        self.assertEqual(archived[self.archived_path]["status"], "archived")
        self.assertTrue(archived[self.archived_path]["archived"])
        # include_archived alone still returns every document (unchanged).
        self.assertEqual(set(self._hits(include_archived=True)), self.live_paths | {self.archived_path})

        # A live document carrying status: archived (out-of-band anomaly) is
        # archived by effective status: hidden with include_archived=false from
        # status filters, listed with include_archived=true, never current.
        self._raw_doc(
            "notes/live-archived-status.md",
            "type: note\ntitle: Live Archived Status\ntags: [ops]\nstatus: archived\n"
            "updated_at: '2026-12-06T10:00:00Z'\n",
            "Kumiankka live doc with an archived status.\n",
        )
        self.assertEqual(self._hits(status="archived"), {})
        live_archived = self._hits(status="archived", include_archived=True)
        self.assertEqual(
            set(live_archived), {self.archived_path, "notes/live-archived-status.md"}
        )
        self.assertEqual(live_archived["notes/live-archived-status.md"]["status"], "archived")
        self.assertNotIn("notes/live-archived-status.md", self._hits(status="stable"))
        self.assertNotIn("notes/live-archived-status.md", self._hits(current=True, include_archived=True))

    def test_date_filters_inclusive_bounds_and_mtime_fallback(self) -> None:
        # Date-only bound = 00:00:00Z of that day, inclusive on both ends.
        since = self._hits(updated_since="2026-11-10")
        self.assertIn("guides/boundary-midnight.md", since)  # exactly 2026-11-10T00:00:00Z
        self.assertIn("notes/no-status.md", since)  # 2026-11-10T10:00:00Z
        self.assertIn("notes/unknown-status.md", since)  # 2026-11-15T00:00:00Z
        self.assertIn("legacy/legacy-mtime.md", since)  # mtime fallback 2026-11-20T00:00:00Z
        self.assertEqual(since["legacy/legacy-mtime.md"]["updated_at_source"], "mtime")
        self.assertIn("notes/deprecated-superseded.md", since)  # 2026-12-01T10:00:00Z
        self.assertNotIn("notes/stable-explicit.md", since)  # 2026-11-01T10:00:00Z
        self.assertNotIn("notes/draft-old.md", since)  # 2026-10-01T08:00:00Z

        before = self._hits(updated_before="2026-11-10")
        self.assertIn("guides/boundary-midnight.md", before)  # inclusive upper bound
        self.assertIn("notes/stable-explicit.md", before)
        self.assertIn("notes/draft-old.md", before)
        self.assertNotIn("notes/no-status.md", before)  # 10:00Z is past the 00:00Z bound
        self.assertNotIn("legacy/legacy-mtime.md", before)

        # The mtime-fallback document is comparable via its effective updated_at.
        self.assertEqual(
            set(self._hits(updated_since="2026-11-20", updated_before="2026-11-20")),
            {"legacy/legacy-mtime.md"},
        )
        # Datetime bounds are instants in UTC: 12:00+02:00 == 10:00Z.
        dep = self._hits(
            updated_since="2026-12-01T10:00:00Z",
            updated_before="2026-12-01T12:00:00+02:00",
        )
        self.assertEqual(set(dep), {"notes/deprecated-superseded.md"})
        self.assertEqual(
            dep["notes/deprecated-superseded.md"]["updated_at"], "2026-12-01T12:00:00+02:00"
        )
        # Reversed bounds simply match nothing (no error).
        self.assertEqual(
            self._hits(updated_since="2026-12-01", updated_before="2026-11-01"), {}
        )

    def test_date_filter_validation_errors(self) -> None:
        for kwargs in (
            {"updated_since": "eilen"},
            {"updated_before": "2026-13-01"},
            {"updated_since": "2026-11-10T25:00:00Z"},
            {"updated_before": "not a date"},
        ):
            with self.assertRaises(OKFError):
                self.store.search("kumiankka", **kwargs)

    def test_filters_combine_with_existing_filters_and_paging(self) -> None:
        combo = self._hits(
            current=True,
            doc_type="note",
            scope="notes",
            tags=["ops"],
            updated_since="2026-11-01",
            updated_before="2026-11-30",
            fuzzy=False,
        )
        self.assertEqual(set(combo), {"notes/stable-explicit.md", "notes/no-status.md"})
        # A deprecated doc filtered by doc_type still obeys current=True.
        self.assertEqual(
            set(self._hits(doc_type="decision", status="deprecated")),
            {"notes/deprecated-superseded.md"},
        )

        # Paging metadata reflects the filtered set: 4 stable + 1 draft.
        page1 = self.store.search_page("kumiankka", status="draft,stable", limit=2)
        self.assertEqual(page1["total"], 5)
        self.assertEqual(page1["count"], 2)
        self.assertTrue(page1["has_more"])
        self.assertEqual(page1["next_offset"], 2)
        page2 = self.store.search_page(
            "kumiankka", status="draft,stable", limit=2, offset=page1["next_offset"]
        )
        page3 = self.store.search_page(
            "kumiankka", status="draft,stable", limit=2, offset=page2["next_offset"]
        )
        self.assertEqual(page3["count"], 1)
        self.assertFalse(page3["has_more"])
        self.assertIsNone(page3["next_offset"])
        seen = [h["path"] for p in (page1, page2, page3) for h in p["results"]]
        self.assertEqual(len(seen), 5)
        self.assertEqual(set(seen), self.stable_paths | {"notes/draft-old.md"})
        self.assertTrue(all(h["status"] != "archived" for p in (page1, page2, page3) for h in p["results"]))

        windowed = self.store.search_page(
            "kumiankka", updated_since="2026-11-15", updated_before="2026-11-30", limit=1
        )
        self.assertEqual(windowed["total"], 2)  # unknown-status + legacy mtime doc
        self.assertEqual(windowed["count"], 1)
        self.assertTrue(windowed["has_more"])
        self.assertEqual(windowed["next_offset"], 1)
        self.assertEqual(len(self.store.search_all("kumiankka", status="draft,stable")), 5)


class TestServerACLIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.cfg_path = self.base / "config.yaml"
        self.cfg_path.write_text(
            """
server:
  import_roots:
    - "./import_src"
bundles:
  standards:
    path: "./b_standards"
    description: "Read-only rules"
  proj:
    path: "./b_proj"
    description: "Project A memory"
  personal:
    path: "./b_personal"
    description: "Personal notes"
agents:
  agent-a:
    token: "${TEST_TOK_A}"
    default_bundle: "proj"
    bundles:
      standards: "ro"
      proj: "rw"
  agent-b:
    token: "${TEST_TOK_B}"
    bundles:
      standards: "ro"
      personal: "rw"
""",
            encoding="utf-8",
        )
        # Seed standards bundle
        std_dir = self.base / "b_standards"
        std_dir.mkdir()
        (std_dir / "coding.md").write_text(
            "---\ntype: preference\ntitle: Coding Style\n---\n\nPrefer crisp functions.\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _parse_mcp_response(response):
        content_type = response.headers.get("content-type", "")
        if content_type.startswith("application/json"):
            return response.json()
        for line in reversed(response.text.splitlines()):
            if line.startswith("data:"):
                data = line[len("data:") :].strip()
                if data:
                    payload = json.loads(data)
                    if "id" in payload:
                        return payload
        raise AssertionError(f"No JSON-RPC response in MCP response: {response.text!r}")

    @staticmethod
    def _tool_payload(result):
        """Decode the JSON text content of a CallToolResult."""
        return json.loads(result.content[0].text)

    def _set_agent(self, server, name: str):
        cfg = server.config_manager.get(force_reload=True)
        agent_tok = server._agent_ctx.set(cfg.agents[name])
        cfg_tok = server._config_ctx.set(cfg)
        return agent_tok, cfg_tok

    def test_mcp_tools_enforce_bundle_acls_and_http_auth(self) -> None:
        import importlib
        from fastapi.testclient import TestClient

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            # Test HTTP /health and /mcp auth boundary
            client = TestClient(server.app)
            health = client.get("/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json()["storage"], "okf")
            self.assertEqual(health.json()["transport"], "streamable-http")
            self.assertEqual(client.post("/mcp").status_code, 401)
            self.assertEqual(client.get("/mcp/sse").status_code, 401)
            self.assertEqual(
                client.get("/mcp/sse", headers={"Authorization": "Bearer wrong"}).status_code,
                403,
            )
            self.assertEqual(
                client.get("/mcp/sse", headers={"Authorization": "Bearer tok-a"}).status_code,
                404,
            )

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                bundles_result = server.okf_bundles()
                self.assertFalse(bundles_result.is_error)
                bundles = self._tool_payload(bundles_result)
                names = [b["name"] for b in bundles["bundles"]]
                self.assertEqual(names, ["proj", "standards"])
                self.assertNotIn("personal", names)

                # Agent A cannot write to ro bundle or read ungranted bundle
                denied = server.okf_write(bundle="standards", title="Hack", content="No")
                self.assertTrue(denied.is_error)
                denied_payload = self._tool_payload(denied)
                self.assertEqual(denied_payload["error"]["code"], "access_denied")
                self.assertIn("Write denied", denied_payload["error"]["message"])
                self.assertEqual(denied.structured_content, denied_payload)

                hidden = server.okf_browse(bundle="personal")
                self.assertTrue(hidden.is_error)
                hidden_payload = self._tool_payload(hidden)
                self.assertEqual(hidden_payload["error"]["code"], "not_found")
                self.assertIn("not found or access denied", hidden_payload["error"]["message"])

                unknown = server.okf_browse(bundle="nonexistent")
                self.assertTrue(unknown.is_error)
                self.assertEqual(self._tool_payload(unknown)["error"]["code"], "not_found")

                # Agent A writes to proj and searches across all its accessible bundles
                written_result = server.okf_write(title="Proj Note", content="Crisp notes.")
                self.assertFalse(written_result.is_error)
                written = self._tool_payload(written_result)
                self.assertEqual(written["bundle"], "proj")
                search_all = self._tool_payload(server.okf_search(query="crisp"))
                found_bundles = {r["bundle"] for r in search_all["results"]}
                self.assertEqual(found_bundles, {"proj", "standards"})

                # reindex defaults to dry_run=True and works on rw bundle only
                reindex_denied = server.okf_reindex(bundle="standards")
                self.assertTrue(reindex_denied.is_error)
                self.assertEqual(self._tool_payload(reindex_denied)["error"]["code"], "access_denied")
                rx = self._tool_payload(server.okf_reindex(bundle="proj"))
                self.assertTrue(rx["dry_run"])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_tool_errors_are_is_error_with_machine_readable_codes(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                # Access denied: writing to a read-only bundle
                res = server.okf_write(bundle="standards", title="Hack", content="No")
                self.assertTrue(res.is_error)
                payload = self._tool_payload(res)
                self.assertEqual(payload["error"]["code"], "access_denied")
                self.assertEqual(res.structured_content, payload)

                # Unknown / ungranted bundle -> not_found on okf_read
                res = server.okf_read(bundle="personal", path="whatever.md")
                self.assertTrue(res.is_error)
                self.assertEqual(self._tool_payload(res)["error"]["code"], "not_found")

                # Missing document in an accessible bundle -> not_found
                res = server.okf_read(bundle="proj", path="missing/doc.md")
                self.assertTrue(res.is_error)
                payload = self._tool_payload(res)
                self.assertEqual(payload["error"]["code"], "not_found")
                self.assertIn("not found", payload["error"]["message"])

                # Duplicate write without overwrite -> exists
                first = server.okf_write(bundle="proj", title="Dup Note", content="One.")
                self.assertFalse(first.is_error)
                dup = server.okf_write(bundle="proj", title="Dup Note", content="Two.")
                self.assertTrue(dup.is_error)
                self.assertEqual(self._tool_payload(dup)["error"]["code"], "exists")

                # Writing directly into reserved _archive path -> access_denied (security)
                reserved = server.okf_write(bundle="proj", title="Bad", content="x", scope="_archive")
                self.assertTrue(reserved.is_error)
                self.assertEqual(self._tool_payload(reserved)["error"]["code"], "access_denied")

                # Validation error: empty title
                blank = server.okf_write(bundle="proj", title="   ", content="x", slug="blank-note")
                self.assertTrue(blank.is_error)
                self.assertEqual(self._tool_payload(blank)["error"]["code"], "validation")

                # Move onto an existing destination -> conflict
                server.okf_write(bundle="proj", title="Move Source", content="A.", scope="moves")
                server.okf_write(bundle="proj", title="Move Target", content="B.", scope="moves")
                moved = server.okf_move(
                    bundle="proj",
                    from_path="moves/move-source.md",
                    to_path="moves/move-target.md",
                )
                self.assertTrue(moved.is_error)
                self.assertEqual(self._tool_payload(moved)["error"]["code"], "conflict")

                # Successful calls are not errors and still carry the JSON payload as text
                ok = server.okf_log(bundle="proj")
                self.assertFalse(ok.is_error)
                self.assertIsNone(ok.structured_content)
                ok_payload = self._tool_payload(ok)
                self.assertIn("entries", ok_payload)
                self.assertIn("items", ok_payload)
                self.assertEqual(ok_payload["entries"], [i["raw"] for i in ok_payload["items"]])
                self.assertGreaterEqual(ok_payload["total"], 1)
                self.assertIn("has_more", ok_payload)
                self.assertIn("log_truncated", ok_payload)

                filtered = server.okf_log(
                    bundle="proj", action="write", path_prefix="moves/move-source.md"
                )
                self.assertFalse(filtered.is_error)
                filtered_payload = self._tool_payload(filtered)
                self.assertTrue(filtered_payload["items"])
                self.assertTrue(all(i["action"] == "WRITE" for i in filtered_payload["items"]))
                self.assertTrue(
                    all(i["path"] == "moves/move-source.md" for i in filtered_payload["items"])
                )

                paged = server.okf_log(bundle="proj", limit=1, offset=0)
                paged_payload = self._tool_payload(paged)
                self.assertEqual(paged_payload["count"], 1)
                self.assertEqual(paged_payload["limit"], 1)
                self.assertEqual(paged_payload["offset"], 0)

                bad = server.okf_log(bundle="proj", since="yesterday")
                self.assertTrue(bad.is_error)
                self.assertEqual(self._tool_payload(bad)["error"]["code"], "validation")
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_restore_tool_acl_conflict_and_stale_version_codes(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                # Read-only bundle -> access_denied before touching _archive.
                denied = server.okf_restore(bundle="standards", path="_archive/coding.md")
                self.assertTrue(denied.is_error)
                self.assertEqual(self._tool_payload(denied)["error"]["code"], "access_denied")

                server.okf_write(
                    bundle="proj", title="Restore Me", content="Valuable body.", scope="notes"
                )
                server.okf_write(
                    bundle="proj",
                    title="Caller",
                    content="See [Restore Me](../notes/restore-me.md).",
                    scope="app",
                )
                archived = self._tool_payload(
                    server.okf_delete(
                        bundle="proj", path="notes/restore-me.md", mode="archive"
                    )
                )
                self.assertEqual(archived["archived_to"], "_archive/notes/restore-me.md")

                # Destination occupied without overwrite -> conflict.
                server.okf_write(
                    bundle="proj", title="Restore Me", content="Newer body.", scope="notes"
                )
                conflict = server.okf_restore(
                    bundle="proj", path="_archive/notes/restore-me.md"
                )
                self.assertTrue(conflict.is_error)
                self.assertEqual(self._tool_payload(conflict)["error"]["code"], "conflict")

                archived_doc = self._tool_payload(
                    server.okf_read(bundle="proj", path="_archive/notes/restore-me.md")
                )
                stale = server.okf_restore(
                    bundle="proj",
                    path="_archive/notes/restore-me.md",
                    overwrite=True,
                    expected_etag="sha256:0000000000000000",
                )
                self.assertTrue(stale.is_error)
                self.assertEqual(self._tool_payload(stale)["error"]["code"], "stale_version")

                restored = server.okf_restore(
                    bundle="proj",
                    path="_archive/notes/restore-me.md",
                    overwrite=True,
                    expected_etag=archived_doc["etag"],
                )
                self.assertFalse(restored.is_error)
                payload = self._tool_payload(restored)
                self.assertEqual(payload["to_path"], "notes/restore-me.md")
                self.assertTrue(payload["overwritten"])
                self.assertEqual(payload["incoming_links"], ["app/caller.md"])
                self.assertEqual(payload["rewritten_back"], ["app/caller.md"])
                live_doc = self._tool_payload(
                    server.okf_read(bundle="proj", path="notes/restore-me.md")
                )
                self.assertIn("Valuable body.", live_doc["body"])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_revision_history_and_restore_over_mcp(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                # Read-only bundle: okf_history is a read tool and returns [] for an untouched doc.
                hist_ro = server.okf_history(bundle="standards", path="coding.md")
                self.assertFalse(hist_ro.is_error)
                self.assertEqual(self._tool_payload(hist_ro)["revisions"], [])
                # Restoring a revision needs rw access.
                denied = server.okf_restore(
                    bundle="standards", path="coding.md", revision="latest"
                )
                self.assertTrue(denied.is_error)
                self.assertEqual(self._tool_payload(denied)["error"]["code"], "access_denied")

                server.okf_write(
                    bundle="proj", title="Rev Doc", content="Original body.", scope="rev"
                )
                updated = self._tool_payload(
                    server.okf_update(
                        bundle="proj", path="rev/rev-doc.md", content="New body."
                    )
                )
                self.assertTrue(updated["changed"])
                snap = updated["snapshot"]
                self.assertEqual(snap["reason"], "update-replace")

                hist = self._tool_payload(
                    server.okf_history(bundle="proj", path="rev/rev-doc.md")
                )
                self.assertEqual(hist["count"], 1)
                item = hist["revisions"][0]
                self.assertEqual(item["revision"], snap["revision"])
                self.assertEqual(item["sha256"], snap["sha256"])
                self.assertEqual(item["size"], snap["size"])

                # Existing document without overwrite/expected_etag -> conflict.
                conflict = server.okf_restore(
                    bundle="proj", path="rev/rev-doc.md", revision="latest"
                )
                self.assertTrue(conflict.is_error)
                self.assertEqual(self._tool_payload(conflict)["error"]["code"], "conflict")

                # Stale expectation -> stale_version.
                stale = server.okf_restore(
                    bundle="proj",
                    path="rev/rev-doc.md",
                    revision="latest",
                    expected_etag="sha256:0000000000000000",
                )
                self.assertTrue(stale.is_error)
                self.assertEqual(self._tool_payload(stale)["error"]["code"], "stale_version")

                # Matching expected_etag restores the old body via the RESTORE revision path.
                live = self._tool_payload(
                    server.okf_read(bundle="proj", path="rev/rev-doc.md")
                )
                restored = server.okf_restore(
                    bundle="proj",
                    path="rev/rev-doc.md",
                    revision="latest",
                    expected_etag=live["etag"],
                )
                self.assertFalse(restored.is_error)
                payload = self._tool_payload(restored)
                self.assertEqual(payload["action"], "restore_revision")
                self.assertEqual(payload["revision"], snap["revision"])
                self.assertEqual(payload["snapshot"]["reason"], "restore-overwrite")
                live_after = self._tool_payload(
                    server.okf_read(bundle="proj", path="rev/rev-doc.md")
                )
                self.assertIn("Original body.", live_after["body"])

                # Unknown revision -> not_found; untouched path -> empty list.
                unknown = server.okf_restore(
                    bundle="proj",
                    path="rev/rev-doc.md",
                    revision="does-not-exist",
                    overwrite=True,
                )
                self.assertTrue(unknown.is_error)
                self.assertEqual(self._tool_payload(unknown)["error"]["code"], "not_found")
                empty = self._tool_payload(
                    server.okf_history(bundle="proj", path="rev/never-touched.md")
                )
                self.assertEqual(empty["revisions"], [])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_optimistic_concurrency_expected_version_over_mcp(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                path = "oc/versioned.md"
                wrote = server.okf_write(
                    bundle="proj", title="Versioned", content="One.", scope="oc"
                )
                self.assertFalse(wrote.is_error)
                wrote_payload = self._tool_payload(wrote)
                self.assertRegex(wrote_payload["etag"], r"^sha256:[0-9a-f]{16}$")

                read = server.okf_read(bundle="proj", path=path)
                self.assertFalse(read.is_error)
                doc = self._tool_payload(read)
                self.assertEqual(doc["etag"], wrote_payload["etag"])
                self.assertEqual(doc["updated_at"], wrote_payload["updated_at"])
                self.assertIn("One.", doc["body"])

                # Stale etag -> isError with code 'stale_version' and no write.
                stale = server.okf_update(
                    path=path,
                    bundle="proj",
                    content="Stale write.",
                    expected_etag="sha256:0000000000000000",
                )
                self.assertTrue(stale.is_error)
                payload = self._tool_payload(stale)
                self.assertEqual(payload["error"]["code"], "stale_version")
                self.assertEqual(stale.structured_content, payload)
                self.assertIn("Stale version", payload["error"]["message"])
                unchanged = self._tool_payload(server.okf_read(bundle="proj", path=path))
                self.assertEqual(unchanged["etag"], doc["etag"])
                self.assertNotIn("Stale write.", unchanged["body"])

                # Matching etag succeeds and returns the new version handle.
                updated = server.okf_update(
                    path=path, bundle="proj", content="Two.", expected_etag=doc["etag"]
                )
                self.assertFalse(updated.is_error)
                updated_payload = self._tool_payload(updated)
                self.assertNotEqual(updated_payload["etag"], doc["etag"])
                doc2 = self._tool_payload(server.okf_read(bundle="proj", path=path))
                self.assertIn("Two.", doc2["body"])
                self.assertEqual(doc2["etag"], updated_payload["etag"])

                # Stale expected_updated_at is rejected; matching one succeeds.
                stale_ts = server.okf_update(
                    path=path,
                    bundle="proj",
                    content="Nope.",
                    expected_updated_at="1999-01-01T00:00:00Z",
                )
                self.assertTrue(stale_ts.is_error)
                self.assertEqual(self._tool_payload(stale_ts)["error"]["code"], "stale_version")
                ok_ts = server.okf_update(
                    path=path,
                    bundle="proj",
                    content="Three.",
                    expected_updated_at=doc2["updated_at"],
                )
                self.assertFalse(ok_ts.is_error)
                doc3 = self._tool_payload(server.okf_read(bundle="proj", path=path))
                self.assertIn("Three.", doc3["body"])

                # move and delete honour the same preconditions.
                bad_move = server.okf_move(
                    from_path=path,
                    to_path="oc/moved.md",
                    bundle="proj",
                    expected_etag=doc["etag"],  # superseded by two updates
                )
                self.assertTrue(bad_move.is_error)
                self.assertEqual(self._tool_payload(bad_move)["error"]["code"], "stale_version")
                self.assertFalse(server.okf_read(bundle="proj", path=path).is_error)

                moved = server.okf_move(
                    from_path=path,
                    to_path="oc/moved.md",
                    bundle="proj",
                    expected_etag=doc3["etag"],
                )
                self.assertFalse(moved.is_error)
                moved_payload = self._tool_payload(moved)
                self.assertEqual(moved_payload["to_path"], "oc/moved.md")

                bad_delete = server.okf_delete(
                    path="oc/moved.md", bundle="proj", expected_etag="sha256:ffffffffffffffff"
                )
                self.assertTrue(bad_delete.is_error)
                self.assertEqual(self._tool_payload(bad_delete)["error"]["code"], "stale_version")
                self.assertFalse(server.okf_read(bundle="proj", path="oc/moved.md").is_error)

                deleted = server.okf_delete(
                    path="oc/moved.md", bundle="proj", expected_etag=moved_payload["etag"]
                )
                self.assertFalse(deleted.is_error)
                gone = server.okf_read(bundle="proj", path="oc/moved.md")
                self.assertTrue(gone.is_error)
                self.assertEqual(self._tool_payload(gone)["error"]["code"], "not_found")
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_okf_audit_strict_frontmatter_toggle(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                # standards/coding.md has no created_at/updated_at timestamps
                strict = self._tool_payload(server.okf_audit(bundle="standards"))
                issues = [i for i in strict["frontmatter_issues"] if i["path"] == "coding.md"]
                self.assertEqual(
                    sorted(i["issue"] for i in issues),
                    ["missing_created_at", "missing_updated_at"],
                )
                self.assertTrue(all(i["severity"] == "warning" for i in issues))

                legacy = self._tool_payload(
                    server.okf_audit(bundle="standards", strict_frontmatter=False)
                )
                self.assertEqual(legacy["frontmatter_issues"], [])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_okf_audit_baseline_only_written_with_rw_access(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                # agent-a has ro on standards: the audit reports the skipped state
                # and writes no BASELINE (the bundle directory stays untouched).
                ro = self._tool_payload(server.okf_audit(bundle="standards"))
                self.assertTrue(ro["unlogged_audit_skipped"])
                self.assertEqual(ro["unlogged_audit_skipped_reason"], "no_baseline")
                self.assertEqual(ro["unlogged_baseline_written"], 0)
                self.assertEqual(ro["unlogged_changes"], [])
                self.assertFalse(ro["log_integrity"]["baseline_present"])
                self.assertFalse((self.base / "b_standards" / "log.md").exists())

                # agent-a has rw on proj: the first audit writes the baseline (one
                # entry per document + index.md), the next one compares.
                server.okf_write(bundle="proj", title="Audit Doc", content="Alkuperäinen.\n")
                first = self._tool_payload(server.okf_audit(bundle="proj"))
                self.assertTrue(first["unlogged_audit_skipped"])
                self.assertEqual(
                    first["unlogged_audit_skipped_reason"], "baseline_initialized"
                )
                self.assertEqual(first["unlogged_baseline_written"], 2)
                self.assertEqual(first["unlogged_changes"], [])
                self.assertTrue(first["log_integrity"]["baseline_present"])
                self.assertTrue((self.base / "b_proj" / "log.md").is_file())

                clean = self._tool_payload(server.okf_audit(bundle="proj"))
                self.assertFalse(clean["unlogged_audit_skipped"])
                self.assertIsNone(clean["unlogged_audit_skipped_reason"])
                self.assertEqual(clean["unlogged_changes"], [])

                doc = self.base / "b_proj" / "audit-doc.md"
                doc.write_text(
                    doc.read_text(encoding="utf-8") + "\nKäsin lisätty rivi.\n",
                    encoding="utf-8",
                )
                flagged = self._tool_payload(server.okf_audit(bundle="proj"))
                self.assertEqual(
                    flagged["unlogged_changes"],
                    [{"path": "audit-doc.md", "reason": "hand_edited"}],
                )
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_okf_search_fuzzy_inflection_and_offset_pagination(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                for i in range(4):
                    written = server.okf_write(
                        bundle="proj",
                        title=f"Sivutusohje {i}",
                        content=f"Yhteinen ohje: työkalut numero {i}.",
                        scope="sivutus",
                        slug=f"sivutus-{i}",
                    )
                    self.assertFalse(written.is_error)

                # Inflected query finds the same documents via the shared stem.
                exact = self._tool_payload(server.okf_search(query="työkalu", bundle="proj"))
                inflected = self._tool_payload(server.okf_search(query="työkaluja", bundle="proj"))
                self.assertEqual(exact["total"], 4)
                self.assertEqual(inflected["total"], 4)
                self.assertEqual(
                    {r["path"] for r in inflected["results"]},
                    {r["path"] for r in exact["results"]},
                )
                self.assertTrue(all(r["match"] == "fuzzy" for r in inflected["results"]))
                self.assertGreater(
                    min(r["score"] for r in exact["results"]),
                    max(r["score"] for r in inflected["results"]),
                )
                self.assertEqual(inflected["count"], 4)
                self.assertFalse(inflected["has_more"])
                self.assertIsNone(inflected["next_offset"])

                # fuzzy=False restores exact-substring-only behaviour.
                strict = self._tool_payload(
                    server.okf_search(query="työkaluja", bundle="proj", fuzzy=False)
                )
                self.assertEqual(strict["total"], 0)
                self.assertEqual(strict["results"], [])

                # offset/has_more/next_offset page through the ranked hits.
                first = self._tool_payload(
                    server.okf_search(query="työkalu", bundle="proj", limit=2)
                )
                self.assertEqual(first["count"], 2)
                self.assertEqual(first["total"], 4)
                self.assertEqual(first["offset"], 0)
                self.assertTrue(first["has_more"])
                self.assertEqual(first["next_offset"], 2)
                second = self._tool_payload(
                    server.okf_search(
                        query="työkalu",
                        bundle="proj",
                        limit=2,
                        offset=first["next_offset"],
                    )
                )
                self.assertEqual(second["offset"], 2)
                self.assertEqual(second["count"], 2)
                self.assertFalse(second["has_more"])
                self.assertIsNone(second["next_offset"])
                paths = [r["path"] for r in first["results"] + second["results"]]
                self.assertEqual(set(paths), {f"sivutus/sivutus-{i}.md" for i in range(4)})

                # Multi-bundle search (bundle omitted) paginates the merged ranking.
                merged_first = self._tool_payload(server.okf_search(query="työkalu", limit=3))
                self.assertEqual(merged_first["total"], 4)
                self.assertEqual(merged_first["count"], 3)
                self.assertTrue(merged_first["has_more"])
                self.assertEqual(merged_first["next_offset"], 3)
                merged_second = self._tool_payload(
                    server.okf_search(query="työkalu", limit=3, offset=merged_first["next_offset"])
                )
                self.assertEqual(merged_second["count"], 1)
                self.assertFalse(merged_second["has_more"])
                merged_paths = [
                    r["path"] for r in merged_first["results"] + merged_second["results"]
                ]
                self.assertEqual(
                    set(merged_paths), {f"sivutus/sivutus-{i}.md" for i in range(4)}
                )

                # limit keeps its 1..50 clamp.
                clamped = self._tool_payload(
                    server.okf_search(query="työkalu", bundle="proj", limit=999)
                )
                self.assertEqual(clamped["limit"], 50)
                self.assertEqual(clamped["total"], 4)
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_okf_search_status_and_date_filters_over_mcp(self) -> None:
        import importlib

        proj = self.base / "b_proj"
        (proj / "life").mkdir(parents=True, exist_ok=True)
        (proj / "life" / "draft-note.md").write_text(
            "---\ntype: note\ntitle: Draft Note\ntags: [ops]\nstatus: draft\n"
            "updated_at: '2026-10-01T08:00:00Z'\n---\n\nKumiankka draft.\n",
            encoding="utf-8",
        )
        (proj / "life" / "stable-note.md").write_text(
            "---\ntype: note\ntitle: Stable Note\ntags: [ops]\nstatus: stable\n"
            "updated_at: '2026-11-05T10:00:00Z'\n---\n\nKumiankka stable.\n",
            encoding="utf-8",
        )
        (proj / "life" / "no-status-note.md").write_text(
            "---\ntype: note\ntitle: No Status Note\ntags: [ops]\n"
            "updated_at: '2026-11-20T10:00:00Z'\n---\n\nKumiankka no status.\n",
            encoding="utf-8",
        )
        (proj / "life" / "unknown-note.md").write_text(
            "---\ntype: note\ntitle: Unknown Note\ntags: [ops]\nstatus: Reference\n"
            "updated_at: '2026-11-25T10:00:00Z'\n---\n\nKumiankka unknown status.\n",
            encoding="utf-8",
        )

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                stable = self._tool_payload(
                    server.okf_search(query="kumiankka", bundle="proj", status="stable")
                )
                by_path = {r["path"]: r for r in stable["results"]}
                self.assertEqual(stable["total"], 2)
                self.assertEqual(set(by_path), {"life/stable-note.md", "life/no-status-note.md"})
                self.assertEqual(by_path["life/stable-note.md"]["status"], "stable")
                self.assertIsNone(by_path["life/no-status-note.md"]["status"])
                self.assertIsNone(by_path["life/stable-note.md"]["superseded_by"])

                current = self._tool_payload(
                    server.okf_search(query="kumiankka", bundle="proj", current=True)
                )
                self.assertEqual(
                    {r["path"] for r in current["results"]},
                    {"life/stable-note.md", "life/no-status-note.md"},
                )

                draft = self._tool_payload(
                    server.okf_search(query="kumiankka", bundle="proj", status="draft")
                )
                self.assertEqual([r["path"] for r in draft["results"]], ["life/draft-note.md"])

                windowed = self._tool_payload(
                    server.okf_search(
                        query="kumiankka",
                        bundle="proj",
                        status="draft,stable",
                        updated_since="2026-11-01",
                    )
                )
                self.assertEqual(
                    {r["path"] for r in windowed["results"]},
                    {"life/stable-note.md", "life/no-status-note.md"},
                )

                before = self._tool_payload(
                    server.okf_search(
                        query="kumiankka", bundle="proj", updated_before="2026-10-01T09:00:00Z"
                    )
                )
                self.assertEqual([r["path"] for r in before["results"]], ["life/draft-note.md"])

                # Multi-bundle path (bundle omitted) applies the same filters.
                multi = self._tool_payload(
                    server.okf_search(query="kumiankka", status="draft,stable")
                )
                self.assertEqual(
                    {r["path"] for r in multi["results"]},
                    {"life/draft-note.md", "life/stable-note.md", "life/no-status-note.md"},
                )

                # Invalid filter values surface as validation errors.
                bad = server.okf_search(query="kumiankka", bundle="proj", status="bogus")
                self.assertTrue(bad.is_error)
                self.assertEqual(self._tool_payload(bad)["error"]["code"], "validation")
                bad_date = server.okf_search(
                    query="kumiankka", bundle="proj", updated_since="eilen"
                )
                self.assertTrue(bad_date.is_error)
                self.assertEqual(self._tool_payload(bad_date)["error"]["code"], "validation")
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_dry_run_previews_over_mcp_write_nothing(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            proj = self.base / "b_proj"

            def snap() -> dict:
                if not proj.exists():
                    return {}
                return {
                    p.relative_to(proj).as_posix(): p.read_bytes() if p.is_file() else None
                    for p in proj.rglob("*")
                }

            try:
                before = snap()
                prev_w = self._tool_payload(
                    server.okf_write(
                        bundle="proj", title="Preview Note", content="Preview body.\n", dry_run=True
                    )
                )
                self.assertIs(prev_w["dry_run"], True)
                self.assertEqual(prev_w["path"], "preview-note.md")
                self.assertTrue(prev_w["index_updated"])
                self.assertEqual(snap(), before)
                missing = server.okf_read(bundle="proj", path="preview-note.md")
                self.assertTrue(missing.is_error)
                self.assertEqual(self._tool_payload(missing)["error"]["code"], "not_found")

                written = self._tool_payload(
                    server.okf_write(bundle="proj", title="Preview Note", content="Preview body.\n")
                )
                self.assertIs(written["dry_run"], False)
                self._tool_payload(
                    server.okf_write(
                        bundle="proj",
                        title="Preview Caller",
                        content="Caller.\n",
                        links=["preview-note.md"],
                    )
                )

                before = snap()
                prev_u = self._tool_payload(
                    server.okf_update(
                        bundle="proj", path="preview-note.md", content="Changed.\n", dry_run=True
                    )
                )
                self.assertIs(prev_u["dry_run"], True)
                self.assertNotEqual(prev_u["etag"], written["etag"])
                self.assertEqual(snap(), before)

                prev_m = self._tool_payload(
                    server.okf_move(
                        bundle="proj",
                        from_path="preview-note.md",
                        to_path="moved/preview-note.md",
                        dry_run=True,
                    )
                )
                self.assertIs(prev_m["dry_run"], True)
                self.assertEqual(prev_m["to_path"], "moved/preview-note.md")
                self.assertEqual(prev_m["incoming_files_updated"], ["preview-caller.md"])
                self.assertTrue(prev_m["index_updated"])
                self.assertEqual(snap(), before)

                prev_d = self._tool_payload(
                    server.okf_delete(
                        bundle="proj",
                        path="preview-note.md",
                        mode="archive",
                        reason="preview",
                        dry_run=True,
                    )
                )
                self.assertIs(prev_d["dry_run"], True)
                self.assertEqual(prev_d["archived_to"], "_archive/preview-note.md")
                self.assertEqual(prev_d["incoming_links"], ["preview-caller.md"])
                self.assertEqual(prev_d["incoming_files_updated"], ["preview-caller.md"])
                self.assertTrue(prev_d["index_updated"])
                self.assertEqual(snap(), before)

                # Validation errors are identical in dry-run.
                dup = server.okf_write(bundle="proj", title="Preview Note", content="Dup", dry_run=True)
                self.assertTrue(dup.is_error)
                self.assertEqual(self._tool_payload(dup)["error"]["code"], "exists")
                stale = server.okf_update(
                    bundle="proj",
                    path="preview-note.md",
                    content="Stale.\n",
                    expected_etag="sha256:0000000000000000",
                    dry_run=True,
                )
                self.assertTrue(stale.is_error)
                self.assertEqual(self._tool_payload(stale)["error"]["code"], "stale_version")
                denied = server.okf_delete(bundle="standards", path="coding.md", dry_run=True)
                self.assertTrue(denied.is_error)
                self.assertEqual(self._tool_payload(denied)["error"]["code"], "access_denied")
                reserved = server.okf_delete(bundle="proj", path="index.md", dry_run=True)
                self.assertTrue(reserved.is_error)
                self.assertEqual(self._tool_payload(reserved)["error"]["code"], "access_denied")
                self.assertEqual(snap(), before)
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_okf_read_many_and_browse_include_body_over_mcp(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                w1 = self._tool_payload(server.okf_write(title="Proj One", content="One body."))
                w2 = self._tool_payload(server.okf_write(title="Proj Two", content="Two body."))
                paths = [w2["path"], "nope.md", w1["path"]]

                many = server.okf_read_many(bundle="proj", paths=paths)
                self.assertFalse(many.is_error)
                payload = self._tool_payload(many)
                self.assertEqual(payload["count"], 2)
                self.assertEqual([item["path"] for item in payload["items"]], [w2["path"], w1["path"]])
                self.assertEqual(
                    payload["items"][0],
                    self._tool_payload(server.okf_read(bundle="proj", path=w2["path"])),
                )
                self.assertEqual(
                    payload["items"][1],
                    self._tool_payload(server.okf_read(bundle="proj", path=w1["path"])),
                )
                self.assertEqual(
                    [(err["path"], err["code"]) for err in payload["errors"]],
                    [("nope.md", "not_found")],
                )
                self.assertFalse(payload["truncated"])

                # ro bundles are readable; ungranted bundles are a top-level error.
                ro = server.okf_read_many(bundle="standards", paths=["coding.md"])
                self.assertFalse(ro.is_error)
                self.assertEqual(self._tool_payload(ro)["count"], 1)
                denied = server.okf_read_many(bundle="personal", paths=["x.md"])
                self.assertTrue(denied.is_error)
                self.assertEqual(self._tool_payload(denied)["error"]["code"], "not_found")

                # Read-only tool: no log.md entry, bundle files unchanged.
                log_before = (self.base / "b_proj" / "log.md").read_text(encoding="utf-8")
                server.okf_read_many(bundle="proj", paths=[w1["path"]])
                self.assertEqual((self.base / "b_proj" / "log.md").read_text(encoding="utf-8"), log_before)

                # okf_browse without include_body is unchanged; include_body adds body+etag.
                plain = self._tool_payload(server.okf_browse(bundle="proj"))
                explicit = self._tool_payload(server.okf_browse(bundle="proj", include_body=False))
                self.assertEqual(plain, explicit)
                self.assertNotIn("truncated", plain)
                self.assertTrue(all("body" not in doc for doc in plain["documents"]))
                with_bodies = self._tool_payload(server.okf_browse(bundle="proj", include_body=True))
                self.assertFalse(with_bodies["truncated"])
                by_path = {doc["path"]: doc for doc in with_bodies["documents"]}
                full_w1 = self._tool_payload(server.okf_read(bundle="proj", path=w1["path"]))
                self.assertEqual(by_path[w1["path"]]["body"], full_w1["body"])
                self.assertEqual(by_path[w1["path"]]["etag"], full_w1["etag"])
                self.assertEqual(by_path[w1["path"]]["etag"], w1["etag"])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_streamable_http_initialize_and_tools_list(self) -> None:
        import importlib
        from fastapi.testclient import TestClient

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            with TestClient(server.app) as client:
                health = client.get("/health")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.json()["transport"], "streamable-http")

                # /mcp is protected by the Bearer auth middleware
                self.assertEqual(client.post("/mcp", json={}).status_code, 401)
                self.assertEqual(
                    client.post(
                        "/mcp",
                        headers={"Authorization": "Bearer wrong"},
                        json={},
                    ).status_code,
                    403,
                )

                # Legacy SSE endpoint is removed
                self.assertEqual(
                    client.get("/mcp/sse", headers={"Authorization": "Bearer tok-a"}).status_code,
                    404,
                )

                def open_session(token: str):
                    headers = {
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/json, text/event-stream",
                        "Content-Type": "application/json",
                    }
                    init_resp = client.post(
                        "/mcp",
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-06-18",
                                "capabilities": {},
                                "clientInfo": {"name": "okf-test", "version": "0.1"},
                            },
                        },
                    )
                    self.assertEqual(init_resp.status_code, 200, init_resp.text)
                    session_id = init_resp.headers.get("mcp-session-id")
                    self.assertTrue(session_id)
                    init_payload = self._parse_mcp_response(init_resp)
                    self.assertEqual(init_payload["result"]["serverInfo"]["name"], "OKF-Memory")
                    negotiated = init_payload["result"]["protocolVersion"]
                    session_headers = {
                        **headers,
                        "Mcp-Session-Id": session_id,
                        "Mcp-Protocol-Version": negotiated,
                    }
                    notif_resp = client.post(
                        "/mcp",
                        headers=session_headers,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    self.assertIn(notif_resp.status_code, (200, 202, 204), notif_resp.text)
                    return session_headers

                session_a = open_session("tok-a")

                list_resp = client.post(
                    "/mcp",
                    headers=session_a,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                self.assertEqual(list_resp.status_code, 200, list_resp.text)
                tools = self._parse_mcp_response(list_resp)["result"]["tools"]
                names = {tool["name"] for tool in tools}
                self.assertEqual(len(names), 16)
                self.assertEqual(
                    names,
                    {
                        "okf_bundles",
                        "okf_browse",
                        "okf_search",
                        "okf_read",
                        "okf_read_many",
                        "okf_write",
                        "okf_update",
                        "okf_move",
                        "okf_delete",
                        "okf_restore",
                        "okf_history",
                        "okf_log",
                        "okf_audit",
                        "okf_reindex",
                        "okf_import",
                        "okf_import_revert",
                    },
                )

                # Optimistic-concurrency parameters are exposed in the tool schemas.
                tools_by_name = {tool["name"]: tool for tool in tools}
                for tool_name in ("okf_update", "okf_move", "okf_delete", "okf_restore"):
                    props = tools_by_name[tool_name]["inputSchema"]["properties"]
                    self.assertIn("expected_etag", props)
                    self.assertIn("expected_updated_at", props)
                # Revision snapshots (#49): okf_restore takes 'revision', okf_history lists snapshots.
                self.assertIn("revision", tools_by_name["okf_restore"]["inputSchema"]["properties"])
                history_props = tools_by_name["okf_history"]["inputSchema"]["properties"]
                self.assertIn("path", history_props)
                self.assertIn("limit", history_props)
                self.assertIn("path", tools_by_name["okf_history"]["inputSchema"].get("required", []))
                # dry_run preview flag (#37) is exposed on the four mutating tools, defaulting to false.
                for tool_name in ("okf_write", "okf_update", "okf_move", "okf_delete"):
                    props = tools_by_name[tool_name]["inputSchema"]["properties"]
                    self.assertIn("dry_run", props)
                    self.assertIs(props["dry_run"].get("default"), False)
                    self.assertNotIn("dry_run", tools_by_name["okf_restore"]["inputSchema"]["properties"])
                self.assertIn("etag", tools_by_name["okf_read"]["description"])
                # Batch-read parameters are exposed in the tool schemas.
                read_many_schema = tools_by_name["okf_read_many"]["inputSchema"]
                self.assertIn("paths", read_many_schema["properties"])
                self.assertIn("max_bytes", read_many_schema["properties"])
                self.assertIn("paths", read_many_schema.get("required", []))
                browse_props = tools_by_name["okf_browse"]["inputSchema"]["properties"]
                self.assertIn("include_body", browse_props)
                self.assertIn("max_bytes", browse_props)

                # Tool calls carry the per-message agent context (ACL per token)
                session_b = open_session("tok-b")
                call_resp = client.post(
                    "/mcp",
                    headers=session_b,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "okf_bundles", "arguments": {}},
                    },
                )
                self.assertEqual(call_resp.status_code, 200, call_resp.text)
                call_result = self._parse_mcp_response(call_resp)["result"]
                payload = json.loads(call_result["content"][0]["text"])
                self.assertEqual(payload["agent"], "agent-b")
                self.assertEqual(
                    [b["name"] for b in payload["bundles"]],
                    ["personal", "standards"],
                )

                # ACL violations come back as MCP isError results over the wire
                denied_resp = client.post(
                    "/mcp",
                    headers=session_b,
                    json={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "okf_write",
                            "arguments": {
                                "bundle": "standards",
                                "title": "Hack",
                                "content": "No",
                            },
                        },
                    },
                )
                self.assertEqual(denied_resp.status_code, 200, denied_resp.text)
                denied_result = self._parse_mcp_response(denied_resp)["result"]
                self.assertTrue(denied_result["isError"])
                err_payload = json.loads(denied_result["content"][0]["text"])
                self.assertEqual(err_payload["error"]["code"], "access_denied")
                self.assertEqual(
                    denied_result["structuredContent"]["error"]["code"], "access_denied"
                )

    def test_okf_import_tool_acl_dry_run_and_clean_bundle(self) -> None:
        import importlib

        src = self.base / "import_src" / "vault"
        (src / "nested").mkdir(parents=True)
        (src / "note.md").write_text(
            "# Imported Note\n\nHello bulk import.\n", encoding="utf-8"
        )
        (src / "nested" / "deep.md").write_text("Deep body text.\n", encoding="utf-8")
        outside = self.base / "outside" / "note.md"
        outside.parent.mkdir(parents=True)
        outside.write_text("# Outside\n\nNope.\n", encoding="utf-8")

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                # ro bundle is denied
                denied = server.okf_import(
                    source_dir=str(src), bundle="standards", dry_run=False
                )
                self.assertTrue(denied.is_error)
                self.assertEqual(
                    self._tool_payload(denied)["error"]["code"], "access_denied"
                )

                # Source outside bundle root and outside import_roots is denied
                blocked = server.okf_import(
                    source_dir=str(self.base / "outside"), bundle="proj"
                )
                self.assertTrue(blocked.is_error)
                self.assertEqual(
                    self._tool_payload(blocked)["error"]["code"], "access_denied"
                )

                # Dry run is the default and writes nothing
                plan_payload = self._tool_payload(
                    server.okf_import(
                        source_dir=str(src),
                        bundle="proj",
                        scope="imported",
                        import_id="tool-batch",
                    )
                )
                self.assertTrue(plan_payload["dry_run"])
                self.assertEqual(
                    sorted(e["path"] for e in plan_payload["would_create"]),
                    ["imported/nested/deep.md", "imported/note.md"],
                )
                self.assertFalse(
                    (self.base / "b_proj" / "imported" / "note.md").exists()
                )

                real_payload = self._tool_payload(
                    server.okf_import(
                        source_dir=str(src),
                        bundle="proj",
                        scope="imported",
                        dry_run=False,
                        import_id="tool-batch",
                    )
                )
                self.assertEqual(set(real_payload.keys()), set(plan_payload.keys()))
                self.assertEqual(real_payload["content_hash"], plan_payload["content_hash"])
                self.assertEqual(len(real_payload["created"]), 2)
                self.assertTrue(real_payload["index_updated"])
                self.assertEqual(real_payload["log_entries"], 2)
                self.assertEqual(real_payload["import_id"], "tool-batch")
                self.assertEqual(
                    real_payload["manifest_path"], "_archive/imports/tool-batch.json"
                )

                # Re-importing without overwrite rejects the whole batch (dry run too).
                conflict = server.okf_import(
                    source_dir=str(src), bundle="proj", scope="imported"
                )
                self.assertTrue(conflict.is_error)
                conflict_payload = self._tool_payload(conflict)
                self.assertEqual(conflict_payload["error"]["code"], "conflict")
                details = conflict_payload["error"]["details"]
                self.assertTrue(details["rejected"])
                self.assertTrue(details["dry_run"])
                self.assertEqual(
                    sorted(c["path"] for c in details["conflicts"]),
                    ["imported/nested/deep.md", "imported/note.md"],
                )

                browse = self._tool_payload(
                    server.okf_browse(bundle="proj", scope="imported")
                )
                self.assertEqual(browse["unindexed_documents"], [])
                self.assertEqual([d["path"] for d in browse["documents"]], ["imported/note.md"])
                self.assertEqual(browse["folders"], ["nested"])
                nested = self._tool_payload(
                    server.okf_browse(bundle="proj", scope="imported/nested")
                )
                self.assertEqual(nested["unindexed_documents"], [])
                self.assertEqual(
                    [d["path"] for d in nested["documents"]],
                    ["imported/nested/deep.md"],
                )

                hits = self._tool_payload(server.okf_search(query="bulk import", bundle="proj"))
                self.assertIn("imported/note.md", [h["path"] for h in hits["results"]])

                audit = self._tool_payload(server.okf_audit(bundle="proj"))
                self.assertEqual(audit["unindexed_documents"], [])
                self.assertEqual(audit["index_stale"], [])
                self.assertEqual(audit["index_missing_markers"], [])
                self.assertEqual(audit["frontmatter_issues"], [])

                # Revert is an rw tool too, and defaults to a dry run.
                revert_denied = server.okf_import_revert(
                    import_id="tool-batch", bundle="standards"
                )
                self.assertTrue(revert_denied.is_error)
                self.assertEqual(
                    self._tool_payload(revert_denied)["error"]["code"], "access_denied"
                )
                revert_plan = self._tool_payload(
                    server.okf_import_revert(import_id="tool-batch", bundle="proj")
                )
                self.assertTrue(revert_plan["dry_run"])
                self.assertEqual(
                    sorted(e["path"] for e in revert_plan["would_archive"]),
                    ["imported/nested/deep.md", "imported/note.md"],
                )
                self.assertTrue(
                    (self.base / "b_proj" / "imported" / "note.md").is_file()
                )
                reverted = self._tool_payload(
                    server.okf_import_revert(
                        import_id="tool-batch", bundle="proj", dry_run=False
                    )
                )
                self.assertEqual(len(reverted["archived"]), 2)
                self.assertFalse(
                    (self.base / "b_proj" / "imported" / "note.md").exists()
                )
                self.assertTrue(
                    (
                        self.base / "b_proj" / "_archive" / "imported" / "note.md"
                    ).is_file()
                )
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_streamable_http_health_hashes_match_wire_tools_list(self) -> None:
        import importlib
        from fastapi.testclient import TestClient

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)
            with TestClient(server.app) as client:
                health = client.get("/health")
                self.assertEqual(health.status_code, 200)
                payload = health.json()
                self.assertEqual(
                    set(payload),
                    {
                        "status",
                        "transport",
                        "storage",
                        "okf_version",
                        "server_version",
                        "started_at",
                        "schema_hash",
                        "contract_hash",
                    },
                )
                self.assertEqual(payload["status"], "online")
                self.assertEqual(payload["transport"], "streamable-http")
                self.assertEqual(payload["storage"], "okf")
                self.assertEqual(payload["okf_version"], "0.3")
                self.assertEqual(payload["server_version"], server.__version__)
                self.assertRegex(
                    payload["started_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
                )
                self.assertRegex(payload["schema_hash"], r"^sha256:[0-9a-f]{16}$")
                self.assertRegex(payload["contract_hash"], r"^sha256:[0-9a-f]{16}$")
                # Unauthenticated /health leaks no filesystem paths or bundle names.
                blob = json.dumps(payload)
                self.assertNotIn(str(self.base), blob)
                for name in ("standards", "proj", "personal"):
                    self.assertNotIn(name, blob)
                # git detail is opt-in (HEALTH_DETAIL=full), never in the default payload.
                self.assertNotIn("git_sha", payload)
                self.assertNotIn("git_branch", payload)
                self.assertNotIn("build_date", payload)

                # Client-side check: hash the tools/list result exactly as /health does.
                headers = {
                    "Authorization": "Bearer tok-a",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                init_resp = client.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": {"name": "okf-test", "version": "0.1"},
                        },
                    },
                )
                self.assertEqual(init_resp.status_code, 200, init_resp.text)
                init_payload = self._parse_mcp_response(init_resp)
                self.assertEqual(
                    init_payload["result"]["serverInfo"]["version"], server.__version__
                )
                session_headers = {
                    **headers,
                    "Mcp-Session-Id": init_resp.headers["mcp-session-id"],
                    "Mcp-Protocol-Version": init_payload["result"]["protocolVersion"],
                }
                client.post(
                    "/mcp",
                    headers=session_headers,
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                )
                list_resp = client.post(
                    "/mcp",
                    headers=session_headers,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                tools = self._parse_mcp_response(list_resp)["result"]["tools"]
                projected = sorted(
                    (
                        {
                            "name": tool["name"],
                            "description": tool.get("description", ""),
                            "inputSchema": tool.get("inputSchema", {}),
                        }
                        for tool in tools
                    ),
                    key=lambda item: item["name"],
                )
                blob_bytes = json.dumps(
                    projected, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                self.assertEqual(
                    payload["schema_hash"],
                    "sha256:" + hashlib.sha256(blob_bytes).hexdigest()[:16],
                )
                contract = sorted(
                    (
                        {"name": item["name"], "inputSchema": item["inputSchema"]}
                        for item in projected
                    ),
                    key=lambda item: item["name"],
                )
                contract_bytes = json.dumps(
                    contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                self.assertEqual(
                    payload["contract_hash"],
                    "sha256:" + hashlib.sha256(contract_bytes).hexdigest()[:16],
                )
                # Pinned vectors for the 12-tool server (2026-12-27, #41).
                # contract_hash depends only on name+inputSchema and is
                # environment-independent; descriptions (and therefore
                # schema_hash) are dedented at compile time on Python >= 3.13,
                # so the schema_hash vector is pinned for that case only.
                if len(tools) == 12:
                    self.assertEqual(payload["contract_hash"], "sha256:e2c7eba053673e5d")
                    if sys.version_info >= (3, 13):
                        self.assertEqual(
                            payload["schema_hash"], "sha256:d87dd79a6e7d76d6"
                        )

    def test_server_version_and_schema_hash_projection(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

        # server_version is read from pyproject.toml (single source of truth).
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(server.__version__, pyproject["project"]["version"])

        tmp_pyproject = self.base / "proj" / "pyproject.toml"
        tmp_pyproject.parent.mkdir(parents=True)
        tmp_pyproject.write_text(
            '[project]\nname = "okf-mcp-server"\nversion = "9.9.9"\n', encoding="utf-8"
        )
        self.assertEqual(server.read_project_version(tmp_pyproject), "9.9.9")
        with mock.patch.object(
            server.importlib_metadata,
            "version",
            side_effect=server.importlib_metadata.PackageNotFoundError("missing"),
        ):
            self.assertEqual(
                server.read_project_version(self.base / "missing.toml"), "unknown"
            )
            self.assertEqual(server.read_project_version(tmp_pyproject), "9.9.9")

        # Fixed projection on a fixture tool list: pinned canonical hashes.
        class _Tool:
            def __init__(self, name, description, parameters, **extra):
                self.name = name
                self.description = description
                self.parameters = parameters
                for key, value in extra.items():
                    setattr(self, key, value)

        class _Manager:
            def __init__(self, tools):
                self._tools = tools

            def list_tools(self):
                return list(self._tools)

        class _Server:
            def __init__(self, tools):
                self._tool_manager = _Manager(tools)

        fixture = [
            _Tool(
                "zeta_tool",
                "Second tool (Finnish: ääkköset).",
                {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "limit": {"type": "integer", "default": 5},
                    },
                },
                title="should be stripped",
                annotations={"readOnlyHint": True},
            ),
            _Tool("alpha_tool", "First tool.", {"type": "object", "properties": {}}),
        ]
        schema_hash, contract_hash = server.tools_schema_hashes(_Server(fixture))
        self.assertEqual(schema_hash, "sha256:216bd3820681820a")
        self.assertEqual(contract_hash, "sha256:33c6069439acd656")
        # Order-independent; extra per-tool fields stripped by the fixed projection.
        self.assertEqual(
            server.tools_schema_hashes(_Server(list(reversed(fixture)))),
            (schema_hash, contract_hash),
        )
        # A description edit moves schema_hash but not contract_hash.
        edited = [
            _Tool(
                "alpha_tool",
                "First tool (reworded).",
                {"type": "object", "properties": {}},
            ),
            _Tool(
                "zeta_tool",
                "Second tool (Finnish: ääkköset).",
                {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "limit": {"type": "integer", "default": 5},
                    },
                },
            ),
        ]
        edited_schema, edited_contract = server.tools_schema_hashes(_Server(edited))
        self.assertNotEqual(edited_schema, schema_hash)
        self.assertEqual(edited_contract, contract_hash)
        # A schema change moves both hashes.
        schema_changed = [
            _Tool(
                "alpha_tool",
                "First tool.",
                {"type": "object", "properties": {"new": {"type": "string"}}},
            ),
            _Tool(
                "zeta_tool",
                "Second tool (Finnish: ääkköset).",
                {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "limit": {"type": "integer", "default": 5},
                    },
                },
            ),
        ]
        changed_schema, changed_contract = server.tools_schema_hashes(
            _Server(schema_changed)
        )
        self.assertNotEqual(changed_schema, schema_hash)
        self.assertNotEqual(changed_contract, contract_hash)

        # HEALTH_DETAIL=full adds git sha/branch/build date to the payload.
        detail = server.build_health_payload(
            detail=True,
            build_details={
                "git_sha": "abc1234",
                "git_branch": "main",
                "build_date": "2026-12-27T12:00:00+00:00",
            },
        )
        self.assertEqual(detail["git_sha"], "abc1234")
        self.assertEqual(detail["git_branch"], "main")
        self.assertEqual(detail["build_date"], "2026-12-27T12:00:00+00:00")
        self.assertNotIn("git_sha", server.build_health_payload(detail=False))
        # Hashes are computed once at startup and reused by /health.
        self.assertEqual(
            server.build_health_payload()["schema_hash"], server.TOOLS_SCHEMA_HASH
        )
        self.assertEqual(
            server.build_health_payload()["contract_hash"], server.TOOLS_CONTRACT_HASH
        )

    def test_okf_bundles_reports_acl_scoped_stats(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)
            reset_bundle_stats_cache()

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                bundles = self._tool_payload(server.okf_bundles())["bundles"]
                by_name = {b["name"]: b for b in bundles}
                # ACL: only granted bundles appear, with no existence leak for others.
                self.assertEqual(set(by_name), {"proj", "standards"})
                for entry in bundles:
                    self.assertEqual(
                        set(entry),
                        {
                            "name",
                            "access",
                            "default",
                            "description",
                            "document_count",
                            "archived_count",
                            "last_updated",
                            "log_truncated",
                        },
                    )
                std = by_name["standards"]
                std_audit = self._tool_payload(server.okf_audit(bundle="standards"))
                self.assertEqual(std["document_count"], 1)
                self.assertEqual(std["document_count"], std_audit["document_count"])
                self.assertEqual(std["archived_count"], 0)
                self.assertIsNone(std["last_updated"])
                self.assertFalse(std["log_truncated"])

                written = self._tool_payload(
                    server.okf_write(bundle="proj", title="Proj One", content="Body.")
                )
                proj = next(
                    b
                    for b in self._tool_payload(server.okf_bundles())["bundles"]
                    if b["name"] == "proj"
                )
                self.assertEqual(proj["document_count"], 1)
                self.assertEqual(
                    proj["last_updated"],
                    self._tool_payload(server.okf_log(bundle="proj"))["entries"][0].split()[1],
                )
                audit_proj = self._tool_payload(server.okf_audit(bundle="proj"))
                self.assertEqual(proj["document_count"], audit_proj["document_count"])

                self._tool_payload(server.okf_delete(bundle="proj", path=written["path"]))
                proj_after = next(
                    b
                    for b in self._tool_payload(server.okf_bundles())["bundles"]
                    if b["name"] == "proj"
                )
                audit_after = self._tool_payload(server.okf_audit(bundle="proj"))
                self.assertEqual(proj_after["document_count"], audit_after["document_count"])
                self.assertEqual(proj_after["archived_count"], 1)
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

            agent_tok, cfg_tok = self._set_agent(server, "agent-b")
            try:
                names = [
                    b["name"] for b in self._tool_payload(server.okf_bundles())["bundles"]
                ]
                self.assertEqual(names, ["personal", "standards"])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)

    def test_lifecycle_provenance_over_mcp(self) -> None:
        import importlib

        with mock.patch.dict(
            os.environ,
            {
                "OKF_CONFIG_PATH": str(self.cfg_path),
                "TEST_TOK_A": "tok-a",
                "TEST_TOK_B": "tok-b",
            },
            clear=False,
        ):
            import server

            importlib.reload(server)

            agent_tok, cfg_tok = self._set_agent(server, "agent-a")
            try:
                with mock.patch(
                    "okf_store._utc_now_iso", return_value="2026-12-28T10:00:00Z"
                ):
                    written = self._tool_payload(
                        server.okf_write(
                            title="Lifecycle MCP",
                            content="Body.\n",
                            status="draft",
                            verified={"by": "human:reviewer", "at": "2026-12-28T09:00:00Z"},
                            stale_after="2027-01-31",
                            superseded_by="notes/next.md",
                            verify=True,
                        )
                    )
                fm = written["frontmatter"]
                self.assertEqual(fm["status"], "draft")
                self.assertEqual(fm["generated"], {"by": "process:agent-a", "at": "2026-12-28T10:00:00Z"})
                self.assertEqual(fm["stale_after"], "2027-01-31")
                self.assertEqual(fm["superseded_by"], "notes/next.md")
                self.assertEqual(
                    fm["verified"],
                    [
                        {"by": "human:reviewer", "at": "2026-12-28T09:00:00Z"},
                        {"by": "process:agent-a", "at": "2026-12-28T10:00:00Z"},
                    ],
                )
                read_back = self._tool_payload(
                    server.okf_read(bundle="proj", path=written["path"])
                )
                self.assertEqual(read_back["frontmatter"], fm)

                # verify=True appends a server-timed event; generated stays put
                # on a metadata-only update.
                with mock.patch(
                    "okf_store._utc_now_iso", return_value="2026-12-28T11:00:00Z"
                ):
                    updated = self._tool_payload(
                        server.okf_update(
                            path=written["path"], status="deprecated", verify=True
                        )
                    )
                ufm = updated["frontmatter"]
                self.assertEqual(ufm["status"], "deprecated")
                self.assertEqual(ufm["generated"], {"by": "process:agent-a", "at": "2026-12-28T10:00:00Z"})
                self.assertEqual(
                    ufm["verified"][-1],
                    {"by": "process:agent-a", "at": "2026-12-28T11:00:00Z"},
                )

                # Validation errors surface as machine-readable validation errors.
                bad = server.okf_update(path=written["path"], status="archived")
                self.assertTrue(bad.is_error)
                self.assertEqual(self._tool_payload(bad)["error"]["code"], "validation")
                bad_verify = server.okf_write(
                    title="Bad Verify", content="x", verify="2026-12-28T10:00:00Z"
                )
                self.assertTrue(bad_verify.is_error)

                # Archive -> restore round-trip keeps the explicit status via MCP.
                archived = self._tool_payload(
                    server.okf_delete(bundle="proj", path=written["path"], mode="archive")
                )
                restored = self._tool_payload(
                    server.okf_restore(bundle="proj", path=archived["archived_to"])
                )
                self.assertEqual(restored["status"], "deprecated")
                self.assertEqual(restored["frontmatter"]["status"], "deprecated")
                self.assertNotIn("archived_from_status", restored["frontmatter"])
            finally:
                server._agent_ctx.reset(agent_tok)
                server._config_ctx.reset(cfg_tok)


if __name__ == "__main__":
    unittest.main()
