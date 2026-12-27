from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "validate_okf.py"

_spec = importlib.util.spec_from_file_location("validate_okf", SCRIPT)
validate_okf = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(validate_okf)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TestValidateOkf(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _good_bundle(self) -> None:
        _write(
            self.root / "index.md",
            '---\nokf_version: "0.3"\ntitle: Test bundle\ndescription: Demo bundle\n---\n\n# Test bundle\n',
        )
        _write(self.root / "log.md", "# Change Log\n\n## 2026-01-01\n\n- 2026-01-01T00:00:00Z [agent-a] WRITE note.md — created\n")
        _write(self.root / "decisions" / "index.md", "# Decisions\n")
        _write(
            self.root / "decisions" / "new-choice.md",
            "---\n"
            "type: decision\n"
            "title: New choice\n"
            "description: Chosen approach\n"
            "status: stable\n"
            "generated:\n"
            "  by: agent-a\n"
            "  at: 2026-01-01T12:00:00Z\n"
            "verified:\n"
            "  - by: reviewer\n"
            "    at: 2026-01-02T09:30:00Z\n"
            "stale_after: 2027-01-01\n"
            "superseded_by: decisions/other.md\n"
            "---\n\n"
            "# New choice\n\n"
            "See [note](../note.md) and [anchor](#section).\n\n"
            "```markdown\n[not a link](missing-in-code.md)\n```\n\n"
            "Inline `[also ignored](missing-inline.md)` stays quiet.\n",
        )
        _write(
            self.root / "note.md",
            "---\n"
            "type: note\n"
            "title: Note\n"
            "description: Short note\n"
            "---\n\n"
            "# Note\n\n"
            "Back to [new choice](decisions/new-choice.md).\n",
        )

    def test_good_bundle_has_no_findings(self) -> None:
        self._good_bundle()
        concepts, errors, warnings = validate_okf.check_bundle(self.root)
        self.assertEqual(concepts, 2)
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

    def test_broken_bundle_reports_errors_and_warnings(self) -> None:
        self._good_bundle()
        _write(
            self.root / "bad-generated.md",
            "---\n"
            "type: note\n"
            "title: Bad generated\n"
            "description: Broken trust metadata\n"
            "generated:\n"
            "  by: agent-a\n"
            "  at: not-a-timestamp\n"
            "verified:\n"
            "  - by: reviewer\n"
            "---\n\n"
            "# Bad generated\n",
        )
        _write(
            self.root / "warnings.md",
            "---\n"
            "type: note\n"
            "status: weird\n"
            "stale_after: soon\n"
            "superseded_by:\n"
            "  - decisions/new-choice.md\n"
            "---\n\n"
            "Broken [link](does-not-exist.md) and [escape](../../outside.md).\n",
        )
        _write(self.root / "decisions" / "bad-index.md", "---\ntype: note\n---\n\n# x\n")
        _write(self.root / "decisions" / "index.md", "---\ntype: note\n---\n\n# Decisions\n")
        _write(self.root / "log.md", "---\ntype: log\n---\n\n# Change Log\n")
        _write(self.root / "no-frontmatter.md", "# Just a heading\n")
        _write(self.root / "unterminated.md", "---\ntype: note\ntitle: x\n")
        _write(self.root / "dup-keys.md", "---\ntype: note\ntype: note\n---\n\nx\n")

        concepts, errors, warnings = validate_okf.check_bundle(self.root)

        self.assertEqual(concepts, 5)
        joined_errors = "\n".join(errors)
        self.assertIn("bad-generated.md: generated must be {by, at}", joined_errors)
        self.assertIn("bad-generated.md: verified entry must be {by, at}", joined_errors)
        self.assertIn("decisions/index.md: subdirectory index.md must have no frontmatter", joined_errors)
        self.assertIn("log.md: log.md must have no frontmatter", joined_errors)
        self.assertIn("unterminated.md: unterminated frontmatter block", joined_errors)
        self.assertIn("dup-keys.md: frontmatter is not valid YAML", joined_errors)
        self.assertIn("no-frontmatter.md: no frontmatter", "\n".join(warnings))
        self.assertIn("no frontmatter — not a concept", "\n".join(warnings))

        joined_warnings = "\n".join(warnings)
        self.assertIn("warnings.md: concept has no title", joined_warnings)
        self.assertIn("warnings.md: concept has no description", joined_warnings)
        self.assertIn("warnings.md: non-standard status 'weird'", joined_warnings)
        self.assertIn("warnings.md: stale_after is not an RFC 3339 timestamp", joined_warnings)
        self.assertIn("warnings.md: superseded_by should be a path string", joined_warnings)
        self.assertIn("warnings.md: broken link 'does-not-exist.md'", joined_warnings)
        self.assertIn("warnings.md: link '../../outside.md' escapes bundle root", joined_warnings)
        self.assertNotIn("missing-in-code.md", joined_warnings)
        self.assertNotIn("missing-inline.md", joined_warnings)

    def test_archive_skipped_by_default_and_included_with_flag(self) -> None:
        self._good_bundle()
        _write(
            self.root / "_archive" / "old.md",
            "---\ntype: note\ntitle: Old\nstatus: archived\n---\n\n# Old\n",
        )

        _, errors, warnings = validate_okf.check_bundle(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])
        self.assertFalse(any("_archive" in line for line in warnings))

        _, errors, warnings = validate_okf.check_bundle(self.root, include_archive=True)
        self.assertEqual(errors, [])
        self.assertTrue(any("_archive/old.md: concept has no description" in w for w in warnings))
        self.assertTrue(any("_archive/old.md: non-standard status 'archived'" in w for w in warnings))

    def test_cli_exit_codes_and_archive_flag(self) -> None:
        self._good_bundle()
        _write(self.root / "_archive" / "bad.md", "---\ntype: note\n---\n")

        good = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
        self.assertIn("errors: 0", good.stdout)

        _write(self.root / "broken.md", "---\ntype: note\ngenerated: nope\n---\n\nx\n")
        broken = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(broken.returncode, 1, broken.stdout + broken.stderr)
        self.assertIn("ERROR   broken.md: generated must be {by, at}", broken.stdout)

        archive = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), "--archive"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertIn("_archive/bad.md", archive.stdout)

        missing = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root / "nope")],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(missing.returncode, 2)
        self.assertIn("bundle root not found", missing.stderr)


if __name__ == "__main__":
    unittest.main()
