#!/usr/bin/env python3
"""Minimal OKF v0.3 bundle validator.

Checks conformance (§11.1): every frontmatter block parses as a YAML mapping,
reserved files (index.md / log.md) agree with §8/§9. Plus hygiene checks:
concepts have type/title/description, lifecycle and trust fields are shaped
correctly, and in-bundle markdown links resolve (warnings only — broken links
are allowed by OKF §6.1).

Standalone: only the standard library and PyYAML are required, no server
imports. Archived documents under `_archive/` are skipped by default because
archiving sets `status: archived` and may drop `description`; pass `--archive`
to include them.

Usage: python3 scripts/validate_okf.py [bundle_root] [--archive]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

RESERVED = {"index.md", "log.md"}
ROOT_INDEX_KEYS = {"okf_version", "title", "description", "license"}
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2}))?$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
STATUS_VALUES = {"draft", "stable", "deprecated"}


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys and keeps timestamps as strings."""

    pass


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False):
    loader.flatten_mapping(node)
    mapping: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)
# Keep timestamps/dates as plain strings so the RFC 3339 regex checks see the raw value.
for _ch, _resolvers in list(_UniqueKeyLoader.yaml_implicit_resolvers.items()):
    _UniqueKeyLoader.yaml_implicit_resolvers[_ch] = [
        (tag, regexp)
        for tag, regexp in _resolvers
        if tag != "tag:yaml.org,2002:timestamp"
    ]


def split_frontmatter(text: str):
    """Return (frontmatter_text_or_None, body). Raises ValueError if unterminated."""
    if not (text.startswith("---\n") or text.startswith("---\r\n")):
        return None, text
    lines = text.splitlines(keepends=True)
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r\n") == "---":
            return "".join(lines[1:i]), "".join(lines[i + 1:])
    raise ValueError("unterminated frontmatter block")


def load_yaml(text: str):
    return yaml.load(text, Loader=_UniqueKeyLoader)


def is_ts(value) -> bool:
    return isinstance(value, str) and bool(TS_RE.match(value))


def check_bundle(root: Path, include_archive: bool = False):
    errors: list[str] = []
    warnings: list[str] = []
    concepts = 0

    files = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if not include_archive and "_archive" in rel.parts:
            continue
        if p.is_symlink():
            try:
                p.resolve().relative_to(root.resolve())
            except ValueError:
                warnings.append(f"{rel}: symlink escapes bundle root (ignored)")
                continue
        if p.is_file() and p.suffix == ".md":
            files.append(p)

    for p in files:
        rel = p.relative_to(root)
        rels = str(rel)
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rels}: not valid UTF-8")
            continue
        try:
            fm_text, body = split_frontmatter(text)
        except ValueError as exc:
            errors.append(f"{rels}: {exc}")
            continue

        # --- reserved files (§8, §9) ---
        if p.name in RESERVED:
            if p.name == "log.md":
                if fm_text is not None:
                    errors.append(f"{rels}: log.md must have no frontmatter (§9)")
            elif p.name == "index.md":
                if len(rel.parts) == 1:
                    # bundle-root index.md MAY have frontmatter (§8.1)
                    if fm_text is not None:
                        try:
                            meta = load_yaml(fm_text)
                        except Exception as exc:  # noqa: BLE001
                            errors.append(f"{rels}: frontmatter is not valid YAML: {exc}")
                            meta = None
                        if meta is not None and not isinstance(meta, dict):
                            errors.append(f"{rels}: frontmatter must be a YAML mapping (§4)")
                        elif isinstance(meta, dict):
                            for k in meta:
                                if k not in ROOT_INDEX_KEYS and not str(k).startswith("x-"):
                                    warnings.append(f"{rels}: non-standard bundle metadata key '{k}'")
                            v = meta.get("okf_version")
                            if v is not None and not isinstance(v, str):
                                warnings.append(f"{rels}: okf_version SHOULD be a quoted string (§8.1)")
                else:
                    if fm_text is not None:
                        errors.append(f"{rels}: subdirectory index.md must have no frontmatter (§8)")
            continue

        # --- non-reserved .md ---
        if fm_text is None:
            warnings.append(f"{rels}: no frontmatter — not a concept (§3.2), skipped")
            continue
        try:
            meta = load_yaml(fm_text)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{rels}: frontmatter is not valid YAML: {exc}")
            continue
        if not isinstance(meta, dict):
            errors.append(f"{rels}: frontmatter must be a YAML mapping (§4)")
            continue
        ctype = meta.get("type")
        if not ctype or not isinstance(ctype, str) or not ctype.strip():
            warnings.append(f"{rels}: no non-empty 'type' — not a concept (§3.2), skipped")
            continue

        concepts += 1
        if not meta.get("title"):
            warnings.append(f"{rels}: concept has no title")
        if not meta.get("description"):
            warnings.append(f"{rels}: concept has no description")

        status = meta.get("status")
        if status is not None and status not in STATUS_VALUES:
            warnings.append(f"{rels}: non-standard status '{status}'")

        gen = meta.get("generated")
        if gen is not None:
            if not isinstance(gen, dict) or not gen.get("by") or not is_ts(gen.get("at")):
                errors.append(f"{rels}: generated must be {{by, at}} with an RFC 3339 timestamp (§5.2)")

        ver = meta.get("verified")
        if ver is not None:
            items = ver if isinstance(ver, list) else [ver]
            for it in items:
                if not isinstance(it, dict) or not it.get("by") or not is_ts(it.get("at")):
                    errors.append(f"{rels}: verified entry must be {{by, at}} (§5.2)")

        stale = meta.get("stale_after")
        if stale is not None:
            if not (isinstance(stale, str) and (TS_RE.match(stale) or DATE_RE.match(stale))):
                warnings.append(f"{rels}: stale_after is not an RFC 3339 timestamp (§5.5)")

        sup = meta.get("superseded_by")
        if sup is not None and not isinstance(sup, str):
            warnings.append(f"{rels}: superseded_by should be a path string (§5.4)")

        # in-bundle links (warnings only: broken links are allowed, §6.1)
        # ignore links inside fenced code blocks and inline code spans
        link_body = re.sub(r"```.*?```", "", body, flags=re.S)
        link_body = re.sub(r"~~~.*?~~~", "", link_body, flags=re.S)
        link_body = re.sub(r"`[^`\n]*`", "", link_body)
        for m in LINK_RE.finditer(link_body):
            target = m.group(1)
            if target.startswith("#") or "://" in target or target.startswith("mailto:"):
                continue
            tpath = target.split("#", 1)[0]
            if not tpath:
                continue
            if tpath.startswith("/"):
                resolved = root / tpath.lstrip("/")
            else:
                resolved = (p.parent / tpath).resolve()
            try:
                resolved.relative_to(root.resolve())
            except ValueError:
                warnings.append(f"{rels}: link '{target}' escapes bundle root")
                continue
            if not resolved.exists():
                warnings.append(f"{rels}: broken link '{target}'")

    return concepts, errors, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="validate_okf.py",
        description="Validate an OKF v0.3 bundle directory (standalone, no server needed).",
    )
    parser.add_argument(
        "root",
        nargs="?",
        default="vault",
        help="bundle root directory (default: ./vault)",
    )
    parser.add_argument(
        "--archive",
        action="store_true",
        help="also validate documents under _archive/ (skipped by default)",
    )
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.is_dir():
        print(f"error: bundle root not found: {root}", file=sys.stderr)
        return 2
    concepts, errors, warnings = check_bundle(root, include_archive=args.archive)
    print(f"OKF v0.3 validation: {root}")
    print(f"  concepts: {concepts}  errors: {len(errors)}  warnings: {len(warnings)}")
    for e in errors:
        print(f"  ERROR   {e}")
    for w in warnings:
        print(f"  WARN    {w}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
