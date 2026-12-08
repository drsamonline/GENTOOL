#!/usr/bin/env python3
"""Render the badge row and the Support table from one source file.

The same Support table was hand-copied into GENTOOL, All4ONE, TTB, Sorta and
APEX, and the badge rows had already drifted: one repo used `6d8cff` where another
used `4C8DFF`, one used `licence-` and another `license-`, and the styles ranged
from `flat-square` to the default. That is what hand-copying produces.

    python tools/sync_readme_blocks.py --repo GENTOOL --write
    python tools/sync_readme_blocks.py --repo GENTOOL --check

`--check` exits 1 when the block in README.md is not what the source renders. CI
runs it, so drift fails a pull request instead of being discovered a year later.

The rendered regions are delimited by HTML comments, which do not render:

    <!-- badges:start -->
    ...
    <!-- badges:end -->
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "tools" / "readme_blocks.json"
README = ROOT / "README.md"

BADGES_START = "<!-- badges:start -->"
BADGES_END = "<!-- badges:end -->"
SUPPORT_START = "<!-- support:start -->"
SUPPORT_END = "<!-- support:end -->"


def load_source(path: pathlib.Path = SOURCE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _shield(label: str, value: str, colour: str, style: str) -> str:
    def esc(text: str) -> str:
        # shields.io wants literal dashes doubled and spaces as %20.
        return urllib.parse.quote(str(text).replace("-", "--").replace("_", "__"), safe="")

    return f"![{label}](https://img.shields.io/badge/{esc(label)}-{esc(value)}-{colour}?style={style})"


def render_badges(source: dict, repo: str) -> str:
    config = source["repos"].get(repo)
    if config is None:
        raise SystemExit(
            f"error: '{repo}' has no entry in {SOURCE.name}. Add one under 'repos'."
        )
    palette = source["palette"]
    style = source.get("style", "flat-square")
    lines = [BADGES_START]
    for badge in config.get("badges", []):
        colour = palette.get(badge.get("colour", "metric"), badge.get("colour", "metric"))
        lines.append(_shield(badge["label"], badge["value"], colour, style))
    lines.append(BADGES_END)
    return "\n".join(lines)


def render_support(source: dict) -> str:
    support = source["support"]
    lines = [SUPPORT_START, support["heading"], ""]
    if support.get("intro"):
        lines += [support["intro"], ""]
    lines += ["| | |", "|---|---|"]
    for label, value in support["rows"]:
        lines.append(f"| {label} | {value} |")
    lines.append(SUPPORT_END)
    return "\n".join(lines)


def _replace_block(text: str, start: str, end: str, replacement: str) -> tuple[str, bool]:
    """Replace the region between markers. Returns (text, changed)."""
    first = text.find(start)
    if first == -1:
        return text, False
    last = text.find(end, first)
    if last == -1:
        return text, False
    last += len(end)
    existing = text[first:last]
    if existing == replacement:
        return text, False
    return text[:first] + replacement + text[last:], True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render README badge and support blocks")
    parser.add_argument("--repo", required=True, help="Repository name, as keyed in the source file")
    parser.add_argument("--readme", type=pathlib.Path, default=README)
    parser.add_argument("--source", type=pathlib.Path, default=SOURCE)
    parser.add_argument("--write", action="store_true", help="Rewrite the blocks in the README")
    parser.add_argument("--check", action="store_true", help="Exit 1 when the blocks are stale")
    args = parser.parse_args(argv)

    source = load_source(args.source)
    text = args.readme.read_text(encoding="utf-8")

    wanted = [
        ("badges", render_badges(source, args.repo)),
        ("support", render_support(source)),
    ]

    problems: list[str] = []
    updated = text
    for name, block in wanted:
        start = BADGES_START if name == "badges" else SUPPORT_START
        end = BADGES_END if name == "badges" else SUPPORT_END
        if start not in updated:
            problems.append(
                f"{args.readme.name}: no '{name}' block. Add {start} and {end} where it belongs."
            )
            continue
        updated, changed = _replace_block(updated, start, end, block)
        if changed and not args.write:
            problems.append(f"{args.readme.name}: the '{name}' block is stale")

    if args.write:
        if updated != text:
            args.readme.write_text(updated, encoding="utf-8")
            print(f"updated {args.readme.name}")
        else:
            print(f"{args.readme.name} already matches the source")
        return 0

    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        print("\nRun: python tools/sync_readme_blocks.py --repo <name> --write", file=sys.stderr)
        return 1

    print(f"{args.readme.name} badge and support blocks match the source")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
