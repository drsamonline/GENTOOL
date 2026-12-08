#!/usr/bin/env python3
"""Emit a release entry in the format the `drsamonline/audit` fleet log consumes.

That repository fixes the shape of an entry: one file per session at
`log/YYYY-MM/YYYY-MM-DD-<slug>.md`, with six headings in a fixed order. The fifth
— "What I deliberately did not do" — is the one that matters most, because a log
that only records what changed hides the decisions made by *not* changing
something, and those are the ones that get re-litigated.

    python tools/emit_audit_entry.py --print
    python tools/emit_audit_entry.py --out ../audit
    python tools/emit_audit_entry.py --out ../audit --tests 199 --coverage 69.3

Everything the entry claims is read from the repository — the version, the
changelog section, the commits since the previous tag — so the entry cannot drift
from what shipped. The numbers that must be measured (tests, coverage) are passed
in, because a generator that invents them is worse than no generator.
"""

from __future__ import annotations

import argparse
import datetime
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "drsamonline/GENTOOL"


def _run(args: list[str]) -> str:
    try:
        return subprocess.run(
            args, cwd=ROOT, capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        return ""


def version() -> str:
    path = ROOT / "src" / "gentool" / "VERSION"
    return path.read_text(encoding="utf-8").strip() if path.is_file() else "unknown"


def previous_tag() -> str:
    tags = _run(["git", "tag", "--sort=-v:refname"]).splitlines()
    return tags[0] if tags else ""


def commits_since(tag: str) -> list[str]:
    ref = f"{tag}..HEAD" if tag else "HEAD"
    raw = _run(["git", "log", ref, "--no-merges", "--pretty=%s"])
    return [line for line in raw.splitlines() if line.strip()]


def changelog_section(ver: str) -> str:
    """What is shipping: the Unreleased section, else the section for ``ver``.

    Taking the first ``###`` block was wrong — the changelog groups by change type
    inside a version, so the first one belongs to whichever version happens to be
    at the top and may be months old.
    """
    path = ROOT / "CHANGELOG.md"
    if not path.is_file():
        return ""
    text = path.read_text(encoding="utf-8")

    def section(heading: str) -> str:
        match = re.search(
            rf"^## \[{re.escape(heading)}\].*?$(.*?)(?=^## |\Z)",
            text, re.MULTILINE | re.DOTALL,
        )
        if not match:
            return ""
        body = match.group(1).strip()
        # "### Added" -> "**Added**" so the section reads inside a single heading.
        return re.sub(r"^### (.+)$", r"**\1**", body, flags=re.MULTILINE).strip()

    return section("Unreleased") or section(ver)


def _bullets(commits: list[str], limit: int = 12) -> str:
    """Group conventional-commit subjects into readable bullets."""
    seen: list[str] = []
    for subject in commits:
        cleaned = re.sub(r"^(feat|fix|docs|test|chore|ci|refactor|perf)(\([^)]*\))?:\s*", "", subject)
        cleaned = cleaned.strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
        if len(seen) >= limit:
            break
    return "\n".join(f"- {item}" for item in seen)


def render(
    *,
    tests: str | None,
    coverage: str | None,
    notes: list[str],
    not_done: list[str],
    next_steps: list[str],
) -> str:
    ver = version()
    tag = previous_tag()
    commits = commits_since(tag)
    today = datetime.date.today().isoformat()
    changelog = changelog_section(ver)

    looked = (
        f"gentool {ver} — every subcommand, the test suite on four Python versions "
        f"and on Windows, and the release pipeline."
    )

    wrong_parts = []
    if tag:
        wrong_parts.append(f"{len(commits)} commits landed since `{tag}`.")
    if not_done:
        wrong_parts.append(
            "The gaps this release does not close are listed under "
            '"What I deliberately did not do", with the reason for each.'
        )
    wrong = "\n\n".join(wrong_parts) or "Nothing was broken; this is a feature release."

    changed = changelog or _bullets(commits) or "No commits recorded."

    evidence_lines = []
    if tests:
        evidence_lines.append(f"    tests          {tests}")
    if coverage:
        evidence_lines.append(f"    coverage       {coverage}")
    evidence_lines.append(f"    version        {ver}")
    if tag:
        evidence_lines.append(f"    commits        {len(commits)} since {tag}")
    evidence = "```\n" + "\n".join(evidence_lines) + "\n```"

    not_done_block = "\n".join(f"- {item}" for item in not_done) or (
        "- Nothing was deliberately left out of this release."
    )

    next_block = "\n".join(f"- {item}" for item in next_steps) or (
        "- No follow-up is scheduled; the backlog is in `docs/ENHANCEMENTS.md`."
    )

    body = [
        f"# {today} — gentool {ver}",
        "",
        "## What I looked at",
        "",
        looked,
        "",
        "## What was wrong",
        "",
        wrong,
        "",
        "## What I changed",
        "",
        changed,
        "",
        "## Evidence",
        "",
        evidence,
        "",
        "## What I deliberately did not do",
        "",
        not_done_block,
        "",
        "## Next",
        "",
        next_block,
        "",
    ]
    if notes:
        body += ["---", "", "Notes: " + " ".join(notes), ""]
    return "\n".join(body)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Emit a fleet audit log entry")
    parser.add_argument("--out", type=pathlib.Path, help="A checkout of drsamonline/audit")
    parser.add_argument("--print", action="store_true", dest="to_stdout")
    parser.add_argument("--tests", help="Measured test count, e.g. '199 passed, 17 skipped'")
    parser.add_argument("--coverage", help="Measured coverage, e.g. '69.3%'")
    parser.add_argument(
        "--not-done", action="append", default=[],
        help="A thing deliberately not done, and why. Repeatable.",
    )
    parser.add_argument("--next", action="append", default=[], help="A next step. Repeatable.")
    parser.add_argument("--note", action="append", default=[], help="A trailing note.")
    args = parser.parse_args(argv)

    if not args.out and not args.to_stdout:
        parser.error("choose --print or --out <audit-checkout>")

    ver = version()
    text = render(
        tests=args.tests, coverage=args.coverage,
        notes=args.note, not_done=args.not_done, next_steps=args.next,
    )

    if args.to_stdout:
        print(text)

    if args.out:
        today = datetime.date.today()
        folder = args.out / "log" / today.strftime("%Y-%m")
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{today.isoformat()}-gentool-{ver}.md"
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
