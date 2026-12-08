"""Verify that release artifacts carry a valid Authenticode signature.

A signed build that nobody checked is a guess: `signtool sign` returns 0 when it
wrote a signature, not when Windows will accept it. This runs `signtool verify
/pa` — the policy that rejects a chain the machine does not trust — over every
executable in the distribution directory.

    python tools/verify_release.py --dist dist
    python tools/verify_release.py --dist dist --require

`--require` makes an unsigned artifact a failure, for the release pipeline. Without
it the result is reported and the exit code stays 0, so a local run can inspect a
build that was never meant to be signed.

Set ``GENTOOL_REQUIRE_SIGNATURE=1`` in the environment for the same effect.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from gentool.signing import find_signtool, verify_signature  # noqa: E402

EXECUTABLE_SUFFIXES = (".exe", ".dll")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify release artifact signatures")
    parser.add_argument("--dist", type=pathlib.Path, default=ROOT / "dist")
    parser.add_argument(
        "--require",
        action="store_true",
        default=bool(os.environ.get("GENTOOL_REQUIRE_SIGNATURE")),
        help="Fail when an artifact is unsigned or its signature does not verify",
    )
    args = parser.parse_args(argv)

    if not args.dist.is_dir():
        print(f"error: distribution directory not found: {args.dist}", file=sys.stderr)
        return 2

    targets = [
        path for path in sorted(args.dist.rglob("*"))
        if path.is_file() and path.suffix.lower() in EXECUTABLE_SUFFIXES
    ]

    tool = find_signtool()
    if not targets:
        print(f"No executables under {args.dist}; nothing to verify.")
        return 0

    if tool is None:
        message = (
            f"signtool not found, so {len(targets)} executable(s) cannot be verified. "
            "Install the Windows SDK signing tools."
        )
        print(message, file=sys.stderr)
        # 'Could not check' is not 'verified'. Under --require that is a failure.
        return 1 if args.require else 0

    failures = 0
    for path in targets:
        result = verify_signature(path, command=[str(tool)])
        status = "OK    " if result["ok"] else "UNSIGNED"
        print(f"  {status}  {path.relative_to(args.dist)}")
        if not result["ok"]:
            failures += 1
            first_line = result["output"].splitlines()[0] if result["output"] else ""
            if first_line:
                print(f"           {first_line[:120]}")

    if failures and args.require:
        print(
            f"\n{failures} of {len(targets)} artifact(s) are not validly signed.",
            file=sys.stderr,
        )
        return 1
    if failures:
        print(f"\n{failures} of {len(targets)} artifact(s) are unsigned (not required here).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
