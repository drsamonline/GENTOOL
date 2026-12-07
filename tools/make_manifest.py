"""Write MANIFEST.json describing a set of release artifacts.

A release is only verifiable if the publisher states what it should contain. This
walks a directory of built artifacts and records, for each one, its name, size and
SHA-256, alongside the version and the commit it was built from.

    python tools/make_manifest.py --dist dist --out dist/MANIFEST.json

Users verify a download with:

    sha256sum -c <(jq -r '.artifacts[] | "\\(.sha256)  \\(.name)"' MANIFEST.json)

The output is deterministic: artifacts are sorted by name and no wall-clock time
is recorded unless ``--timestamp`` is passed, so the manifest itself can be
diffed between builds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Extensions treated as release artifacts.
ARTIFACT_SUFFIXES = (".zip", ".whl", ".tar.gz", ".exe", ".dll")


def sha256_of(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def version() -> str:
    return (ROOT / "src" / "gentool" / "VERSION").read_text(encoding="utf-8").strip()


def commit() -> str:
    """The commit this release was built from, if it can be determined."""
    for env in ("GITHUB_SHA", "GIT_COMMIT"):
        value = os.environ.get(env)
        if value:
            return value.strip()
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def collect(dist: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for path in sorted(dist.rglob("*")):
        if not path.is_file():
            continue
        if path.name == "MANIFEST.json":
            continue
        if not path.name.lower().endswith(ARTIFACT_SUFFIXES):
            continue
        found.append(path)
    return found


def build_manifest(dist: pathlib.Path, *, include_timestamp: bool = False) -> dict:
    dist = pathlib.Path(dist)
    if not dist.is_dir():
        raise FileNotFoundError(f"distribution directory not found: {dist}")

    artifacts = []
    for path in collect(dist):
        artifacts.append(
            {
                "name": path.name,
                "path": path.relative_to(dist).as_posix(),
                "size": path.stat().st_size,
                "sha256": sha256_of(path),
            }
        )

    manifest = {
        "schema_version": "1.0",
        "product": "gentool",
        "version": version(),
        "commit": commit(),
        "platform": "windows-x64",
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    if include_timestamp:
        import datetime

        manifest["generated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(
            timespec="seconds"
        )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write MANIFEST.json for release artifacts")
    parser.add_argument("--dist", type=pathlib.Path, default=ROOT / "dist")
    parser.add_argument("--out", type=pathlib.Path, default=None)
    parser.add_argument(
        "--timestamp",
        action="store_true",
        help="Include generated_at, making the manifest itself non-deterministic",
    )
    args = parser.parse_args(argv)

    out = args.out or (args.dist / "MANIFEST.json")
    try:
        manifest = build_manifest(args.dist, include_timestamp=args.timestamp)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not manifest["artifacts"]:
        print(f"error: no release artifacts found under {args.dist}", file=sys.stderr)
        return 2

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"Wrote {out} ({manifest['artifact_count']} artifacts, version {manifest['version']})")
    for artifact in manifest["artifacts"]:
        print(f"  {artifact['sha256'][:16]}  {artifact['size']:>10}  {artifact['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
