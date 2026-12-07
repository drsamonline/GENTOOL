"""Build a reproducible portable release zip for gentool.

The archive contains the compiled ``bin/`` helpers (when present), the Python
sources, documentation, examples and tools. Timestamps and ordering are fixed so
repeated builds from the same tree produce byte-identical archives.
"""

import argparse
import hashlib
import os
import pathlib
import tempfile
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

INCLUDE_DIRS = ("bin", "src", "docs", "examples", "tools")
INCLUDE_FILES = (
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "ROADMAP.md",
    "pyproject.toml",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
)
EXCLUDE_DIRS = {".git", "__pycache__", ".pytest_cache", ".pyruntime", "dist"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".zip"}
#: Zip timestamps cannot predate the format, so this is the floor.
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def archive_time() -> tuple:
    """The timestamp every entry gets, honouring SOURCE_DATE_EPOCH.

    A fixed 1980 timestamp makes the archive reproducible but discards the only
    signal a user has about when it was built. SOURCE_DATE_EPOCH — set by the
    release workflow to the commit time — gives a real date while staying
    reproducible. Clamped to the zip epoch so a clock skew cannot produce an
    invalid archive.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if not raw:
        return FIXED_TIME
    try:
        stamp = time.gmtime(int(raw))
    except (ValueError, OverflowError, OSError):
        return FIXED_TIME
    candidate = (stamp.tm_year, stamp.tm_mon, stamp.tm_mday,
                 stamp.tm_hour, stamp.tm_min, stamp.tm_sec)
    return candidate if candidate >= FIXED_TIME else FIXED_TIME


def collect_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for name in INCLUDE_FILES:
        path = ROOT / name
        if path.is_file():
            files.append(path)
    for name in INCLUDE_DIRS:
        base = ROOT / name
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(ROOT).parts
            if any(part in EXCLUDE_DIRS for part in rel_parts):
                continue
            if path.suffix.lower() in EXCLUDE_SUFFIXES:
                continue
            files.append(path)
    return sorted(files, key=lambda p: p.relative_to(ROOT).as_posix())


def build_zip(out_path: pathlib.Path) -> list[str]:
    out_path = out_path.resolve()
    files = collect_files()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    stamp = archive_time()
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(rel, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix metadata, independent of the build host
            info.external_attr = (0o644 & 0xFFFF) << 16
            zf.writestr(info, path.read_bytes())
            written.append(rel)
    return written


def default_output() -> pathlib.Path:
    version = (ROOT / "src" / "gentool" / "VERSION").read_text(encoding="utf-8").strip()
    return ROOT / "dist" / f"gentool-{version}-windows-x64.zip"


def sha256_of(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_reproducible(reference: pathlib.Path) -> tuple[bool, str]:
    """Build again into a temporary file and compare with ``reference``."""
    with tempfile.TemporaryDirectory() as tmp:
        second = pathlib.Path(tmp) / "again.zip"
        build_zip(second)
        first_sha, second_sha = sha256_of(reference), sha256_of(second)
        return first_sha == second_sha, f"{first_sha[:16]} vs {second_sha[:16]}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the gentool portable release zip")
    parser.add_argument("--out", type=pathlib.Path, default=None, help="Output .zip path")
    parser.add_argument(
        "--verify-reproducible",
        action="store_true",
        help="Build a second archive and fail unless the two are byte-identical",
    )
    args = parser.parse_args(argv)

    out = args.out or default_output()
    written = build_zip(out)
    print(f"Wrote {out} ({len(written)} files, {out.stat().st_size} bytes)")
    print(f"sha256: {sha256_of(out)}")

    if args.verify_reproducible:
        same, detail = verify_reproducible(out)
        if not same:
            print(f"[FAIL] not reproducible: {detail}", file=__import__("sys").stderr)
            return 1
        print(f"[PASS] reproducible: {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
