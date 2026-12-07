"""Build a reproducible portable release zip for gentool.

The archive contains the compiled ``bin/`` helpers (when present), the Python
sources, documentation, examples and tools. Timestamps and ordering are fixed so
repeated builds from the same tree produce byte-identical archives.
"""

import argparse
import pathlib
import sys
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
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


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
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(rel, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix metadata, independent of the build host
            info.external_attr = (0o644 & 0xFFFF) << 16
            zf.writestr(info, path.read_bytes())
            written.append(rel)
    return written


def default_output() -> pathlib.Path:
    version = (ROOT / "src" / "gentool" / "VERSION").read_text(encoding="utf-8").strip()
    return ROOT / "dist" / f"gentool-{version}-windows-x64.zip"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the gentool portable release zip")
    parser.add_argument("--out", type=pathlib.Path, default=None, help="Output .zip path")
    args = parser.parse_args(argv)

    out = args.out or default_output()
    written = build_zip(out)
    print(f"Wrote {out} ({len(written)} files, {out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
