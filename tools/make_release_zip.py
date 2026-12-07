import os
import sys
import pathlib
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = (ROOT / "src" / "gentool" / "VERSION").read_text(encoding="utf-8").strip()
OUT = ROOT / "dist" / f"gentool-{VERSION}-repo.zip"
PREFIX = f"gentool-{VERSION}/"

SKIP_DIRS = {
    ".venv", "build", "dist", ".buildcheck", ".pytest_cache", "__pycache__",
    "temp", "tmp", ".git", ".idea", ".vscode",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".obj", ".pdb", ".ilk", ".exp", ".lib", ".bak",
                 ".gentool_bak", ".zip"}
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def wanted(path: pathlib.Path) -> bool:
    parts = path.relative_to(ROOT).parts
    if any(p in SKIP_DIRS or p.endswith(".egg-info") for p in parts):
        return False
    if path.suffix.lower() in SKIP_SUFFIXES:
        return False
    return path.is_file()


def main() -> int:
    files = sorted(p for p in ROOT.rglob("*") if wanted(p))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(PREFIX + rel, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if (path.stat().st_mode & 0o111) else 0o644) << 16
            zf.writestr(info, path.read_bytes())
    with zipfile.ZipFile(OUT) as zf:
        bad = zf.testzip()
        names = zf.namelist()
    if bad:
        print("CORRUPT entry:", bad)
        return 1
    print(f"wrote {OUT} ({len(names)} entries, {OUT.stat().st_size} bytes)")
    top = {}
    for n in names:
        key = n[len(PREFIX):].split("/")[0]
        top[key] = top.get(key, 0) + 1
    for key in sorted(top):
        print(f"  {key}: {top[key]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
