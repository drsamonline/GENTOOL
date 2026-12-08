"""Repository hygiene, metadata parity, CLI-claim, schema, link, and privacy self-checks."""

import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    r"C:\\Users\\Admin",
    r"C:/Users/Admin",
    r"G:\\WORK\\",
    r"G:/WORK/",
    r"G:\\WORK2",
]

TEXT_EXTS = {
    ".py", ".cs", ".rs", ".md", ".yml", ".yaml", ".ps1", ".toml", ".json", ".txt", ""
}

# Local tool environments and build outputs are not repository sources.
EXCLUDED_DIRS = {".git", "__pycache__", ".venv", ".pyruntime", ".buildcheck", "build", "dist"}


def _excluded(path: pathlib.Path) -> bool:
    try:
        parts = path.relative_to(ROOT).parts
    except ValueError:
        parts = path.parts
    return any(part in EXCLUDED_DIRS for part in parts)


def check_version_parity() -> list[str]:
    errs = []
    version_file = ROOT / "src" / "gentool" / "VERSION"
    if not version_file.is_file():
        return ["Missing required file: src/gentool/VERSION"]
    ver = version_file.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?", ver):
        errs.append(f"src/gentool/VERSION is not a release version: {ver!r}")

    # The version must be read from the file, never duplicated as a literal.
    init_py = (ROOT / "src" / "gentool" / "__init__.py").read_text(encoding="utf-8")
    if re.search(r'__version__\s*=\s*"', init_py):
        errs.append("__init__.py hardcodes __version__; it must read src/gentool/VERSION")
    if "__version__ = _read_version()" not in init_py:
        errs.append("__init__.py does not derive __version__ from the VERSION file")

    pyproj = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if not re.search(r'^version\s*=\s*\{', pyproj, re.MULTILINE):
        if re.search(r'^version\s*=\s*"', pyproj, re.MULTILINE):
            errs.append("pyproject.toml hardcodes version; use dynamic = [\"version\"]")
    if 'version = { file = "src/gentool/VERSION" }' not in pyproj:
        errs.append("pyproject.toml does not read the version from src/gentool/VERSION")

    gui = ROOT / "src" / "gentool_gui" / "main.rs"
    if gui.is_file() and "option_env!(\"GENTOOL_VERSION\")" not in gui.read_text(encoding="utf-8"):
        errs.append("GUI main.rs does not take its version from GENTOOL_VERSION")

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{ver}]" not in changelog:
        errs.append(f"CHANGELOG.md missing heading for [{ver}]")
    return errs


def check_required_files() -> list[str]:
    required = [
        "README.md",
        "ROADMAP.md",
        "LICENSE",
        "src/gentool/VERSION",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        ".gitignore",
        "pyproject.toml",
        ".github/workflows/ci.yml",
        "tools/build_all.ps1",
        "src/gentool_cli.py",
    ]
    return [f"Missing required file: {r}" for r in required if not (ROOT / r).exists()]


def check_markdown_links() -> list[str]:
    errs = []
    link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    for md in ROOT.rglob("*.md"):
        if _excluded(md):
            continue
        text = md.read_text(encoding="utf-8")
        for target in link_re.findall(text):
            target = target.strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_no_anchor = target.split("#", 1)[0]
            if not target_no_anchor:
                continue
            resolved = (md.parent / target_no_anchor).resolve()
            if not resolved.exists():
                errs.append(f"Broken relative link in {md.relative_to(ROOT)}: {target}")
    return errs


def check_examples_json() -> list[str]:
    errs = []
    required_keys = {
        "sample_setup_config.json": {"app_name", "version", "default_dir", "main_exe", "source_dir"},
        "sample_patch_config.json": {"app_name", "default_dir", "marker_exe", "layers"},
        "sample_pe_patch_spec.json": None,
        "sample_profile.json": {"name", "scan", "ini"},
    }
    for name, req in required_keys.items():
        fp = ROOT / "examples" / name
        if not fp.is_file():
            errs.append(f"Missing example file: examples/{name}")
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errs.append(f"Invalid JSON in examples/{name}: {exc}")
            continue
        if not isinstance(obj, dict) or not obj:
            errs.append(f"Example JSON examples/{name} must be a non-empty object")
            continue
        if req is not None:
            missing = req - set(obj.keys())
            if missing:
                errs.append(f"Example examples/{name} missing keys: {sorted(missing)}")
    return errs


def check_documented_cli_claims() -> list[str]:
    errs = []
    cli = ROOT / "src" / "gentool_cli.py"
    documented_cmds = set()
    cmd_re = re.compile(r"gentool_cli\.py\s+([a-z0-9-]+)")
    for md in [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]:
        if md.is_file():
            documented_cmds.update(cmd_re.findall(md.read_text(encoding="utf-8")))

    for cmd in sorted(documented_cmds):
        res = subprocess.run(
            [sys.executable, "-B", str(cli), cmd, "--help"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            errs.append(f"Documented CLI subcommand '{cmd}' failed --help (rc={res.returncode}): {res.stderr.strip()}")
    return errs


def _portable_block(source: str) -> str:
    """The PORTABLE_COMMANDS tuple lives in _win32.py, not the CLI."""
    win32 = (ROOT / "src" / "gentool" / "_win32.py").read_text(encoding="utf-8")
    start = win32.find("PORTABLE_COMMANDS = (")
    end = win32.find(")", start)
    return win32[start:end]


def check_readme_blocks() -> list[str]:
    """The badge row and Support table must match tools/readme_blocks.json."""
    import subprocess

    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "sync_readme_blocks.py"),
         "--repo", "GENTOOL", "--check"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        return [line for line in detail if line.strip()][:3]
    return []


def check_command_count() -> list[str]:
    """The advertised command count must match the parser.

    This number appears in the README badge, the landing page and the audit, and
    it has been hand-corrected four times. Deriving it from the source removes
    the whole class of error.
    """
    errs: list[str] = []
    source = (ROOT / "src" / "gentool_cli.py").read_text(encoding="utf-8")
    real = len(re.findall(r'sub\.add_parser\(\s*"[a-z0-9-]+"', source))
    if real == 0:
        return ["could not count subcommands in src/gentool_cli.py"]

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    badge = re.search(r"badge/commands-(\d+)-", readme)
    if not badge:
        errs.append("README.md has no commands-N badge")
    elif int(badge.group(1)) != real:
        errs.append(f"README badge says {badge.group(1)} commands, parser has {real}")

    landing = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    stat = re.search(r"<b>(\d+)</b><span>CLI commands</span>", landing)
    if not stat:
        errs.append("docs/index.html has no CLI commands stat")
    elif int(stat.group(1)) != real:
        errs.append(f"landing page says {stat.group(1)} CLI commands, parser has {real}")

    # Prose drifts too. "N of the M commands" appears in the README, the FAQ and
    # the platform page; the machine-checked badge stayed right while these went
    # stale twice. Check the pattern wherever it appears.
    portable = len(re.findall(r'^    "', _portable_block(source), re.MULTILINE))
    for doc in sorted((ROOT / "docs").glob("*.md")) + [ROOT / "README.md"]:
        if doc.name in ("SESSION_STATE.md",):
            continue  # an internal log; its history entries are meant to be dated
        text = doc.read_text(encoding="utf-8")
        for first, second in re.findall(r"(\d+) of (?:the )?(\d+) commands", text):
            if int(second) != real or int(first) != portable:
                errs.append(
                    f"{doc.name} says '{first} of {second} commands', "
                    f"actual is {portable} of {real}"
                )

    cli_doc = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
    documented = len(re.findall(r"^### `", cli_doc, re.MULTILINE))
    if documented != real:
        errs.append(f"docs/CLI.md documents {documented} commands, parser has {real}")
    return errs


def check_landing_mirror() -> list[str]:
    """The root index.html is what GitHub Pages serves; it must match docs/.

    Pages publishes from the branch root, so the site index is the mirror, not
    docs/index.html. A stale mirror is a stale public site, which is exactly the
    kind of drift a human will not notice.
    """
    errs: list[str] = []
    source = ROOT / "docs" / "index.html"
    mirror = ROOT / "index.html"
    if not source.is_file():
        return ["Missing docs/index.html (the landing page source)"]
    if not mirror.is_file():
        return ["Missing index.html (the mirror GitHub Pages serves)"]

    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import sync_landing
    finally:
        sys.path.pop(0)

    if mirror.read_text(encoding="utf-8") != sync_landing.render():
        errs.append(
            "index.html is out of date with docs/index.html; run 'python tools/sync_landing.py'"
        )
    return errs


def check_forbidden_strings() -> list[str]:
    errs = []
    self_path = pathlib.Path(__file__).resolve()
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if path.resolve() == self_path:
            continue
        if _excluded(path):
            continue
        if path.suffix.lower() not in TEXT_EXTS:
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pat in FORBIDDEN_PATTERNS:
            if re.search(pat, content, re.IGNORECASE):
                errs.append(f"Forbidden local/private pattern '{pat}' in {path.relative_to(ROOT)}")
    return errs


def main() -> int:
    all_errs = []
    all_errs.extend(check_required_files())
    all_errs.extend(check_version_parity())
    all_errs.extend(check_markdown_links())
    all_errs.extend(check_examples_json())
    all_errs.extend(check_documented_cli_claims())
    all_errs.extend(check_landing_mirror())
    all_errs.extend(check_command_count())
    all_errs.extend(check_readme_blocks())
    all_errs.extend(check_forbidden_strings())
    if all_errs:
        for e in all_errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    print("[PASS] All gentool repository self-checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
