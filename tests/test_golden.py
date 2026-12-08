"""Golden-file tests for the report renderers.

The text, Markdown and SARIF renderers are the tool's user-facing output. A change
to them should be a decision, not a surprise — so one report of a fixed fixture is
frozen and compared on every run.

Regenerate deliberately with:

    GENTOOL_UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py

then read the diff before committing it. A golden file that is updated without
being read is a test that asserts nothing.
"""

import json
import os
import pathlib
import re
import tempfile

import pytest

from gentool import scanner

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden"
TARGET_PLACEHOLDER = "<TARGET>"


def build_fixture(root: pathlib.Path) -> pathlib.Path:
    """A small, deterministic application folder covering several finding types."""
    app = root / "app"
    app.mkdir(parents=True)

    # Two off-screen coordinates, plus a key that must NOT be treated as one.
    (app / "app.ini").write_bytes(
        b"[Window]\r\n"
        b"Left=64000\r\n"
        b"Top=-32000\r\n"
        b"Delay=5000\r\n"
        b"[Printer]\r\n"
        b"Left=100\r\n"
    )
    # An InstallShield 6 header, enough to be reported as a cabinet set.
    (app / "data1.hdr").write_bytes(b"ISc(" + bytes(0x300))
    # A DOS-era binary: MZ with no NE/LE/PE header.
    (app / "legacy.exe").write_bytes(b"MZ" + bytes(0x200))
    # Not a binary at all.
    (app / "readme.txt").write_text("nothing to see\n", encoding="ascii")
    return app


def normalise(text: str, app: pathlib.Path) -> str:
    """Replace the temporary path so the golden file is machine-independent."""
    resolved = str(app.resolve())
    text = text.replace(resolved, TARGET_PLACEHOLDER)
    text = text.replace(resolved.replace("\\", "/"), TARGET_PLACEHOLDER)
    # file:// URIs of the same directory
    text = re.sub(
        r"file:///[^\"']*" + re.escape(app.name),
        "file:///" + TARGET_PLACEHOLDER,
        text,
    )
    return text


def normalise_sarif(document: dict, app: pathlib.Path) -> dict:
    """Normalise a SARIF document structurally rather than by string surgery.

    String replacement was not portable: on Windows the source root is a
    ``file:///C:/...`` URI built from the resolved path, which can differ from the
    path the test resolved (8.3 short names, separator style, percent-encoding).
    Rewriting the known fields is deterministic on every platform.
    """
    resolved = str(app.resolve())
    variants = {resolved, resolved.replace("\\", "/"), app.as_posix()}

    def scrub(value):
        if isinstance(value, dict):
            return {key: scrub(item) for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            for variant in variants:
                if variant and variant in value:
                    value = value.replace(variant, TARGET_PLACEHOLDER)
            if value.startswith("file://"):
                return "file://" + TARGET_PLACEHOLDER + "/"
            return value
        return value

    document = scrub(document)
    for run in document.get("runs", []):
        bases = run.get("originalUriBaseIds")
        if isinstance(bases, dict) and "SRCROOT" in bases:
            bases["SRCROOT"] = {"uri": "file://" + TARGET_PLACEHOLDER + "/"}
    return document


def _check_or_update(name: str, actual: str) -> None:
    path = GOLDEN / name
    if os.environ.get("GENTOOL_UPDATE_GOLDEN"):
        GOLDEN.mkdir(parents=True, exist_ok=True)
        path.write_text(actual, encoding="utf-8", newline="\n")
        pytest.skip(f"updated {path.name}")
    assert path.is_file(), f"missing golden file {path}; run with GENTOOL_UPDATE_GOLDEN=1"
    expected = path.read_text(encoding="utf-8")
    assert actual == expected, (
        f"{name} changed.\n"
        f"If the change is intended, run GENTOOL_UPDATE_GOLDEN=1, read the diff, "
        f"then commit it.\n"
    )


@pytest.fixture(scope="module")
def report():
    with tempfile.TemporaryDirectory() as td:
        app = build_fixture(pathlib.Path(td))
        data = scanner.scan_directory(app, offscreen_threshold=3200)
        yield app, data


def test_markdown_report_matches_golden(report):
    app, data = report
    _check_or_update("scan_report.md", normalise(scanner.scan_to_markdown(data), app))


def test_sarif_report_matches_golden(report):
    app, data = report
    document = normalise_sarif(scanner.scan_to_sarif(data), app)
    rendered = json.dumps(document, indent=2, sort_keys=True) + "\n"
    _check_or_update("scan_report.sarif", rendered)


def test_html_report_matches_golden(report):
    from gentool import report as report_module

    app, data = report
    _check_or_update("scan_report.html", normalise(report_module.scan_to_html(data), app))


def test_the_fixture_exercises_several_rules(report):
    """A golden file is only worth freezing if it covers something."""
    _, data = report
    rules = {item["rule"] for item in _findings(data)}
    assert len(rules) >= 2, f"fixture only produced {rules}"


def _findings(data):
    from gentool.report import collect_findings

    return collect_findings(data)
