"""Platform behaviour: portable commands run off Windows, Windows-only ones refuse cleanly.

These run on Linux and macOS too, which is the point — the toolkit analyses Windows binaries
without needing Windows. No fixture is checked in: the PE used here is built by GENTOOL
itself (`build-shim`), so the test proves two things at once.
"""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
CLI = SRC / "gentool_cli.py"


def run(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, str(CLI), *args],
                          capture_output=True, text=True, env=env, timeout=timeout)


class TestHelp(unittest.TestCase):
    def test_help_works_on_any_platform(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("inspect-pe", r.stdout)
        self.assertIn("verify-ui", r.stdout)

    def test_version_works(self):
        r = run("--version")
        self.assertEqual(r.returncode, 0)
        self.assertIn("gentool", r.stdout)


class TestWindowsOnlyRefusesCleanly(unittest.TestCase):
    # argparse validates required options before the platform guard runs, which is the
    # right order - a malformed invocation should say what is missing. These are therefore
    # well-formed invocations of commands that would do real work on Windows.
    WELL_FORMED = {
        "verify-ui": ("anything.exe",),
        "trace-ui": ("anything.exe",),
        "build-installer": ("--config", "cfg.json", "--out", "Setup.exe"),
        "build-patcher": ("--config", "cfg.json", "--out", "Patch.exe"),
        "create-shim-shortcut": ("anything.exe",),
    }

    def test_each_windows_only_command_exits_three(self):
        for cmd, args in self.WELL_FORMED.items():
            with self.subTest(cmd=cmd):
                r = run(cmd, *args)
                if sys.platform == "win32":
                    self.skipTest("on Windows these are supposed to run")
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("requires Windows", r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_the_message_names_the_portable_commands(self):
        r = run("verify-ui", "x.exe")
        if sys.platform == "win32":
            self.skipTest("Windows")
        self.assertIn("inspect-pe", r.stderr)


class TestBadInputIsOneSentence(unittest.TestCase):
    def test_a_non_pe_file_is_an_error_not_a_traceback(self):
        r = run("inspect-pe", str(CLI))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("[ERR]", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_is6_list_on_a_non_is6_folder(self):
        r = run("is6-list", str(ROOT))
        self.assertEqual(r.returncode, 2)
        self.assertIn("data1.hdr", r.stderr)
        self.assertNotIn("Traceback", r.stderr)


class TestPortableAnalysis(unittest.TestCase):
    def test_build_a_shim_then_inspect_it(self):
        """No fixture: GENTOOL builds the PE it then analyses."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            dll = Path(d) / "shim.dll"
            b = run("build-shim", "--out", str(dll))
            self.assertEqual(b.returncode, 0, b.stderr)
            self.assertTrue(dll.exists() and dll.stat().st_size > 1024)
            i = run("inspect-pe", str(dll))
            self.assertEqual(i.returncode, 0, i.stderr)
            self.assertIn('"is_dll": true', i.stdout)
            self.assertIn('"arch": "x86"', i.stdout)


if __name__ == "__main__":
    unittest.main()
