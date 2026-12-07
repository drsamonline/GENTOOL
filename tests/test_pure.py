"""Platform-independent tests.

These run on Linux, macOS and Windows, and they exist because the rest of the
suite could not: before this file, importing ``gentool`` raised
``AttributeError: module 'ctypes' has no attribute 'WinDLL'`` off Windows, so the
whole suite failed at collection and CI (Windows-only) never noticed.

Every test here is a regression guard for audit findings A1 and C-level
portability defects.
"""

import pathlib
import subprocess
import sys
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
CLI = SRC / "gentool_cli.py"
IS_WINDOWS = sys.platform == "win32"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import gentool  # noqa: E402
from gentool import manifest, sxs  # noqa: E402
from gentool._win32 import IS_WINDOWS as WIN32_FLAG  # noqa: E402
from gentool._win32 import PORTABLE_COMMANDS, LazyDLL, require_windows  # noqa: E402
from gentool.shortcut import GUID  # noqa: E402


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(CLI), *args],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )


class ImportSurfaceTests(unittest.TestCase):
    """A1: the package must import and report its version on any platform."""

    def test_package_imports(self):
        self.assertRegex(gentool.__version__, r"^\d+\.\d+\.\d+")

    def test_windows_only_modules_import_off_windows(self):
        # These two were the modules that made the package unimportable.
        import gentool.shortcut  # noqa: F401
        import gentool.ui_verifier  # noqa: F401

    def test_is_windows_flag_matches_platform(self):
        self.assertEqual(WIN32_FLAG, sys.platform == "win32")

    def test_cli_version_exits_zero(self):
        res = _run_cli("--version")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(gentool.__version__, res.stdout)

    def test_every_documented_subcommand_parses(self):
        """Every subcommand must answer --help, on every platform."""
        import re

        source = CLI.read_text(encoding="utf-8")
        names = sorted(set(re.findall(r'sub\.add_parser\("([a-z0-9-]+)"', source)))
        self.assertGreaterEqual(len(names), 29)
        for name in names:
            with self.subTest(command=name):
                res = _run_cli(name, "--help")
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr.strip()[:300]}")

    def test_portable_commands_are_a_subset_of_real_commands(self):
        import re

        source = CLI.read_text(encoding="utf-8")
        real = set(re.findall(r'sub\.add_parser\("([a-z0-9-]+)"', source))
        self.assertTrue(set(PORTABLE_COMMANDS) <= real)


class LazyBindingTests(unittest.TestCase):
    """A1: no DLL may load at import time."""

    def test_lazydll_does_not_resolve_at_construction(self):
        dll = LazyDLL("definitely_not_a_real_library")
        self.assertIsNone(dll._handle)

    @unittest.skipIf(IS_WINDOWS, "on Windows the DLL genuinely loads")
    def test_lazydll_raises_clear_error_off_windows(self):
        dll = LazyDLL("user32")
        with self.assertRaises(RuntimeError) as ctx:
            dll.GetForegroundWindow()
        message = str(ctx.exception)
        self.assertIn("requires Windows", message)
        self.assertIn("scan", message)  # tells the user what does work

    @unittest.skipIf(IS_WINDOWS, "on Windows the guard is a no-op")
    def test_require_windows_names_the_portable_commands(self):
        with self.assertRaises(RuntimeError) as ctx:
            require_windows("some feature")
        self.assertIn("some feature", str(ctx.exception))
        for cmd in ("scan", "inspect-pe", "is6-extract"):
            self.assertIn(cmd, str(ctx.exception))


class GuidLayoutTests(unittest.TestCase):
    """A GUID is a fixed 16-byte Win32 structure, not a platform-dependent one.

    ``ctypes.wintypes.DWORD`` is ``c_ulong``, which is 8 bytes on LP64 Linux, so
    the naive struct was 24 bytes off Windows. It also has to serialise exactly
    like ``uuid.UUID.bytes_le`` or every COM call would receive a wrong CLSID.
    """

    CASES = (
        "{00021401-0000-0000-C000-000000000046}",  # CLSID_ShellLink
        "{000214F9-0000-0000-C000-000000000046}",  # IID_IShellLinkW
        "{0000010B-0000-0000-C000-000000000046}",  # IID_IPersistFile
        "{11111111-2222-3333-4444-555555555555}",
        "AABBCCDD-1122-3344-5566-778899AABBCC",
        "{DEADBEEF-CAFE-BABE-0123-456789ABCDEF}",
    )

    def test_size_is_sixteen_bytes(self):
        import ctypes

        self.assertEqual(ctypes.sizeof(GUID), 16)

    def test_bytes_match_uuid_bytes_le(self):
        for text in self.CASES:
            with self.subTest(guid=text):
                expected = uuid.UUID(text.strip("{}")).bytes_le
                self.assertEqual(bytes(GUID(text)), expected)

    def test_malformed_guid_is_rejected(self):
        for bad in ("{not-a-guid}", "{00021401-0000-0000-C000}", "{ZZZZZZZZ-0000-0000-C000-000000000046}"):
            with self.subTest(guid=bad):
                with self.assertRaises(ValueError):
                    GUID(bad)

    def test_no_argument_is_the_nil_guid(self):
        # A nil GUID is a meaningful COM value, so "" and None deliberately do not
        # raise. Pinned here so the distinction is a decision, not an accident.
        self.assertEqual(bytes(GUID()), bytes(16))
        self.assertEqual(bytes(GUID("")), bytes(16))

    def test_braces_are_optional(self):
        self.assertEqual(
            bytes(GUID("00021401-0000-0000-C000-000000000046")),
            bytes(GUID("{00021401-0000-0000-C000-000000000046}")),
        )


class WindowsPathSemanticsTests(unittest.TestCase):
    """Assembly identities must be derived with Windows path rules.

    On a POSIX host, ``pathlib.Path`` does not split on backslashes, so
    ``Path(r"C:\\Legacy App\\setup.exe").stem`` is the whole string and the
    identity degrades to ``Gentool.Compat.CLegacyAppsetup``.
    """

    def test_manifest_identity_uses_windows_semantics(self):
        self.assertEqual(
            manifest._identity_name(r"C:\Legacy App\setup.exe"),
            "Gentool.Compat.setup",
        )

    def test_sxs_identity_uses_windows_semantics(self):
        self.assertEqual(
            sxs._identity_name(r"C:\Legacy App\app.exe"),
            "Gentool.SxS.app",
        )

    def test_manifest_identity_survives_a_bare_name(self):
        self.assertEqual(manifest._identity_name("app.exe"), "Gentool.Compat.app")

    def test_manifest_identity_falls_back_when_empty(self):
        self.assertEqual(manifest._identity_name(None), "Gentool.Compat.LegacyApp")

    def test_identity_is_sanitised(self):
        self.assertEqual(
            manifest._identity_name(r"C:\x\my app (v2).exe"),
            "Gentool.Compat.myappv2",
        )


class WindowsEntryPointTests(unittest.TestCase):
    """A Windows-only command must fail with a readable message, not a traceback."""

    @unittest.skipIf(IS_WINDOWS, "on Windows these paths actually run")
    def test_create_shim_shortcut_raises_clear_error(self):
        from gentool.shortcut import create_shim_shortcut

        with self.assertRaises(RuntimeError) as ctx:
            create_shim_shortcut(pathlib.Path("does-not-matter.exe"))
        self.assertIn("requires Windows", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
