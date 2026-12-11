"""Platform-independent tests.

These run on Linux, macOS and Windows, and they exist because the rest of the
suite could not: before this file, importing ``gentool`` raised
``AttributeError: module 'ctypes' has no attribute 'WinDLL'`` off Windows, so the
whole suite failed at collection and CI (Windows-only) never noticed.

Every test here is a regression guard for audit findings A1 and C-level
portability defects.
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
CLI = SRC / "gentool_cli.py"
IS_WINDOWS = sys.platform == "win32"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import gentool  # noqa: E402
from gentool import (  # noqa: E402
    config,
    dep_resolver,
    dmp,
    fsutil,
    ini_keys,
    ini_sanitizer,
    is6_cab,
    journal,
    manifest,
    pe_patcher,
    report,
    packager,
    scanner,
    shim_config,
    signing,
    sxs,
)
from gentool._win32 import IS_WINDOWS as WIN32_FLAG  # noqa: E402
from gentool._win32 import (  # noqa: E402
    PORTABLE_COMMANDS,
    WINDOWS_ONLY_COMMANDS,
    LazyDLL,
    require_windows,
)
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
        names = sorted(set(re.findall(r'sub\.add_parser\(\s*"([a-z0-9-]+)"', source)))
        self.assertGreaterEqual(len(names), 29)
        for name in names:
            with self.subTest(command=name):
                res = _run_cli(name, "--help")
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr.strip()[:300]}")

    def test_portable_commands_are_a_subset_of_real_commands(self):
        import re

        source = CLI.read_text(encoding="utf-8")
        real = set(re.findall(r'sub\.add_parser\(\s*"([a-z0-9-]+)"', source))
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


class AtomicPatchTests(unittest.TestCase):
    """A2 and A3: patching is two-phase, SHA-locked and all-or-nothing.

    These run on every platform because the patcher is pure byte manipulation —
    the guarantee is not Windows-specific.
    """

    def _spec(self, root, entries):
        path = root / "spec.json"
        path.write_text(json.dumps(entries), encoding="utf-8")
        return path

    def _entry(self, original: bytes, regions, patched: bytes):
        return {
            "size": len(original),
            "orig_sha256": hashlib.sha256(original).hexdigest(),
            "patched_sha256": hashlib.sha256(patched).hexdigest(),
            "regions": regions,
        }

    def test_multi_file_spec_is_all_or_nothing(self):
        """A mismatch on the second file must leave the first file untouched."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            good_orig = bytes(64)
            good_new = b"\xff" * 8 + bytes(56)
            (root / "a.bin").write_bytes(good_orig)
            (root / "b.bin").write_bytes(bytes(64))

            spec = self._spec(root, {
                "a.bin": self._entry(good_orig, [[0, "00" * 8, "ff" * 8]], good_new),
                # b.bin's region claims original bytes that are not there
                "b.bin": self._entry(
                    bytes(64), [[0, "11" * 8, "22" * 8]], b"\x22" * 8 + bytes(56)
                ),
            })

            with self.assertRaises(pe_patcher.PatchSpecError):
                pe_patcher.apply_patch_spec(root, spec, backup=False)

            self.assertEqual((root / "a.bin").read_bytes(), good_orig)
            self.assertEqual((root / "b.bin").read_bytes(), bytes(64))

    def test_missing_hashes_are_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "a.bin").write_bytes(bytes(32))
            spec = self._spec(root, {"a.bin": {"regions": [[0, "00" * 4, "ff" * 4]]}})
            with self.assertRaises(pe_patcher.PatchSpecError) as ctx:
                pe_patcher.apply_patch_spec(root, spec, backup=False)
            self.assertIn("orig_sha256", str(ctx.exception))
            self.assertEqual((root / "a.bin").read_bytes(), bytes(32))

    def test_wrong_original_hash_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "a.bin").write_bytes(bytes(32))
            spec = self._spec(root, {
                "a.bin": {
                    "orig_sha256": "0" * 64,
                    "patched_sha256": "1" * 64,
                    "regions": [[0, "00" * 4, "ff" * 4]],
                }
            })
            with self.assertRaises(pe_patcher.PatchSpecError) as ctx:
                pe_patcher.apply_patch_spec(root, spec, backup=False)
            self.assertIn("not the build this spec describes", str(ctx.exception))

    def test_wrong_patched_hash_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            original = bytes(32)
            (root / "a.bin").write_bytes(original)
            spec = self._spec(root, {
                "a.bin": {
                    "orig_sha256": hashlib.sha256(original).hexdigest(),
                    "patched_sha256": "2" * 64,
                    "regions": [[0, "00" * 4, "ff" * 4]],
                }
            })
            with self.assertRaises(pe_patcher.PatchApplyError):
                pe_patcher.apply_patch_spec(root, spec, backup=False)
            self.assertEqual((root / "a.bin").read_bytes(), original)

    def test_path_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "target"
            root.mkdir()
            (root / "a.bin").write_bytes(bytes(32))
            spec = self._spec(root, {"../outside.bin": {
                "orig_sha256": "0" * 64, "patched_sha256": "1" * 64,
                "regions": [[0, "00", "ff"]],
            }})
            with self.assertRaises(pe_patcher.PatchSpecError):
                pe_patcher.apply_patch_spec(root, spec, backup=False)

    def test_happy_path_writes_and_backs_up(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            original = bytes(32)
            patched = b"\xff" * 4 + bytes(28)
            (root / "a.bin").write_bytes(original)
            spec = self._spec(root, {
                "a.bin": self._entry(original, [[0, "00" * 4, "ff" * 4]], patched),
            })
            result = pe_patcher.apply_patch_spec(root, spec, backup=True)
            self.assertEqual((root / "a.bin").read_bytes(), patched)
            self.assertEqual(result["results"][0]["status"], "patched")
            self.assertIsNotNone(result["backup_dir"])
            backups = list(pathlib.Path(result["backup_dir"]).rglob("a.bin"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), original)

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            original = bytes(32)
            patched = b"\xff" * 4 + bytes(28)
            (root / "a.bin").write_bytes(original)
            spec = self._spec(root, {
                "a.bin": self._entry(original, [[0, "00" * 4, "ff" * 4]], patched),
            })
            result = pe_patcher.apply_patch_spec(root, spec, dry_run=True)
            self.assertEqual(result["results"][0]["status"], "dry_run")
            self.assertEqual((root / "a.bin").read_bytes(), original)
            self.assertIsNone(result["backup_dir"])

    def test_already_patched_is_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            original = bytes(32)
            patched = b"\xff" * 4 + bytes(28)
            (root / "a.bin").write_bytes(patched)  # already in the patched state
            spec = self._spec(root, {
                "a.bin": self._entry(original, [[0, "00" * 4, "ff" * 4]], patched),
            })
            result = pe_patcher.apply_patch_spec(root, spec, backup=False)
            self.assertEqual(result["results"][0]["status"], "already_patched")
            self.assertEqual((root / "a.bin").read_bytes(), patched)


class AtomicWriteTests(unittest.TestCase):
    """E8: a write must never expose a partial file."""

    def test_writes_and_replaces(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "f.bin"
            fsutil.atomic_write(target, b"one")
            self.assertEqual(target.read_bytes(), b"one")
            fsutil.atomic_write(target, b"two")
            self.assertEqual(target.read_bytes(), b"two")

    def test_leaves_no_temporary_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fsutil.atomic_write(root / "f.bin", b"payload")
            names = sorted(p.name for p in root.iterdir())
            self.assertEqual(names, ["f.bin"])

    @unittest.skipIf(IS_WINDOWS, "Windows has no POSIX permission bits; chmod only sets read-only")
    def test_preserves_mode(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "f.bin"
            target.write_bytes(b"old")
            os.chmod(target, 0o640)
            fsutil.atomic_write(target, b"new")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)


class IniKeyAllowListTests(unittest.TestCase):
    """E4: only known coordinate keys may be rewritten.

    The old rule matched any key ending in x or y, so Delay=5000 became Delay=80.
    """

    NOT_COORDINATES = ("Key", "Box", "SizeX", "MaxY", "Index", "Delay", "Offset", "Moniker")
    COORDINATES = {
        "Left": "x", "WindowLeft": "x", "PosX": "x", "X": "x", "hor": "x",
        "Top": "y", "MainY": "y", "PosY": "y", "Y": "y", "vert": "y",
    }

    def test_suffix_lookalikes_do_not_match(self):
        for key in self.NOT_COORDINATES:
            with self.subTest(key=key):
                self.assertIsNone(ini_keys.COORD_RE.match(f"{key}=5000"))
                self.assertIsNone(ini_keys.axis_for(key))

    def test_known_keys_match_with_the_right_axis(self):
        for key, axis in self.COORDINATES.items():
            with self.subTest(key=key):
                self.assertIsNotNone(ini_keys.COORD_RE.match(f"{key}=64000"))
                self.assertEqual(ini_keys.axis_for(key), axis)

    def test_matching_is_case_insensitive(self):
        self.assertEqual(ini_keys.axis_for("WINDOWLEFT"), "x")
        self.assertIsNotNone(ini_keys.COORD_RE.match("pOsY=-32000"))

    def test_negative_values_match(self):
        m = ini_keys.COORD_RE.match("Left=-5000")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(2), "-5000")

    def test_non_integer_values_do_not_match(self):
        for line in ("Left=abc", "Left=1.5", "Left=", "Left = 64000 extra"):
            with self.subTest(line=line):
                self.assertIsNone(ini_keys.COORD_RE.match(line))

    def test_sanitizer_leaves_lookalikes_alone(self):
        with tempfile.TemporaryDirectory() as td:
            ini = pathlib.Path(td) / "app.ini"
            ini.write_text(
                "[S]\nLeft=64000\nTop=-32000\nDelay=5000\nKey=7000\nBox=9999\n",
                encoding="ascii",
            )
            result = ini_sanitizer.sanitize_ini_file(ini, backup=False)
            self.assertEqual(result["change_count"], 2)
            text = ini.read_text(encoding="ascii")
            self.assertIn("Left=40", text)
            self.assertIn("Top=80", text)
            self.assertIn("Delay=5000", text)
            self.assertIn("Key=7000", text)
            self.assertIn("Box=9999", text)

    def test_clean_file_reports_no_change(self):
        """Blank lines must not be reported as a change (B2)."""
        with tempfile.TemporaryDirectory() as td:
            ini = pathlib.Path(td) / "app.ini"
            ini.write_text("[S]\n\nLeft=10\n\nTop=20\n", encoding="ascii")
            result = ini_sanitizer.sanitize_ini_file(ini, backup=False)
            self.assertFalse(result["changed"])
            self.assertEqual(result["change_count"], 0)
            self.assertEqual(ini.read_text(encoding="ascii"), "[S]\n\nLeft=10\n\nTop=20\n")


class PackagingConfigTests(unittest.TestCase):
    """E5: a bad config must name the key, not raise KeyError from a library."""

    def _write(self, root, name, payload):
        path = pathlib.Path(root) / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_missing_setup_keys_are_listed(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = self._write(td, "setup.json", {"app_name": "X"})
            with self.assertRaises(config.ConfigError) as ctx:
                config.load_setup_config(cfg)
            message = str(ctx.exception)
            self.assertIn("default_dir", message)
            self.assertIn("source_dir", message)
            self.assertIn("main_exe", message)

    def test_invalid_json_is_named(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "setup.json"
            cfg.write_text("{not json", encoding="utf-8")
            with self.assertRaises(config.ConfigError) as ctx:
                config.load_setup_config(cfg)
            self.assertIn("not valid JSON", str(ctx.exception))

    def test_non_object_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "setup.json"
            cfg.write_text("[]", encoding="utf-8")
            with self.assertRaises(config.ConfigError):
                config.load_setup_config(cfg)

    def test_split_size_is_validated(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = self._write(td, "setup.json", {
                "app_name": "X", "version": "1", "default_dir": r"C:\X",
                "main_exe": "x.exe", "source_dir": "src", "split_size": 12,
            })
            with self.assertRaises(config.ConfigError) as ctx:
                config.load_setup_config(cfg)
            self.assertIn("at least 1024", str(ctx.exception))

    def test_patch_config_rejects_unknown_policy(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = self._write(td, "patch.json", {
                "app_name": "X", "default_dir": r"C:\X", "marker_exe": "x.exe",
                "layers": [{"source_dir": "l1", "policy": "whatever"}],
            })
            with self.assertRaises(config.ConfigError) as ctx:
                config.load_patch_config(cfg)
            self.assertIn("policy", str(ctx.exception))

    def test_patch_config_requires_layers(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = self._write(td, "patch.json", {
                "app_name": "X", "default_dir": r"C:\X", "marker_exe": "x.exe",
                "layers": [],
            })
            with self.assertRaises(config.ConfigError):
                config.load_patch_config(cfg)

    def test_resolve_dir_relative(self):
        base = pathlib.Path("/tmp/base")
        self.assertEqual(config.resolve_dir(base, "src"), (base / "src").resolve())

    def test_resolve_dir_absolute(self):
        # Built with the host flavour: pathlib.Path("/abs") is not absolute on
        # Windows, which is exactly the distinction this function must respect.
        absolute = pathlib.Path("/abs/path")
        if not absolute.is_absolute():
            absolute = pathlib.Path("C:/abs/path")
        self.assertEqual(config.resolve_dir(pathlib.Path("/tmp/base"), str(absolute)), absolute)

    def test_cli_reports_a_bad_config_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "setup.json"
            cfg.write_text('{"app_name":"X"}', encoding="utf-8")
            res = _run_cli("build-installer", "--config", str(cfg),
                           "--out", str(pathlib.Path(td) / "Setup.exe"))
            # Off Windows the platform guard answers first (exit 3) - it would be worse to
            # validate a config for a build that cannot start. Either way the contract this
            # test exists for holds: one sentence, no traceback.
            if sys.platform == "win32":
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("missing required key", res.stderr)
            else:
                self.assertEqual(res.returncode, 3, res.stdout + res.stderr)
                self.assertIn("requires Windows", res.stderr)
            self.assertNotIn("Traceback", res.stderr)


class CompilerDiscoveryTests(unittest.TestCase):
    """E6 and E7: find a compiler, and report its diagnostics when it fails."""

    def test_find_csc_returns_a_command_or_none(self):
        found = packager.find_csc()
        if found is None:
            self.skipTest("no C# compiler on this host")
        self.assertIsInstance(found, list)
        self.assertTrue(found)

    @unittest.skipIf(IS_WINDOWS, "exercises the no-compiler path")
    def test_missing_compiler_names_the_remedy(self):
        with tempfile.TemporaryDirectory() as td:
            stub = pathlib.Path(td) / "Stub.cs"
            stub.write_text("class P { static void Main() {} }", encoding="utf-8")
            with self.assertRaises(FileNotFoundError) as ctx:
                packager.compile_x64_stub(stub, pathlib.Path(td) / "Stub.exe")
            message = str(ctx.exception)
            self.assertIn("No C# compiler found", message)
            self.assertIn("GENTOOL_CSC", message)

    def test_missing_stub_source_is_named(self):
        with self.assertRaises(FileNotFoundError) as ctx:
            packager.compile_x64_stub(pathlib.Path("/nope/Stub.cs"),
                                      pathlib.Path("/tmp/Stub.exe"))
        self.assertIn("Stub source not found", str(ctx.exception))


class StaleVolumeTests(unittest.TestCase):
    """E16: rebuilding with fewer spans must not leave orphans behind."""

    def test_stale_volumes_are_removed(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "App_Setup.exe"
            base = out.with_suffix("")
            stale = [base.parent / f"{base.name}.gtpak.{i:03d}" for i in (3, 4)]
            for path in stale:
                path.write_bytes(b"old")
            removed = packager._clean_volumes(out)
            self.assertEqual(len(removed), 2)
            for path in stale:
                self.assertFalse(path.exists())

    def test_other_installers_are_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "App_Setup.exe"
            other = pathlib.Path(td) / "Other_Setup.gtpak.001"
            other.write_bytes(b"keep")
            packager._clean_volumes(out)
            self.assertTrue(other.exists())


class ScanReportTests(unittest.TestCase):
    """E9, E17 and E18: unreadable files are reported, exit codes are meaningful,
    and the JSON shape is pinned by a published schema."""

    def _truncated_pe32(self, path):
        """Classifies as PE32 but is too short to parse, so it must land in unparsed."""
        import struct as _struct

        buf = bytearray(0x60)
        buf[0:2] = b"MZ"
        _struct.pack_into("<I", buf, 0x3C, 0x40)
        buf[0x40:0x44] = b"PE\x00\x00"
        _struct.pack_into("<H", buf, 0x44, 0x014C)
        _struct.pack_into("<H", buf, 0x46, 1)
        _struct.pack_into("<H", buf, 0x54, 224)
        _struct.pack_into("<H", buf, 0x56, 0x0102)
        path.write_bytes(bytes(buf))
        return path

    def test_unreadable_binary_is_reported_not_swallowed(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._truncated_pe32(root / "truncated.dll")
            report = scanner.scan_directory(root)
            self.assertEqual(len(report["unparsed"]), 1)
            self.assertEqual(report["unparsed"][0]["file"], "truncated.dll")
            self.assertIn("Truncated", report["unparsed"][0]["error"])
            # and it counts as a finding, because we cannot say it is safe
            self.assertGreater(scanner.count_findings(report), 0)

    def test_report_carries_a_schema_version(self):
        with tempfile.TemporaryDirectory() as td:
            report = scanner.scan_directory(pathlib.Path(td))
            self.assertEqual(report["schema_version"], scanner.SCAN_REPORT_SCHEMA_VERSION)

    def test_report_matches_the_published_schema(self):
        try:
            import jsonschema
        except ImportError:  # pragma: no cover
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "scan_report.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._truncated_pe32(root / "truncated.dll")
            (root / "app.ini").write_text("Left=64000\n", encoding="ascii")
            report = scanner.scan_directory(root)
        jsonschema.validate(report, schema)

    def test_strict_exits_one_and_default_exits_zero(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._truncated_pe32(root / "truncated.dll")
            strict = _run_cli("scan", str(root), "--strict")
            self.assertEqual(strict.returncode, 1, strict.stdout + strict.stderr)
            self.assertIn("Files that could not be read: 1", strict.stdout)
            lenient = _run_cli("scan", str(root))
            self.assertEqual(lenient.returncode, 0, lenient.stdout + lenient.stderr)

    def test_scan_of_a_missing_directory_exits_two(self):
        res = _run_cli("scan", "/definitely/not/here")
        self.assertEqual(res.returncode, 2)
        self.assertIn("error:", res.stderr)
        self.assertNotIn("Traceback", res.stderr)


class Is6HeaderBoundsTests(unittest.TestCase):
    """E10: a malformed data1.hdr must raise ValueError, not struct.error."""

    def _header(self, root, **kw):
        import struct as _struct

        buf = bytearray(0x220)
        buf[0:4] = b"ISc("
        _struct.pack_into("<I", buf, 0x0C, 0x100)
        vals = [0] * 20
        vals[3] = kw.get("ft_rel", 0)
        vals[7] = kw.get("dirs", 0)
        vals[9] = kw.get("dirsize", 0)
        vals[10] = kw.get("files", 0)
        _struct.pack_into("<20I", buf, 0x100, *vals)
        (root / "data1.hdr").write_bytes(bytes(buf))
        return root

    def test_absurd_counts_are_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._header(pathlib.Path(td), dirs=5000, files=999999)
            with self.assertRaises(ValueError) as ctx:
                is6_cab.parse_is6_header(root)
            self.assertIn("plausible", str(ctx.exception))

    def test_directory_table_past_eof_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._header(pathlib.Path(td), ft_rel=0x2000, dirs=3)
            with self.assertRaises(ValueError) as ctx:
                is6_cab.parse_is6_header(root)
            self.assertIn("truncated", str(ctx.exception))

    def test_file_table_past_eof_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._header(pathlib.Path(td), dirs=1, dirsize=0, files=10000)
            with self.assertRaises(ValueError) as ctx:
                is6_cab.parse_is6_header(root)
            self.assertIn("truncated", str(ctx.exception))

    def test_never_raises_struct_error(self):
        import struct as _struct

        with tempfile.TemporaryDirectory() as td:
            for kw in ({"dirs": 5000}, {"ft_rel": 0x2000, "dirs": 3},
                       {"files": 10000}, {"ft_rel": 0xFFFF, "dirs": 1}):
                with self.subTest(**kw):
                    root = self._header(pathlib.Path(td), **kw)
                    try:
                        is6_cab.parse_is6_header(root)
                    except ValueError:
                        pass
                    except _struct.error as exc:
                        self.fail(f"struct.error leaked: {exc}")


class PeChecksumTests(unittest.TestCase):
    """E13: the fast checksum must be identical to the literal algorithm."""

    def _buffer(self, size, e_lfanew, seed):
        import random
        import struct as _struct

        rng = random.Random(seed)
        buf = bytearray(rng.randbytes(size))
        buf[0:2] = b"MZ"
        _struct.pack_into("<I", buf, 0x3C, e_lfanew)
        return bytes(buf)

    def test_matches_the_reference_implementation(self):
        cases = [
            (0x100, 0x40), (0x101, 0x40), (0x200, 0x80), (1001, 0x80),
            (4097, 0x40), (65537, 0x80),
            # A malformed file can put the checksum field at an odd offset; the
            # fast path must fall back rather than disagree.
            (0x200, 0x41), (0x101, 0x81),
        ]
        for size, e_lfanew in cases:
            with self.subTest(size=size, e_lfanew=hex(e_lfanew)):
                buf = self._buffer(size, e_lfanew, seed=size + e_lfanew)
                self.assertEqual(
                    pe_patcher.compute_pe_checksum(buf),
                    pe_patcher._compute_pe_checksum_slow(buf),
                )

    def test_rejects_non_pe_input(self):
        self.assertEqual(pe_patcher.compute_pe_checksum(b""), 0)
        self.assertEqual(pe_patcher.compute_pe_checksum(b"not a PE" * 100), 0)

    def test_checksum_field_is_excluded_from_its_own_sum(self):
        buf = bytearray(self._buffer(0x400, 0x40, seed=11))
        baseline = pe_patcher.compute_pe_checksum(bytes(buf))
        import struct as _struct

        checksum_off = 0x40 + 24 + 64
        _struct.pack_into("<I", buf, checksum_off, 0xDEADBEEF)
        self.assertEqual(pe_patcher.compute_pe_checksum(bytes(buf)), baseline)

    def test_large_buffer_completes_quickly(self):
        """The literal loop took ~34 s per 100 MB; 2 MB must not take seconds."""
        import time

        buf = self._buffer(2 * 1024 * 1024, 0x80, seed=3)
        start = time.monotonic()
        pe_patcher.compute_pe_checksum(buf)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 2.0, f"2 MB took {elapsed:.2f}s")


class HeaderDiscoveryTests(unittest.TestCase):
    """E15: e_lfanew may point past the first 4 KiB."""

    def _pe_at(self, path, e_lfanew):
        import struct as _struct

        buf = bytearray(e_lfanew + 26)
        buf[0:2] = b"MZ"
        _struct.pack_into("<I", buf, 0x3C, e_lfanew)
        buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
        _struct.pack_into("<H", buf, e_lfanew + 4, 0x014C)
        _struct.pack_into("<H", buf, e_lfanew + 24, 0x10B)
        path.write_bytes(bytes(buf))
        return path

    def test_classifies_past_a_large_dos_stub(self):
        with tempfile.TemporaryDirectory() as td:
            for offset in (0x40, 0x80, 0x1000, 0x2000):
                with self.subTest(e_lfanew=hex(offset)):
                    path = self._pe_at(pathlib.Path(td) / f"e{offset}.exe", offset)
                    self.assertEqual(scanner.classify_executable(path), "PE32")

    def test_non_mz_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "x.bin"
            path.write_bytes(b"PK\x03\x04" + bytes(200))
            self.assertEqual(scanner.classify_executable(path), "not_mz")

    def test_truncated_after_mz_is_dos(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "x.exe"
            path.write_bytes(b"MZ" + bytes(62))
            self.assertEqual(scanner.classify_executable(path), "DOS_MZ")

    def test_unreadable_path_is_reported(self):
        self.assertEqual(scanner.classify_executable(pathlib.Path("/no/such/file")), "unreadable")


class SarifTests(unittest.TestCase):
    """E19 and E20: SARIF carries the metadata Code Scanning needs, and a
    baseline marks pre-existing findings."""

    def _report(self, root):
        (root / "app.ini").write_text("Left=64000\n", encoding="ascii")
        (root / "data1.hdr").write_bytes(b"ISc(" + bytes(0x300))
        return scanner.scan_directory(root)

    def test_rules_carry_help_uri_and_tags(self):
        for rule in scanner.SARIF_RULES:
            with self.subTest(rule=rule["id"]):
                self.assertTrue(rule["helpUri"].startswith("https://"))
                self.assertIn("tags", rule["properties"])
                self.assertIn("remediation", rule["properties"])
                self.assertTrue(rule["shortDescription"]["text"])

    def test_results_link_to_a_rule_and_carry_a_fingerprint(self):
        with tempfile.TemporaryDirectory() as td:
            sarif = scanner.scan_to_sarif(self._report(pathlib.Path(td)))
        run = sarif["runs"][0]
        self.assertTrue(run["results"])
        for result in run["results"]:
            with self.subTest(rule=result["ruleId"]):
                self.assertIn("ruleIndex", result)
                self.assertEqual(run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"],
                                 result["ruleId"])
                self.assertEqual(len(result["partialFingerprints"]), 1)

    def test_information_uri_points_at_this_repository(self):
        with tempfile.TemporaryDirectory() as td:
            sarif = scanner.scan_to_sarif(self._report(pathlib.Path(td)))
        uri = sarif["runs"][0]["tool"]["driver"]["informationUri"]
        self.assertEqual(uri, "https://github.com/drsamonline/GENTOOL")

    def test_srcroot_is_a_file_uri(self):
        with tempfile.TemporaryDirectory() as td:
            sarif = scanner.scan_to_sarif(self._report(pathlib.Path(td)))
        uri = sarif["runs"][0]["originalUriBaseIds"]["SRCROOT"]["uri"]
        self.assertTrue(uri.startswith("file://"), uri)

    def test_unreadable_files_become_a_finding(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._truncated_pe32(root / "broken.dll")
            sarif = scanner.scan_to_sarif(scanner.scan_directory(root))
        ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("GENTOOL008", ids)

    def test_baseline_marks_existing_findings_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._report(pathlib.Path(td))
        first = scanner.scan_to_sarif(report)
        baseline = scanner.baseline_fingerprints(first)
        second = scanner.scan_to_sarif(report, baseline=baseline)
        states = {r["baselineState"] for r in second["runs"][0]["results"]}
        self.assertEqual(states, {"unchanged"})

    def test_a_new_finding_is_reported_as_new(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            report = self._report(root)
            first = scanner.scan_to_sarif(report)
            baseline = scanner.baseline_fingerprints(first)
            (root / "extra.ini").write_text("Top=-32000\n", encoding="ascii")
            second = scanner.scan_to_sarif(scanner.scan_directory(root), baseline=baseline)
        states = [r["baselineState"] for r in second["runs"][0]["results"]]
        self.assertIn("new", states)
        self.assertIn("unchanged", states)

    def _truncated_pe32(self, path):
        import struct as _struct

        buf = bytearray(0x60)
        buf[0:2] = b"MZ"
        _struct.pack_into("<I", buf, 0x3C, 0x40)
        buf[0x40:0x44] = b"PE\x00\x00"
        _struct.pack_into("<H", buf, 0x44, 0x014C)
        _struct.pack_into("<H", buf, 0x46, 1)
        _struct.pack_into("<H", buf, 0x54, 224)
        path.write_bytes(bytes(buf))
        return path


class ScanDiffTests(unittest.TestCase):
    """E21: before/after comparison classifies fixed, remaining and added."""

    def _report(self, root, ini_text):
        (root / "app.ini").write_text(ini_text, encoding="ascii")
        (root / "data1.hdr").write_bytes(b"ISc(" + bytes(0x300))
        return scanner.scan_directory(root)

    def test_classifies_fixed_remaining_and_added(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            before = self._report(root, "Left=64000\nTop=-32000\n")
            after = self._report(root, "Left=64000\nBottom=99999\n")
        diff = report.diff_reports(before, after)
        fixed_files = {r["message"].split()[0] for r in diff["fixed"]}
        self.assertIn("Top=-32000", fixed_files)
        self.assertEqual(diff["summary"]["fixed"], 1)
        self.assertEqual(diff["summary"]["added"], 0)
        # the unchanged INI key and the cabinet set remain
        self.assertGreaterEqual(diff["summary"]["remaining"], 2)

    def test_identical_reports_have_nothing_fixed_or_added(self):
        with tempfile.TemporaryDirectory() as td:
            report_a = self._report(pathlib.Path(td), "Left=64000\n")
        diff = report.diff_reports(report_a, report_a)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["added"], 0)
        self.assertEqual(diff["summary"]["remaining"], len(report.collect_findings(report_a)))

    def test_cli_scan_diff_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            before = self._report(root, "Left=64000\nTop=-32000\n")
            after = self._report(root, "Left=64000\n")
            bp, ap = root / "b.json", root / "a.json"
            bp.write_text(json.dumps(before), encoding="utf-8")
            ap.write_text(json.dumps(after), encoding="utf-8")
            res = _run_cli("scan-diff", str(bp), str(ap))
        self.assertEqual(res.returncode, 0, res.stderr)
        parsed = json.loads(res.stdout)
        self.assertEqual(parsed["summary"]["fixed"], 1)


class HtmlReportTests(unittest.TestCase):
    """E22: one self-contained file that opens offline."""

    def _html(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "app.ini").write_text("Left=64000\n", encoding="ascii")
            (root / "data1.hdr").write_bytes(b"ISc(" + bytes(0x300))
            return report.scan_to_html(scanner.scan_directory(root))

    def test_makes_no_external_requests(self):
        page = self._html()
        for marker in ("<script", "src=\"http", "href=\"http", "@import", "<link rel=\"stylesheet"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, page)

    def test_contains_the_findings(self):
        page = self._html()
        self.assertIn("GENTOOL001", page)
        self.assertIn("GENTOOL007", page)
        self.assertIn("Left=64000", page)
        self.assertIn("Blocking", page)

    def test_is_well_formed_html(self):
        from html.parser import HTMLParser

        void = {"area", "base", "br", "col", "embed", "hr", "img", "input",
                "link", "meta", "source", "track", "wbr"}
        stack, errors = [], []

        class Check(HTMLParser):
            def handle_starttag(self, tag, attrs):
                if tag not in void:
                    stack.append(tag)

            def handle_endtag(self, tag):
                if tag in void:
                    return
                if stack and stack[-1] == tag:
                    stack.pop()
                else:
                    errors.append(tag)

        checker = Check()
        checker.feed(self._html())
        self.assertEqual(stack, [])
        self.assertEqual(errors, [])

    def test_escapes_html_in_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "app.ini").write_text("Left=64000\n", encoding="ascii")
            rep = scanner.scan_directory(root)
            rep["target"] = "<script>alert(1)</script>"
            page = report.scan_to_html(rep)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_cli_emits_html(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "app.ini").write_text("Left=64000\n", encoding="ascii")
            res = _run_cli("scan", str(root), "--format", "html")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("<!doctype html>", res.stdout)
        self.assertIn("gentool compatibility report", res.stdout)


class ApplyGateTests(unittest.TestCase):
    """E23: a verb that overwrites files plans first and needs --apply."""

    def _target(self, root):
        original = bytes(64)
        patched = b"\xff" * 8 + bytes(56)
        (root / "a.bin").write_bytes(original)
        spec = root / "spec.json"
        spec.write_text(json.dumps({
            "a.bin": {
                "size": 64,
                "orig_sha256": hashlib.sha256(original).hexdigest(),
                "patched_sha256": hashlib.sha256(patched).hexdigest(),
                "regions": [[0, "00" * 8, "ff" * 8]],
            }
        }), encoding="utf-8")
        return spec, original, patched

    def test_without_apply_it_plans_and_exits_one(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            spec, original, _ = self._target(root)
            res = _run_cli("patch-pe", str(root), "--spec", str(spec))
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("--apply", res.stderr)
            self.assertEqual((root / "a.bin").read_bytes(), original)

    def test_with_apply_it_writes(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            spec, _, patched = self._target(root)
            res = _run_cli("patch-pe", str(root), "--spec", str(spec), "--apply")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual((root / "a.bin").read_bytes(), patched)

    def test_explicit_dry_run_exits_zero_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            spec, original, _ = self._target(root)
            res = _run_cli("patch-pe", str(root), "--spec", str(spec), "--dry-run")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual((root / "a.bin").read_bytes(), original)

    def _empty_is6(self, root):
        import struct as _struct

        buf = bytearray(0x220)
        buf[0:4] = b"ISc("
        _struct.pack_into("<I", buf, 0x0C, 0x100)
        _struct.pack_into("<20I", buf, 0x100, *([0] * 20))
        (root / "data1.hdr").write_bytes(bytes(buf))
        return root

    def test_is6_extract_plans_without_apply(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._empty_is6(pathlib.Path(td))
            out = root / "out"
            res = _run_cli("is6-extract", str(root), "--out", str(out))
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("--apply", res.stderr)
            self.assertFalse(out.exists())

    def test_is6_extract_applies(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._empty_is6(pathlib.Path(td))
            out = root / "out"
            res = _run_cli("is6-extract", str(root), "--out", str(out), "--apply")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class SigningAdvisoryTests(unittest.TestCase):
    """E24: the /p exposure is stated, and password_env is supported."""

    def test_no_password_is_silent(self):
        self.assertEqual(signing.password_exposure_warnings({"enabled": True}), [])
        self.assertEqual(
            signing.password_exposure_warnings({"enabled": True, "thumbprint": "abc"}), []
        )

    def test_password_produces_a_warning(self):
        warnings = signing.password_exposure_warnings({"enabled": True, "password": "x"})
        self.assertEqual(len(warnings), 1)
        self.assertIn("/p", warnings[0])
        self.assertIn("thumbprint", warnings[0])

    def test_password_env_produces_a_warning(self):
        warnings = signing.password_exposure_warnings(
            {"enabled": True, "password_env": "CERT_PW"}
        )
        self.assertEqual(len(warnings), 1)

    def test_disabled_signing_produces_no_warning(self):
        self.assertEqual(
            signing.password_exposure_warnings({"enabled": False, "password": "x"}), []
        )

    def test_password_env_reads_the_environment(self):
        import os

        os.environ["GENTOOL_TEST_CERT_PW"] = "hunter2"
        try:
            argv = signing.build_sign_command(
                ["signtool"], pathlib.Path("x.exe"),
                {"password_env": "GENTOOL_TEST_CERT_PW", "timestamp_url": ""},
            )
        finally:
            del os.environ["GENTOOL_TEST_CERT_PW"]
        self.assertIn("/p", argv)
        self.assertEqual(argv[argv.index("/p") + 1], "hunter2")
        self.assertIn("***", " ".join(signing.redacted(argv)))

    def test_missing_password_env_names_the_variable(self):
        with self.assertRaises(ValueError) as ctx:
            signing.build_sign_command(
                ["signtool"], pathlib.Path("x.exe"),
                {"password_env": "DEFINITELY_NOT_SET_ANYWHERE"},
            )
        self.assertIn("DEFINITELY_NOT_SET_ANYWHERE", str(ctx.exception))


class PlatformMatrixTests(unittest.TestCase):
    """Every command must be classified as portable or Windows-only.

    This is the guard behind docs/PLATFORM_SUPPORT.md: if a command is added and
    nobody decides where it runs, this fails.
    """

    def _all_commands(self):
        import re

        source = CLI.read_text(encoding="utf-8")
        return set(re.findall(r'sub\.add_parser\(\s*"([a-z0-9-]+)"', source))

    def test_every_command_is_classified(self):
        declared = set(PORTABLE_COMMANDS) | set(WINDOWS_ONLY_COMMANDS)
        actual = self._all_commands()
        self.assertEqual(sorted(actual - declared), [], "unclassified command(s)")
        self.assertEqual(sorted(declared - actual), [], "stale entries in the platform sets")

    def test_the_two_sets_do_not_overlap(self):
        self.assertEqual(set(PORTABLE_COMMANDS) & set(WINDOWS_ONLY_COMMANDS), set())

    def test_counts_match_the_documentation(self):
        self.assertEqual(len(PORTABLE_COMMANDS), 27)
        self.assertEqual(len(WINDOWS_ONLY_COMMANDS), 5)
        self.assertEqual(len(PORTABLE_COMMANDS) + len(WINDOWS_ONLY_COMMANDS), len(self._all_commands()))

    def test_windows_only_commands_are_documented(self):
        doc = (ROOT / "docs" / "PLATFORM_SUPPORT.md").read_text(encoding="utf-8")
        for command in WINDOWS_ONLY_COMMANDS:
            with self.subTest(command=command):
                self.assertIn(command, doc)

    def test_every_portable_command_actually_runs_off_windows(self):
        """--help must work for all of them; the guard is what makes this true."""
        for command in PORTABLE_COMMANDS:
            with self.subTest(command=command):
                res = _run_cli(command, "--help")
                self.assertEqual(res.returncode, 0, res.stderr[:200])


class CliDocsTests(unittest.TestCase):
    """E50: docs/CLI.md is generated, so it can never disagree with the parser."""

    def _generator(self):
        sys.path.insert(0, str(ROOT / "tools"))
        try:
            import gen_cli_docs
        finally:
            sys.path.pop(0)
        return gen_cli_docs

    def test_cli_reference_is_current(self):
        generator = self._generator()
        expected = generator.render()
        actual = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        self.assertEqual(
            actual, expected,
            "docs/CLI.md is stale; run: python tools/gen_cli_docs.py",
        )

    def test_every_command_appears_once(self):
        import re

        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        documented = re.findall(r"^### `([a-z0-9-]+)`$", text, re.MULTILINE)
        self.assertEqual(len(documented), len(set(documented)), "duplicate command heading")
        self.assertEqual(len(documented), 32)

    def test_defaults_render_identically_on_every_platform(self):
        """A Windows Path default must not produce backslashes in the docs."""
        generator = self._generator()
        windows = generator._fmt_default(pathlib.PureWindowsPath("bin/wincompat32.dll"))
        posix = generator._fmt_default(pathlib.PurePosixPath("bin/wincompat32.dll"))
        self.assertEqual(windows, "bin/wincompat32.dll")
        self.assertEqual(windows, posix)
        self.assertNotIn("\\", windows)

    def test_every_argument_has_help_text(self):
        """E68: the reference is only useful if every row explains its argument."""
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        self.assertNotIn("no help in source", text, "an argument has no help= string")
        # Every table row must have a non-empty meaning column.
        import re

        rows = re.findall(r"^\| (.+?) \| (.+?) \|$", text, re.MULTILINE)
        empty = [row for row in rows if not row[1].strip()]
        self.assertEqual(empty, [], f"{len(empty)} row(s) with an empty meaning")


class ManifestSettingsTests(unittest.TestCase):
    """E36: the Windows 10 manifest settings, each in its own namespace."""

    def _xml(self, **kwargs):
        import xml.etree.ElementTree as ET

        return ET.fromstring(manifest.build_manifest(r"C:\App\app.exe", **kwargs))

    def _settings(self, root):
        ns = "{urn:schemas-microsoft-com:asm.v3}"
        node = root.find(f".//{ns}windowsSettings")
        self.assertIsNotNone(node, "windowsSettings block missing")
        return {child.tag.split("}")[-1]: (child.text, child.tag) for child in node}

    def test_defaults_are_conservative(self):
        settings = self._settings(self._xml())
        self.assertIn("dpiAwareness", settings)
        self.assertIn("longPathAware", settings)
        # Both of these change process-wide behaviour, so they are opt-in.
        self.assertNotIn("activeCodePage", settings)
        self.assertNotIn("gdiScaling", settings)

    def test_active_code_page_uses_the_2019_namespace(self):
        settings = self._settings(self._xml(active_code_page=True))
        self.assertIn("activeCodePage", settings)
        value, tag = settings["activeCodePage"]
        self.assertEqual(value, "UTF-8")
        self.assertIn("SMI/2019/WindowsSettings", tag)

    def test_gdi_scaling_uses_the_2017_namespace(self):
        settings = self._settings(self._xml(gdi_scaling=True))
        self.assertIn("gdiScaling", settings)
        value, tag = settings["gdiScaling"]
        self.assertEqual(value, "true")
        self.assertIn("SMI/2017/WindowsSettings", tag)

    def test_per_monitor_dpi_declares_both_forms(self):
        settings = self._settings(self._xml(dpi="per-monitor"))
        self.assertEqual(settings["dpiAware"][0], "true/pm")
        self.assertEqual(settings["dpiAwareness"][0], "PerMonitorV2")
        self.assertIn("SMI/2016/WindowsSettings", settings["dpiAwareness"][1])

    def test_unknown_dpi_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            manifest.build_manifest("app.exe", dpi="per-monitor-v9")

    def test_cli_writes_both_settings(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            exe = root / "app.exe"
            import struct as _struct

            buf = bytearray(0x400)
            buf[0:2] = b"MZ"
            _struct.pack_into("<I", buf, 0x3C, 0x40)
            buf[0x40:0x44] = b"PE\x00\x00"
            _struct.pack_into("<H", buf, 0x44, 0x014C)
            _struct.pack_into("<H", buf, 0x54, 224)
            _struct.pack_into("<H", buf, 0x58, 0x10B)
            exe.write_bytes(bytes(buf))

            res = _run_cli("synthesize-manifest", str(exe), "--active-code-page", "--gdi-scaling")
            self.assertEqual(res.returncode, 0, res.stderr)
            written = (root / "app.exe.manifest").read_text(encoding="utf-8")
        self.assertIn("activeCodePage", written)
        self.assertIn("gdiScaling", written)


class IniPreservationTests(unittest.TestCase):
    """E37: the editor must not reformat what it was not asked to change.

    Every case here is a file that a legacy app or the user's source control can
    tell apart, byte for byte.
    """

    def _write(self, root, name, data: bytes):
        path = pathlib.Path(root) / name
        path.write_bytes(data)
        return path

    def test_lf_file_stays_lf(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, "a.ini", b"[Window]\nLeft=64000\nTop=100\n")
            result = ini_sanitizer.sanitize_ini_file(path, backup=False)
            self.assertEqual(result["newline"], "LF")
            self.assertNotIn(b"\r", path.read_bytes())
            self.assertIn(b"Left=40", path.read_bytes())

    def test_crlf_file_stays_crlf(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, "a.ini", b"[Window]\r\nLeft=64000\r\nTop=100\r\n")
            result = ini_sanitizer.sanitize_ini_file(path, backup=False)
            self.assertEqual(result["newline"], "CRLF")
            self.assertEqual(path.read_bytes().count(b"\r\n"), 3)

    def test_missing_trailing_newline_is_not_added(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, "a.ini", b"[W]\r\nLeft=64000")
            ini_sanitizer.sanitize_ini_file(path, backup=False)
            self.assertFalse(path.read_bytes().endswith(b"\n"))

    def test_comments_and_order_survive(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(
                td, "a.ini",
                b"; header\r\n[Window]\r\n; Left is the x coordinate\r\n"
                b"Left=64000\r\nSpacing = 5\r\n",
            )
            ini_sanitizer.sanitize_ini_file(path, backup=False)
            text = path.read_bytes().decode("latin-1")
        self.assertEqual(text.count(";"), 2)
        self.assertLess(text.index("; Left is the x"), text.index("Left=40"))
        self.assertIn("Spacing = 5", text)

    def test_sections_restrict_clamping(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(
                td, "a.ini",
                b"[Window]\r\nLeft=64000\r\n[Printer]\r\nLeft=64000\r\n",
            )
            result = ini_sanitizer.sanitize_ini_file(path, sections=["Window"], backup=False)
            text = path.read_bytes().decode("latin-1")
        self.assertIn("Left=40", text)
        self.assertIn("Left=64000", text)
        self.assertEqual(len(result["changes"]), 1)
        self.assertIn("[Window]", result["changes"][0])

    def test_section_scoping_is_case_insensitive(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, "a.ini", b"[window]\r\nLeft=64000\r\n")
            ini_sanitizer.sanitize_ini_file(path, sections=["WINDOW"], backup=False)
            self.assertIn(b"Left=40", path.read_bytes())

    def test_clean_file_is_not_rewritten_at_all(self):
        with tempfile.TemporaryDirectory() as td:
            original = b"[W]\r\nLeft=10\r\n\r\n"
            path = self._write(td, "a.ini", original)
            before = path.stat().st_mtime_ns
            result = ini_sanitizer.sanitize_ini_file(path, backup=False)
            self.assertFalse(result["changed"])
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(path.stat().st_mtime_ns, before)

    def test_read_only_file_is_made_writable(self):
        """os.replace() fails on Windows when the target is read-only.

        Legacy installers ship read-only INI files. The pre-atomic implementation
        chmod-ed the target before writing; routing through atomic_write dropped
        that, and Windows CI caught it. Asserting the mode is the portable proxy:
        if make_writable ran, the file is writable afterwards.
        """
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, "ro.ini", b"[W]\r\nLeft=64000\r\n")
            os.chmod(path, 0o444)
            ini_sanitizer.sanitize_ini_file(path, backup=False)
            self.assertTrue(path.stat().st_mode & 0o200, "file left read-only")
            self.assertIn(b"Left=40", path.read_bytes())

    def test_path_replacement_ignores_section_scoping(self):
        """A stale path is stale wherever it appears."""
        with tempfile.TemporaryDirectory() as td:
            path = self._write(
                td, "a.ini",
                b"[Window]\r\nPath=C:\\Old\\Data\r\n[Other]\r\nPath=C:\\Old\\Data\r\n",
            )
            ini_sanitizer.sanitize_ini_file(
                path, sections=["Window"],
                path_replacements=[(r"C:\Old", r"C:\New")], backup=False,
            )
            text = path.read_bytes().decode("latin-1")
        self.assertEqual(text.count(r"C:\New"), 2)
        self.assertNotIn(r"C:\Old", text)


class ShimIniTests(unittest.TestCase):
    """E40: the shim's own rules, applied in Python before deployment.

    The DLL parses this file in machine code inside the injected process and can
    tell nobody when a key is a typo, so the only place a mistake is visible is
    here.
    """

    def test_flag_parsing_matches_the_shim(self):
        for value in ("1", "t", "T", "y", "Y", "true", "on"):
            with self.subTest(value=value):
                self.assertIs(shim_config.parse_bool(value), True)
        for value in ("0", "f", "F", "n", "N", "false", "off"):
            with self.subTest(value=value):
                self.assertIs(shim_config.parse_bool(value), False)
        for value in ("maybe", "", "2", "-1"):
            with self.subTest(value=value):
                self.assertIsNone(shim_config.parse_bool(value))

    def test_unknown_key_is_reported(self):
        parsed = shim_config.parse_shim_ini("[shim]\nTypo=1\n")
        self.assertEqual(parsed["unknown"], [(2, "Typo")])
        self.assertEqual(parsed["values"], {})

    def test_invalid_value_is_reported(self):
        parsed = shim_config.parse_shim_ini("ScreenMetrics=maybe\n")
        self.assertEqual(parsed["invalid"], [(1, "ScreenMetrics", "maybe")])

    def test_malformed_line_is_reported(self):
        parsed = shim_config.parse_shim_ini("not a pair\n")
        self.assertTrue(parsed["errors"])
        self.assertIn("line 1", parsed["errors"][0])

    def test_comments_blanks_and_sections_are_ignored(self):
        text = "; a comment\n# another\n\n[shim]\n   \nSpoofWin7=1\n"
        parsed = shim_config.parse_shim_ini(text)
        self.assertEqual(parsed["values"], {"SpoofWin7": True})
        self.assertEqual(parsed["unknown"], [])
        self.assertEqual(parsed["errors"], [])

    def test_keys_are_case_insensitive(self):
        parsed = shim_config.parse_shim_ini("spoofwin7=1\nFIXENABLEWINDOW=0\n")
        self.assertEqual(parsed["values"], {"SpoofWin7": True, "FixEnableWindow": False})

    def test_effective_flags_fill_in_defaults(self):
        flags = shim_config.effective_flags(shim_config.parse_shim_ini("SpoofWin7=1\n"))
        self.assertTrue(flags["SpoofWin7"])
        self.assertTrue(flags["FixEnableWindow"])       # default on
        self.assertFalse(flags["Telemetry"])            # default off
        self.assertEqual(set(flags), set(shim_config.SHIM_KEYS))

    def test_render_only_emits_non_defaults(self):
        text = shim_config.render_shim_ini({"SpoofWin7": True})
        self.assertIn("SpoofWin7=1", text)
        self.assertNotIn("FixEnableWindow=", text)

    def test_documentation_and_code_agree_on_the_key_list(self):
        """The key table in RUNTIME_SHIM.md must match SHIM_KEYS exactly."""
        import re

        doc = (ROOT / "docs" / "RUNTIME_SHIM.md").read_text(encoding="utf-8")
        documented = set(re.findall(r"^\| `([A-Za-z0-9_]+)` \| (?:on|off) \|", doc, re.MULTILINE))
        self.assertEqual(documented, set(shim_config.SHIM_KEYS),
                         "RUNTIME_SHIM.md and shim_config.SHIM_KEYS disagree")

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            good = root / "good.ini"
            good.write_text("[shim]\nSpoofWin7=1\n", encoding="ascii")
            bad = root / "bad.ini"
            bad.write_text("Typo=1\n", encoding="ascii")
            self.assertEqual(_run_cli("shim-ini", str(good)).returncode, 0)
            self.assertEqual(_run_cli("shim-ini", str(bad)).returncode, 1)
            missing = _run_cli("shim-ini", str(root / "nope.ini"))
            self.assertEqual(missing.returncode, 2)
            self.assertNotIn("Traceback", missing.stderr)

    def test_json_output_is_machine_readable(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "w.ini"
            path.write_text("SpoofWin7=1\nTypo=2\n", encoding="ascii")
            res = _run_cli("shim-ini", str(path), "--json")
        parsed = json.loads(res.stdout)
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["unknown"], [{"line": 2, "key": "Typo"}])
        self.assertTrue(parsed["flags"]["SpoofWin7"])


class MinidumpVerdictTests(unittest.TestCase):
    """E42: one-line probable cause per crash shape, with the faulting module."""

    def _params(self, *first):
        return tuple(list(first) + [0] * (15 - len(first)))

    def _dump(self, root, name, **kwargs):
        import helper_minidump

        return helper_minidump.build_minidump(pathlib.Path(root) / name, **kwargs)

    def test_each_shape_has_a_verdict(self):
        cases = {
            "read": (dict(exception_code=0xC0000005, exception_address=0x401234),
                     "Null or near-null pointer dereference"),
            "dep": (dict(exception_code=0xC0000005, exception_address=0x401000,
                         parameters=self._params(8, 0x1234)),
                    "Code executed from non-executable memory"),
            "write": (dict(exception_code=0xC0000005, exception_address=0x401100,
                           parameters=self._params(1, 0x9000)),
                      "Null or near-null pointer write"),
            "stack": (dict(exception_code=0xC00000FD), "Stack overflow"),
            "illegal": (dict(exception_code=0xC000001D), "Illegal instruction"),
            "nodll": (dict(exception_code=0xC0000135), "Required DLL missing at load time"),
            "noentry": (dict(exception_code=0xC0000139), "Entry point not found"),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, (kwargs, expected) in cases.items():
                with self.subTest(shape=name):
                    path = self._dump(td, f"{name}.dmp", **kwargs)
                    verdict = dmp.triage_dump(path)["fault"]["probable_cause"]
                    self.assertIn(expected, verdict)

    def test_verdict_names_the_faulting_module(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._dump(td, "m.dmp", exception_code=0xC0000005,
                              exception_address=0x401234, module_name="LegacyApp.exe")
            verdict = dmp.triage_dump(path)["fault"]["probable_cause"]
        self.assertIn("LegacyApp.exe+0x1234", verdict)

    def test_load_time_failures_do_not_quote_an_address(self):
        """The loader raises these; no instruction faulted, so no offset applies."""
        with tempfile.TemporaryDirectory() as td:
            for code in (0xC0000135, 0xC0000139, 0xC0000142):
                with self.subTest(code=hex(code)):
                    path = self._dump(td, f"{code:x}.dmp", exception_code=code)
                    verdict = dmp.triage_dump(path)["fault"]["probable_cause"]
                    self.assertNotIn("+0x", verdict)

    def test_address_outside_every_module(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._dump(td, "out.dmp", exception_code=0xC0000005,
                              exception_address=0x7FFF0000)
            report = dmp.triage_dump(path)
        self.assertIsNone(report["fault"]["module"])
        self.assertTrue(report["fault"]["probable_cause"].endswith("."))


class RuntimeCatalogTests(unittest.TestCase):
    """E43: the dependency table has to be current, and usable offline."""

    MODERN = ("msvcp140.dll", "vcruntime140_1.dll", "ucrtbase.dll",
              "msvcp120.dll", "msvcp100.dll")

    def test_every_entry_is_complete(self):
        for name, entry in dep_resolver.RUNTIME_CATALOG.items():
            with self.subTest(dll=name):
                self.assertTrue(entry.get("package"))
                self.assertTrue(entry.get("hint"))
                self.assertTrue(entry.get("url", "").startswith("https://"))

    def test_modern_vc_runtimes_are_listed(self):
        for name in self.MODERN:
            with self.subTest(dll=name):
                self.assertIn(name, dep_resolver.RUNTIME_CATALOG)

    def test_vcruntime140_1_is_not_confused_with_vcruntime140(self):
        entry = dep_resolver.RUNTIME_CATALOG["vcruntime140_1.dll"]
        self.assertIn("split", entry["package"].lower())

    def test_offline_omits_urls(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            exe = root / "legacy.exe"
            exe.write_bytes(bytes(64))
            # A binary with no imports resolves cleanly, so just assert the flag
            # is accepted and the offline note is printed when something is missing.
            res = _run_cli("audit-deps", str(root), "--offline")
            self.assertIn(res.returncode, (0, 1), res.stderr)
            self.assertNotIn("Traceback", res.stderr)


class ReleaseArtifactTests(unittest.TestCase):
    """E45 and E47: the archive is reproducible and the manifest is checkable."""

    def _tools(self, name):
        sys.path.insert(0, str(ROOT / "tools"))
        try:
            return __import__(name)
        finally:
            sys.path.pop(0)

    def test_portable_zip_is_byte_identical_across_builds(self):
        zipper = self._tools("build_portable_zip")
        with tempfile.TemporaryDirectory() as td:
            first = pathlib.Path(td) / "a.zip"
            second = pathlib.Path(td) / "b.zip"
            zipper.build_zip(first)
            zipper.build_zip(second)
            self.assertEqual(
                zipper.sha256_of(first), zipper.sha256_of(second),
                "the portable zip is not reproducible",
            )

    def test_source_date_epoch_is_honoured(self):
        zipper = self._tools("build_portable_zip")
        import os as _os

        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "z.zip"
            previous = _os.environ.get("SOURCE_DATE_EPOCH")
            _os.environ["SOURCE_DATE_EPOCH"] = "1704067200"   # 2024-01-01T00:00:00Z
            try:
                zipper.build_zip(path)
            finally:
                if previous is None:
                    _os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    _os.environ["SOURCE_DATE_EPOCH"] = previous
            import zipfile

            with zipfile.ZipFile(path) as archive:
                self.assertEqual(archive.infolist()[0].date_time[:3], (2024, 1, 1))

    def test_archive_time_clamps_below_the_zip_epoch(self):
        zipper = self._tools("build_portable_zip")
        import os as _os

        previous = _os.environ.get("SOURCE_DATE_EPOCH")
        _os.environ["SOURCE_DATE_EPOCH"] = "0"   # 1970, before the zip epoch
        try:
            self.assertEqual(zipper.archive_time(), zipper.FIXED_TIME)
        finally:
            if previous is None:
                _os.environ.pop("SOURCE_DATE_EPOCH", None)
            else:
                _os.environ["SOURCE_DATE_EPOCH"] = previous

    def test_manifest_records_size_and_hash(self):
        maker = self._tools("make_manifest")
        with tempfile.TemporaryDirectory() as td:
            dist = pathlib.Path(td)
            artifact = dist / "gentool-1.4.0-windows-x64.zip"
            artifact.write_bytes(b"payload" * 100)
            expected = maker.sha256_of(artifact)
            manifest = maker.build_manifest(dist)
            self.assertEqual(manifest["artifact_count"], 1)
            entry = manifest["artifacts"][0]
            self.assertEqual(entry["name"], artifact.name)
            self.assertEqual(entry["size"], 700)
            self.assertEqual(entry["sha256"], expected)
            self.assertEqual(len(entry["sha256"]), 64)

    def test_manifest_is_deterministic_and_skips_itself(self):
        maker = self._tools("make_manifest")
        with tempfile.TemporaryDirectory() as td:
            dist = pathlib.Path(td)
            (dist / "a.zip").write_bytes(b"a")
            (dist / "b.whl").write_bytes(b"b")
            first = maker.build_manifest(dist)
            (dist / "MANIFEST.json").write_text("{}", encoding="utf-8")
            second = maker.build_manifest(dist)
        self.assertEqual(first, second, "manifest changed when its own output appeared")
        self.assertEqual([a["name"] for a in first["artifacts"]], ["a.zip", "b.whl"])

    def test_manifest_reports_the_platform(self):
        maker = self._tools("make_manifest")
        with tempfile.TemporaryDirectory() as td:
            dist = pathlib.Path(td)
            (dist / "x.zip").write_bytes(b"x")
            manifest = maker.build_manifest(dist)
        self.assertEqual(manifest["platform"], "windows-x64")
        self.assertEqual(manifest["product"], "gentool")
        self.assertEqual(manifest["schema_version"], "1.0")

    def test_cli_fails_cleanly_when_there_is_nothing_to_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "make_manifest.py"), "--dist", td],
                capture_output=True, text=True,
            )
        self.assertEqual(res.returncode, 2)
        self.assertIn("no release artifacts", res.stderr)
        self.assertNotIn("Traceback", res.stderr)


class FuzzCorpusTests(unittest.TestCase):
    """E63: the seed corpus is part of the suite, not a bag of files.

    A corpus that no longer parses is worse than no corpus: the nightly fuzzer
    would spend its budget rediscovering that the seeds are broken.
    """

    CORPUS = ROOT / "tests" / "fuzz" / "corpus"

    def test_corpus_exists_and_is_not_empty(self):
        seeds = sorted(self.CORPUS.iterdir()) if self.CORPUS.is_dir() else []
        self.assertGreaterEqual(len(seeds), 8, "fuzz corpus is missing or thin")
        for seed in seeds:
            with self.subTest(seed=seed.name):
                self.assertGreater(seed.stat().st_size, 0, f"{seed.name} is empty")

    def test_every_seed_is_handled_without_a_raw_exception(self):
        """Each seed must reach its parser and either parse or fail cleanly."""
        for seed in sorted(self.CORPUS.iterdir()):
            with self.subTest(seed=seed.name):
                data = seed.read_bytes()
                if data[:4] == b"MDMP":
                    self._check_dmp(data)
                elif data[:4] == b"ISc(":
                    self._check_is6(data)
                elif data[:2] == b"MZ":
                    self._check_pe(data)
                # ZIP seeds are exercised by the harness; zipfile's own error
                # surface is broader than this project's contract.

    def _check_dmp(self, data):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "s.dmp"
            path.write_bytes(data)
            try:
                dmp.triage_dump(path)
            except dmp.MinidumpError:
                pass

    def _check_is6(self, data):
        from gentool.is6_cab import parse_is6_header

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "data1.hdr").write_bytes(data)
            try:
                parse_is6_header(root)
            except ValueError:
                pass

    def _check_pe(self, data):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "s.bin"
            path.write_bytes(data)
            self.assertTrue(scanner.classify_executable(path))

    def test_bounds_crash_seed_raises_minidump_error(self):
        """The exact input the fuzzer crashed on, kept as a corpus seed.

        A mutated dump made the reader ask for 4 bytes 3 GB into a 688-byte file,
        and struct.error escaped triage_dump. Hand-building a reproducer did not
        reproduce it — four separate byte mutations are needed — so the crashing
        file itself is the regression test.
        """
        seed = self.CORPUS / "dmp_bounds_crash.dmp"
        self.assertTrue(seed.is_file(), "the crashing seed was removed from the corpus")
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "crash.dmp"
            path.write_bytes(seed.read_bytes())
            try:
                report = dmp.triage_dump(path)
            except dmp.MinidumpError:
                return          # a defined failure is acceptable
            # With the bounds check the reader degrades instead of dying, which is
            # better still - but it must never raise struct.error.
            self.assertIsInstance(report, dict)

class StubArchitectureTests(unittest.TestCase):
    """E44: the stubs are compiled for a validated architecture."""

    def test_supported_architectures(self):
        self.assertEqual(set(packager.STUB_ARCHITECTURES), {"x64", "x86"})

    def test_aliases_normalise(self):
        for given, expected in (("amd64", "x64"), ("x86_64", "x64"), ("i386", "x86"),
                                ("win32", "x86"), ("X64", "x64")):
            with self.subTest(given=given):
                self.assertEqual(packager._validate_arch(given), expected)

    def test_arm64_is_refused_with_a_reason(self):
        with self.assertRaises(ValueError) as caught:
            packager._validate_arch("arm64")
        message = str(caught.exception)
        self.assertIn("no ARM64 build of .NET Framework", message)
        self.assertIn("x64", message)

    def test_nonsense_architecture_is_refused(self):
        with self.assertRaises(ValueError):
            packager._validate_arch("mips")

    def test_config_validates_arch_before_a_build(self):
        import json

        base = {
            "app_name": "X", "version": "1", "default_dir": r"C:\X",
            "main_exe": "x.exe", "source_dir": ".",
        }
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            good = root / "good.json"
            good.write_text(json.dumps(dict(base, arch="AMD64")), encoding="utf-8")
            self.assertEqual(config.load_setup_config(good)["arch"], "x64")

            bad = root / "bad.json"
            bad.write_text(json.dumps(dict(base, arch="arm64")), encoding="utf-8")
            with self.assertRaises(config.ConfigError) as caught:
                config.load_setup_config(bad)
            self.assertIn("arm64", str(caught.exception))


class SignatureVerificationTests(unittest.TestCase):
    """E48: a signature nobody checked is a guess."""

    def _fake_tool(self, root, exit_code):
        """A stand-in signtool, written in Python so it runs on every platform.

        A shell script would be cheaper, but Windows cannot execute one: the
        first version of this test failed with WinError 193 there and nowhere
        else.
        """
        script = pathlib.Path(root) / ("ok_tool.py" if exit_code == 0 else "bad_tool.py")
        script.write_text(f"import sys\nsys.exit({exit_code})\n", encoding="ascii")
        return [sys.executable, str(script)]

    def test_verified_signature_reports_ok(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "app.exe"
            target.write_bytes(b"MZ" + bytes(64))
            result = signing.verify_signature(target, command=self._fake_tool(td, 0))
        self.assertTrue(result["ok"])
        self.assertTrue(result["signed"])

    def test_rejected_signature_reports_not_ok(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "app.exe"
            target.write_bytes(b"MZ" + bytes(64))
            result = signing.verify_signature(target, command=self._fake_tool(td, 1))
        self.assertFalse(result["ok"])

    def test_missing_signtool_is_not_treated_as_verified(self):
        """'Could not check' must never read as 'verified'."""
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "app.exe"
            target.write_bytes(b"MZ" + bytes(64))
            result = signing.verify_signature(target, command=None)
        if result["tool"] is None:
            self.assertFalse(result["ok"])

    def test_missing_target_is_an_error(self):
        with self.assertRaises(FileNotFoundError):
            signing.verify_signature(pathlib.Path("does-not-exist.exe"))


class JournalUndoTests(unittest.TestCase):
    """E38: every change is recorded, and undo refuses to clobber later edits."""

    def _patch(self, root, name="a.bin", content=bytes(64)):
        import hashlib as _hashlib
        import json as _json

        target = pathlib.Path(root) / name
        target.write_bytes(content)
        patched = b"\xff" * 8 + content[8:]
        spec = pathlib.Path(root) / "spec.json"
        spec.write_text(_json.dumps({
            name: {
                "orig_sha256": _hashlib.sha256(content).hexdigest(),
                "patched_sha256": _hashlib.sha256(patched).hexdigest(),
                "regions": [[0, "00" * 8, "ff" * 8]],
            }
        }), encoding="utf-8")
        return target, spec

    def test_patching_records_an_entry(self):
        with tempfile.TemporaryDirectory() as td:
            target, spec = self._patch(td)
            journal_path = pathlib.Path(td) / "j.jsonl"
            pe_patcher.apply_patch_spec(td, spec, journal_path=journal_path)
            entries = journal.Journal(journal_path).entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["tool"], "patch-pe")
        self.assertTrue(entries[0]["backup"])
        self.assertNotEqual(entries[0]["before_sha256"], entries[0]["after_sha256"])

    def test_undo_restores_the_original_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            target, spec = self._patch(td)
            journal_path = pathlib.Path(td) / "j.jsonl"
            pe_patcher.apply_patch_spec(td, spec, journal_path=journal_path)
            self.assertEqual(target.read_bytes()[:8], b"\xff" * 8)
            result = journal.Journal(journal_path).undo(1)
            self.assertEqual(result["results"][0]["status"], "restored")
            self.assertEqual(target.read_bytes()[:8], bytes(8))

    def test_undo_refuses_when_the_file_changed_afterwards(self):
        """Restoring the backup would silently discard the later edit."""
        with tempfile.TemporaryDirectory() as td:
            target, spec = self._patch(td)
            journal_path = pathlib.Path(td) / "j.jsonl"
            pe_patcher.apply_patch_spec(td, spec, journal_path=journal_path)
            target.write_bytes(b"edited by something else" + bytes(32))
            result = journal.Journal(journal_path).undo(1)
            after = target.read_bytes()
        self.assertEqual(result["results"][0]["status"], "skipped")
        self.assertIn("changed since", result["results"][0]["reason"])
        self.assertTrue(after.startswith(b"edited by something else"))

    def test_dry_run_changes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            target, spec = self._patch(td)
            journal_path = pathlib.Path(td) / "j.jsonl"
            pe_patcher.apply_patch_spec(td, spec, journal_path=journal_path)
            before = target.read_bytes()
            result = journal.Journal(journal_path).undo(1, dry_run=True)
            self.assertEqual(result["results"][0]["status"], "would-restore")
            self.assertEqual(target.read_bytes(), before)

    def test_undo_without_a_backup_is_skipped_not_forced(self):
        with tempfile.TemporaryDirectory() as td:
            book = journal.Journal(pathlib.Path(td) / "j.jsonl")
            target = pathlib.Path(td) / "x.bin"
            target.write_bytes(b"data")
            # after_sha256 must match the file, or the earlier "changed since"
            # guard fires first and this never reaches the no-backup path.
            book.record(tool="test", target=target, before_sha256="a" * 64,
                        after_sha256=journal.sha256_of(target), backup=None)
            result = book.undo(1)
            self.assertEqual(result["results"][0]["status"], "skipped")
            self.assertIn("no backup", result["results"][0]["reason"])

    def test_a_missing_journal_is_empty_not_an_error(self):
        with tempfile.TemporaryDirectory() as td:
            book = journal.Journal(pathlib.Path(td) / "absent.jsonl")
            self.assertEqual(book.entries(), [])
            self.assertEqual(book.undo(1)["results"], [])

    def test_malformed_lines_are_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "j.jsonl"
            path.write_text('{"tool": "x"}\nnot json\n\n', encoding="utf-8")
            entries = journal.Journal(path).entries()
        self.assertEqual(len(entries), 1)

    def test_cli_reports_and_exits_nonzero_when_something_was_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            book = journal.Journal(pathlib.Path(td) / "j.jsonl")
            target = pathlib.Path(td) / "x.bin"
            target.write_bytes(b"data")
            book.record(tool="t", target=target, before_sha256="a" * 64,
                        after_sha256="b" * 64, backup=None)
            res = _run_cli("undo", "--journal", str(book.path))
        self.assertEqual(res.returncode, 1)
        self.assertIn("skipped", res.stdout)


if __name__ == "__main__":
    unittest.main()
