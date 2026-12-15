"""Comprehensive unit, integration, and live shim verification tests for gentool."""

import hashlib
import json
import os
import pathlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform == "win32"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from gentool import (  # noqa: E402
    cave_builder,
    dep_resolver,
    diff_pe,
    dmp,
    ini_sanitizer,
    is6_cab,
    manifest,
    packager,
    pe_patcher,
    profile_runner,
    recipes,
    scanner,
    shim_builder,
    shim_telemetry,
    shortcut,
    sxs,
    ui_verifier,
    unpackers,
)
from helper_minidump import build_minidump  # noqa: E402
from helper_pe32_app import (  # noqa: E402
    build_broken_win7_test_exe,
    build_registry_probe_exe,
    build_version_probe_exe,
)

try:
    import capstone  # type: ignore
except ImportError:
    capstone = None


def _build_synthetic_pe32_with_reloc(path: pathlib.Path, patch_bytes: bytes = b"\x0F\x84\x10\x00\x00\x00") -> pathlib.Path:
    """Create a minimal PE32 binary with .text and a base relocation referencing offset +2 in .text."""
    hdr = bytearray(0x0200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = 0x80
    hdr[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, pe + 4, 0x014C, 2, 0, 0, 0, 0x00E0, 0x2102)
    opt = pe + 24
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", hdr, opt,
        0x010B, 14, 0, 0x0200, 0x0200, 0, 0x1000, 0x1000, 0x2000, 0x10000000,
        0x1000, 0x0200, 5, 1, 0, 0, 5, 1, 0, 0x3000, 0x0200, 0, 2, 0x0140,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    # dd[5] Base Relocation Table: RVA 0x2000, Size 12
    struct.pack_into("<II", hdr, opt + 96 + 40, 0x2000, 12)
    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".text\x00\x00\x00", 0x0200, 0x1000, 0x0200, 0x0200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".reloc\x00\x00", 12, 0x2000, 0x0200, 0x0400, 0, 0, 0, 0, 0x42000040)

    text = bytearray(0x0200)
    text[0 : len(patch_bytes)] = patch_bytes
    reloc = bytearray(0x0200)
    # Page RVA 0x1000, BlockSize 12, HIGHLOW (type 3) entry at +2 -> 0x3002, padding 0x0000
    struct.pack_into("<IIHH", reloc, 0, 0x1000, 12, 0x3002, 0x0000)

    path.write_bytes(bytes(hdr) + bytes(text) + bytes(reloc))
    return path


def _build_synthetic_pe32_with_dialog(path: pathlib.Path) -> pathlib.Path:
    """Create a minimal PE32 EXE carrying one RT_DIALOG template with legacy flags."""
    hdr = bytearray(0x0200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe = 0x80
    hdr[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, pe + 4, 0x014C, 2, 0, 0, 0, 0x00E0, 0x0102)
    opt = pe + 24
    struct.pack_into(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        hdr,
        opt,
        0x010B, 14, 0, 0x0200, 0x0200, 0, 0x1000, 0x1000, 0x2000, 0x10000000,
        0x1000, 0x0200, 5, 1, 0, 0, 5, 1, 0, 0x3000, 0x0200, 0, 2, 0x0140,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    # dd[2] Resource Table: RVA 0x2000, Size 0x200
    struct.pack_into("<II", hdr, opt + 96 + 16, 0x2000, 0x0200)
    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".text\x00\x00\x00", 0x0200, 0x1000, 0x0200, 0x0200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".rsrc\x00\x00\x00", 0x0200, 0x2000, 0x0200, 0x0400, 0, 0, 0, 0, 0x40000040)

    rsrc = bytearray(0x0200)
    # Root directory: one ID entry (RT_DIALOG = 5) -> subdir at 0x18
    struct.pack_into("<IIHHHH", rsrc, 0, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 16, 5, 0x80000018)
    # Name directory: one ID entry (dialog id 101) -> subdir at 0x30
    struct.pack_into("<IIHHHH", rsrc, 0x18, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x28, 101, 0x80000030)
    # Language directory: one entry (1033) -> data entry at 0x48
    struct.pack_into("<IIHHHH", rsrc, 0x30, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rsrc, 0x40, 1033, 0x48)
    template = bytearray()
    style = 0x80000000 | 0x10000000 | 0x00C00000 | 0x80  # WS_POPUP|WS_VISIBLE|WS_CAPTION|DS_MODALFRAME (no DS_SETFONT)
    template.extend(struct.pack("<IIH", style, 0, 0))
    template.extend(struct.pack("<HHHH", 10000, 10043, 100, 50))
    template.extend(struct.pack("<HH", 0, 0))  # menu, class
    template.extend("LegacyDlg\x00".encode("utf-16-le"))
    struct.pack_into("<II", rsrc, 0x48, 0x2000 + 0x60, len(template))
    rsrc[0x60 : 0x60 + len(template)] = template

    text = bytearray(0x0200)
    path.write_bytes(bytes(hdr) + bytes(text) + bytes(rsrc))
    return path


def _build_synthetic_is6_disk1(disk1_dir: pathlib.Path, files: dict[str, bytes],
                                declared_sizes: dict[str, int] | None = None) -> None:
    """Create a valid InstallShield 6 ISc( data1.hdr + data1.cab test set.

    ``declared_sizes`` overrides the expanded size recorded in the header, so a
    test can build a cabinet that lies about how far it expands.
    """
    disk1_dir.mkdir(parents=True, exist_ok=True)
    cab_data = bytearray()

    dirs = sorted({rel.rsplit("/", 1)[0] for rel in files})
    dir_idx_map = {d: i for i, d in enumerate(dirs)}

    # Build string/directory table starting at ft_off
    # Layout inside ft buffer: dir_offsets[len(dirs)] + dir_strings + file_names
    ft = bytearray(len(dirs) * 4)
    for i, d in enumerate(dirs):
        struct.pack_into("<I", ft, i * 4, len(ft))
        ft.extend(d.encode("latin-1") + b"\x00")
    dir_size = len(ft)

    file_records = bytearray()
    for rel, raw_bytes in files.items():
        dn, fn = rel.rsplit("/", 1)
        name_off = len(ft)
        ft.extend(fn.encode("latin-1") + b"\x00")

        # Compress raw deflate chunks (flag 0x04)
        cobj = zlib.compressobj(level=6, wbits=-15)
        comp = cobj.compress(raw_bytes) + cobj.flush()
        chunk = struct.pack("<H", len(comp)) + comp
        data_off = len(cab_data)
        cab_data.extend(chunk)

        rec = bytearray(0x57)
        declared = (declared_sizes or {}).get(rel, len(raw_bytes))
        struct.pack_into("<HQQQ", rec, 0, 0x04, declared, len(chunk), data_off)
        rec[0x1A : 0x2A] = hashlib.md5(raw_bytes).digest()
        struct.pack_into("<IH", rec, 0x3A, name_off, dir_idx_map[dn])
        rec[0x55] = 1  # volume data1.cab
        file_records.extend(rec)

    cab_off = 0x200
    ft_rel_from_cab = 0x50  # cab descriptor = 20 DWORDs = 0x50 bytes
    cab_desc = [0] * 20
    cab_desc[3] = ft_rel_from_cab
    cab_desc[7] = len(dirs)
    cab_desc[9] = dir_size
    cab_desc[10] = len(files)

    # Reconstruct ft cleanly so dir strings stay before base (= dir_size) while file_records start at dir_size and names follow file_records
    ft2 = bytearray(len(dirs) * 4)
    for i, d in enumerate(dirs):
        struct.pack_into("<I", ft2, i * 4, len(ft2))
        ft2.extend(d.encode("latin-1") + b"\x00")
    dir_size2 = len(ft2)
    cab_desc[9] = dir_size2

    # Reserve space for file_records between dir_size2 and file_names
    records_total = len(files) * 0x57
    ft2.extend(b"\x00" * records_total)

    file_records2 = bytearray()
    cab_data = bytearray()
    for rel, raw_bytes in files.items():
        dn, fn = rel.rsplit("/", 1)
        name_off = len(ft2)
        ft2.extend(fn.encode("latin-1") + b"\x00")

        cobj = zlib.compressobj(level=6, wbits=-15)
        comp = cobj.compress(raw_bytes) + cobj.flush()
        chunk = struct.pack("<H", len(comp)) + comp
        data_off = len(cab_data)
        cab_data.extend(chunk)

        rec = bytearray(0x57)
        declared = (declared_sizes or {}).get(rel, len(raw_bytes))
        struct.pack_into("<HQQQ", rec, 0, 0x04, declared, len(chunk), data_off)
        rec[0x1A : 0x2A] = hashlib.md5(raw_bytes).digest()
        struct.pack_into("<IH", rec, 0x3A, name_off, dir_idx_map[dn])
        rec[0x55] = 1
        file_records2.extend(rec)

    ft2[dir_size2 : dir_size2 + records_total] = file_records2

    hdr = bytearray(cab_off + ft_rel_from_cab)
    hdr[0:4] = b"ISc("
    struct.pack_into("<I", hdr, 0x0C, cab_off)
    struct.pack_into("<20I", hdr, cab_off, *cab_desc)
    hdr.extend(ft2)

    (disk1_dir / "data1.hdr").write_bytes(bytes(hdr))
    (disk1_dir / "data1.cab").write_bytes(bytes(cab_data))


class GentoolCoreTests(unittest.TestCase):
    def test_01_ini_sanitizer_clamps_and_backs_up(self):
        with tempfile.TemporaryDirectory() as td:
            ini = pathlib.Path(td) / "legacy.ini"
            # PosX rather than a synthetic "NegX": only known coordinate keys are
            # rewritten now (audit E4). Delay must survive untouched.
            ini.write_text(
                "[Window]\nLeft=10000\nTop=65400\nPosX=-5000\nDelay=5000\n"
                "Path=C:\\OldRoot\\Data\nValidY=120\n",
                encoding="ascii",
            )
            os.chmod(ini, stat.S_IREAD)
            dry = ini_sanitizer.sanitize_ini_file(ini, dry_run=True, backup=True)
            self.assertTrue(dry["changed"])
            self.assertEqual(dry["change_count"], 3)
            self.assertIn("Left=10000", ini.read_text(encoding="ascii"))

            res = ini_sanitizer.sanitize_ini_file(
                ini, clamp_x=40, clamp_y=80, path_replacements=[("C:\\OldRoot", "C:\\NewRoot")], backup=True
            )
            self.assertEqual(res["change_count"], 4)
            self.assertTrue(pathlib.Path(res["backup"]).is_file())
            updated = ini.read_text(encoding="ascii")
            self.assertIn("Left=40", updated)
            self.assertIn("Top=80", updated)
            self.assertIn("PosX=40", updated)
            self.assertIn("Delay=5000", updated)  # not a coordinate key
            self.assertIn("Path=C:\\NewRoot\\Data", updated)
            self.assertIn("ValidY=120", updated)

    def test_02_pe_patcher_patches_clears_reloc_and_restores(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = pathlib.Path(td)
            dll = _build_synthetic_pe32_with_reloc(tdir / "target.dll")
            orig = dll.read_bytes()
            orig_sha = hashlib.sha256(orig).hexdigest()
            buf = bytearray(orig)
            off = 0x200
            buf[off : off + 6] = b"\x90" * 6
            pe_patcher.clear_relocations(buf, [0x1002])
            patched_sha = hashlib.sha256(bytes(buf)).hexdigest()

            spec_path = tdir / "spec.json"
            spec_path.write_text(
                json.dumps(
                    {
                        "target.dll": {
                            "size": len(orig),
                            "orig_sha256": orig_sha,
                            "patched_sha256": patched_sha,
                            "clear_reloc_rvas": [0x1002],
                            "regions": [[off, "0F8410000000", "909090909090"]],
                        }
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(dll, stat.S_IREAD)
            res = pe_patcher.apply_patch_spec(tdir, spec_path, backup=True, dry_run=False)
            self.assertEqual(res["results"][0]["status"], "patched")
            self.assertEqual(res["results"][0]["cleared_relocs"], ["0x1002"])
            # Reloc entry word at file offset 0x408 must now have type == 0 (IMAGE_REL_BASED_ABSOLUTE)
            reloc_word = struct.unpack_from("<H", dll.read_bytes(), 0x408)[0]
            self.assertEqual(reloc_word >> 12, 0)

            restored = pe_patcher.restore_backup(tdir)
            self.assertEqual(restored, ["target.dll"])
            self.assertEqual(hashlib.sha256(dll.read_bytes()).hexdigest(), orig_sha)

    def test_03b_is6_decompression_bomb_is_refused(self):
        """A cabinet that expands past its declared size must be refused.

        The size check runs after decompression, so without a cap a few KB of
        deflate data could allocate gigabytes first. The cap is the guard; this
        proves it fires rather than trusting the comment.
        """
        with tempfile.TemporaryDirectory() as td:
            disk1 = pathlib.Path(td) / "Disk1"
            _build_synthetic_is6_disk1(
                disk1,
                {"bomb/big.bin": b"\x00" * (4 * 1024 * 1024)},
                declared_sizes={"bomb/big.bin": 1024},
            )
            with self.assertRaises(ValueError) as caught:
                is6_cab.extract_is6_cab(disk1, pathlib.Path(td) / "out", dry_run=True)
            message = str(caught.exception).lower()
            self.assertIn("declared size exceeded", message)

    def test_03c_is6_corrupt_compressed_block_is_a_defined_failure(self):
        """A corrupt deflate stream must be a ValueError, not a zlib.error.

        The nightly fuzz run on 2026-12-14T19:23Z fed ``iter_is6_files`` a stream
        that made zlib answer "invalid stored block lengths". ``zlib.error`` is
        neither a ``ValueError`` nor an ``OSError``, so it escaped this module's
        contract, escaped the fuzz harness's ``except (ValueError, OSError)`` and
        killed the job with exit 77: a crash where the fuzzer exists to demand a
        defined failure. The corrupt block is built here rather than fuzzed, so
        the case is deterministic and runs in the ordinary suite.
        """
        with tempfile.TemporaryDirectory() as td:
            disk1 = pathlib.Path(td) / "Disk1"
            _build_synthetic_is6_disk1(
                disk1, {"corrupt/payload.bin": bytes(range(256)) * 64}
            )
            entries = is6_cab.parse_is6_header(disk1)
            cab = disk1 / "data1.cab"
            blob = bytearray(cab.read_bytes())
            # Overwrite the first compressed block with a STORED block whose NLEN
            # is not the one's complement of its LEN - the exact shape zlib calls
            # "invalid stored block lengths". The 2-byte chunk length in front of
            # it is left alone, so the parser reaches the decompressor.
            off = entries[0].data_offset + 2
            blob[off : off + 5] = b"\x01\x05\x00\x34\x12"
            cab.write_bytes(bytes(blob))
            with self.assertRaises(ValueError) as caught:
                for _entry, _payload in is6_cab.iter_is6_files(disk1):
                    pass
            self.assertIn("corrupt compressed block", str(caught.exception).lower())

    def test_03_is6_cab_list_extract_and_zipslip_guard(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            disk1 = td_p / "Disk1"
            out_dir = td_p / "Extracted"
            _build_synthetic_is6_disk1(
                disk1,
                {
                    "Program/bin/app.txt": b"Hello InstallShield 6!",
                    "Program/../../escape.txt": b"should be skipped",
                },
            )
            entries = is6_cab.parse_is6_header(disk1)
            self.assertEqual(len(entries), 2)
            stats = is6_cab.extract_is6_cab(disk1, out_dir)
            self.assertEqual(stats["written"], 1)
            self.assertTrue((out_dir / "Program/bin/app.txt").is_file())
            self.assertEqual((out_dir / "Program/bin/app.txt").read_bytes(), b"Hello InstallShield 6!")
            self.assertFalse((td_p / "escape.txt").exists())

    def test_04_scanner_flags_exe_and_ini(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            exe = build_broken_win7_test_exe(td_p / "broken.exe")
            (td_p / "settings.ini").write_text("[UI]\nWindowX=10000\n", encoding="ascii")
            report = scanner.scan_directory(td_p, offscreen_threshold=3200)
            self.assertEqual(report["counts"]["PE32"], 1)
            self.assertEqual(len(report["offscreen_ini_keys"]), 1)
            self.assertEqual(report["offscreen_ini_keys"][0]["key"], "WindowX")
            pe_rep = scanner.inspect_pe_metadata(exe)
            self.assertEqual(pe_rep["arch"], "x86")
            self.assertIn("USER32.dll", pe_rep["imports"])
            self.assertIn("EnableWindow", pe_rep["risk_imports"])
            self.assertIn("CreateWindowExA", pe_rep["risk_imports"])

    def test_05_shim_builder_and_capstone_disassembly(self):
        dll_path = ROOT / "bin" / "wincompat32.dll"
        if not dll_path.is_file():
            shim_builder.build_wincompat32_dll(dll_path)
        data = dll_path.read_bytes()
        self.assertGreater(len(data), 4096)
        self.assertEqual(data[:2], b"MZ")
        if capstone is not None:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            insns = list(md.disasm(data[0x0200:0x0A00], 0x67101000))
            self.assertGreater(len(insns), 50)

    def test_06_live_win32_shim_fixes_broken_win7_exe(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim_dll = ROOT / "bin" / "wincompat32.dll"
        if not (launcher.is_file() and shim_dll.is_file()):
            self.skipTest("Run tools/build_all.ps1 first to compile launcher & shim")

        with tempfile.TemporaryDirectory() as td:
            exe = build_broken_win7_test_exe(pathlib.Path(td) / "TestBrokenWin7App.exe")

            # Unshimmed run must show BOTH WS_DISABLED and off-screen [10000, 10043]
            # Live-UI test: the fixture creates both windows and *then* disables the
            # main one, so wait for both windows and give the process time to reach
            # its final state. settle_seconds is a quiet period, not a total budget.
            unshimmed = ui_verifier.verify_live_launch(
                exe, wait_seconds=10.0, launcher_exe=None, min_windows=2,
                settle_seconds=1.5,
            )
            self.assertTrue(unshimmed["running"])
            self.assertGreaterEqual(len(unshimmed["top_windows"]), 2)
            anomalies_str = "\n".join(unshimmed["anomalies"])
            # On failure show exactly which window states were observed, so a CI
            # failure is diagnosable without a Windows machine.
            observed = json.dumps(unshimmed["top_windows"], indent=2)
            self.assertIn("WS_DISABLED", anomalies_str, observed)
            self.assertIn("offscreen", anomalies_str.lower(), observed)

            # Shimmed run via WinCompatLaunch32 + wincompat32.dll must fix both
            shimmed = ui_verifier.verify_live_launch(
                exe, wait_seconds=10.0, launcher_exe=launcher, min_windows=2,
                settle_seconds=1.5,
            )
            self.assertTrue(shimmed["running"])
            self.assertEqual(shimmed["anomalies"], [])
            titles = {w["title"]: w for w in shimmed["top_windows"]}
            self.assertIn("BrokenWin7Main", titles)
            self.assertIn("OffscreenPopup", titles)
            self.assertTrue(titles["BrokenWin7Main"]["enabled"])
            self.assertLess(abs(titles["OffscreenPopup"]["rect"][0]), 3200)
            self.assertLess(abs(titles["OffscreenPopup"]["rect"][1]), 3200)

    def test_07_packager_installer_patcher_and_silent_cli(self):
        setup_cs = ROOT / "src" / "packager_stubs" / "GenericSetupStub.cs"
        patch_cs = ROOT / "src" / "packager_stubs" / "GenericPatchStub.cs"
        if not packager.CSC_X64.is_file():
            self.skipTest("x64 .NET csc.exe unavailable")

        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            staged = td_p / "staged"
            staged.mkdir()
            (staged / "app.exe").write_bytes(b"MZ" + b"\x00" * 128)
            (staged / "app.ini").write_text("[Win]\nX=10000\n", encoding="ascii")
            (staged / "ignore.tmp").write_text("skip me", encoding="ascii")

            setup_cfg = td_p / "setup.json"
            setup_cfg.write_text(
                json.dumps(
                    {
                        "app_name": "GentoolUnitApp",
                        "version": "1.0.0",
                        "publisher": "gentool-tests",
                        "default_dir": str(td_p / "InstalledApp"),
                        "main_exe": "app.exe",
                        "uninstall_key": "GentoolUnitTestApp_Temp",
                        "ini_file": "app.ini",
                        "source_dir": str(staged),
                        "exclude_patterns": ["*.tmp"],
                    }
                ),
                encoding="utf-8",
            )
            setup_exe = td_p / "TestSetup.exe"
            info = packager.build_installer(setup_cfg, setup_exe, setup_cs)
            self.assertEqual(info["files"], 2)

            target_dir = td_p / "CustomInstall"
            rc = subprocess.call([str(setup_exe), "/S", "/NOSHORTCUTS", f"--target={target_dir}"])
            self.assertEqual(rc, 0)
            self.assertTrue((target_dir / "app.exe").is_file())
            self.assertFalse((target_dir / "ignore.tmp").exists())
            self.assertIn("X=40", (target_dir / "app.ini").read_text(encoding="ascii"))

            # Patch layer test
            always_dir = td_p / "layer_always"
            missing_dir = td_p / "layer_missing"
            always_dir.mkdir()
            missing_dir.mkdir()
            (always_dir / "app.exe").write_bytes(b"MZ" + b"\x01" * 128)
            (missing_dir / "app.ini").write_text("[Win]\nX=999\n", encoding="ascii")
            (missing_dir / "new.cfg").write_text("created=1\n", encoding="ascii")

            patch_cfg = td_p / "patch.json"
            patch_cfg.write_text(
                json.dumps(
                    {
                        "app_name": "GentoolUnitApp",
                        "version": "1.0.0",
                        "default_dir": str(target_dir),
                        "marker_exe": "app.exe",
                        "ini_file": "app.ini",
                        "layers": [
                            {"source_dir": str(always_dir), "policy": "update_always"},
                            {"source_dir": str(missing_dir), "policy": "create_if_missing"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            patch_exe = td_p / "TestPatch.exe"
            pinfo = packager.build_patcher(patch_cfg, patch_exe, patch_cs)
            self.assertEqual(pinfo["files"], 3)

            rc_p = subprocess.call([str(patch_exe), "/S", f"--target={target_dir}"])
            self.assertEqual(rc_p, 0)
            self.assertEqual((target_dir / "app.exe").read_bytes()[:4], b"MZ\x01\x01")
            self.assertTrue((target_dir / "new.cfg").is_file())
            # create_if_missing must NOT overwrite existing app.ini
            self.assertIn("X=40", (target_dir / "app.ini").read_text(encoding="ascii"))

            # Run Uninstall.exe silently
            uninst = target_dir / "Uninstall.exe"
            self.assertTrue(uninst.is_file())
            subprocess.call([str(uninst), "/S"])

    def test_08_native_rust_gui_test_mode(self):
        gui_exe = ROOT / "bin" / "gentool-gui.exe"
        if not gui_exe.is_file():
            self.skipTest("gentool-gui.exe not built")
        env = os.environ.copy()
        env["GUI_TEST_MODE"] = "1"
        rc = subprocess.call([str(gui_exe)], env=env)
        self.assertEqual(rc, 0)

    def test_20_gui_async_worker_streams_and_completes(self):
        gui_exe = ROOT / "bin" / "gentool-gui.exe"
        if not gui_exe.is_file():
            self.skipTest("gentool-gui.exe not built")
        env = os.environ.copy()
        env["GENTOOL_ASYNC_SELFTEST"] = "1"
        # The GUI exits 0 only when the worker thread posted >=2 log lines and
        # then the completion message with exit code 0.
        proc = subprocess.run([str(gui_exe)], env=env, timeout=60)
        self.assertEqual(proc.returncode, 0)

    def test_09_security_path_traversal_guards(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            # Sibling prefix bypass check: out_dir="app" vs "app_evil/pwn.txt"
            disk1 = td_p / "Disk1"
            out_dir = td_p / "app"
            _build_synthetic_is6_disk1(
                disk1,
                {
                    "ok/file.txt": b"safe",
                    "ok/../../app_evil/pwn.txt": b"evil",
                },
            )
            stats = is6_cab.extract_is6_cab(disk1, out_dir)
            self.assertEqual(stats["written"], 1)
            self.assertFalse((td_p / "app_evil" / "pwn.txt").exists())

            # PE patcher spec traversal rejection
            tdir = td_p / "target"
            tdir.mkdir()
            spec = td_p / "bad_spec.json"
            spec.write_text(
                json.dumps({"../outside.dll": {"regions": [[0, "90", "90"]]}}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pe_patcher.apply_patch_spec(tdir, spec)

    def test_10_pe_patcher_updates_pe_checksum(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = pathlib.Path(td)
            dll = _build_synthetic_pe32_with_reloc(tdir / "chk.dll")
            # A spec must now carry both SHA-256 locks, so compute the result the
            # same way the patcher will and record its hash.
            before = dll.read_bytes()
            expect = bytearray(before)
            expect[0x200 : 0x206] = bytes.fromhex("909090909090")
            pe_patcher.clear_relocations(expect, [0x1002])
            pe_patcher.update_pe_checksum(expect)
            spec = tdir / "spec.json"
            spec.write_text(
                json.dumps(
                    {
                        "chk.dll": {
                            "size": len(before),
                            "orig_sha256": hashlib.sha256(before).hexdigest(),
                            "patched_sha256": hashlib.sha256(bytes(expect)).hexdigest(),
                            "update_checksum": True,
                            "clear_reloc_rvas": [0x1002],
                            "regions": [[0x200, "0F8410000000", "909090909090"]],
                        }
                    }
                ),
                encoding="utf-8",
            )
            pe_patcher.apply_patch_spec(tdir, spec, backup=False)
            raw = dll.read_bytes()
            e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
            stored_csum = struct.unpack_from("<I", raw, e_lfanew + 24 + 64)[0]
            self.assertNotEqual(stored_csum, 0)
            self.assertEqual(stored_csum, pe_patcher.compute_pe_checksum(raw))

    def test_11_launcher_rejects_x64_and_handles_unicode_paths(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        stub64 = ROOT / "bin" / "GenericSetupStub.exe"
        if not (launcher.is_file() and stub64.is_file()):
            self.skipTest("Binaries not built")

        # Reject 64-bit target cleanly
        res_x64 = subprocess.run([str(launcher), str(stub64)], capture_output=True, text=True)
        self.assertEqual(res_x64.returncode, 1)
        self.assertIn("not 32-bit x86", res_x64.stderr)

        # Unicode directory live launch check via LoadLibraryW
        with tempfile.TemporaryDirectory() as td:
            uni_dir = pathlib.Path(td) / "app_café_ünicode"
            exe = build_broken_win7_test_exe(uni_dir / "BrokenUni.exe")
            res = ui_verifier.verify_live_launch(exe, wait_seconds=1.5, launcher_exe=launcher)
            self.assertTrue(res["running"])
            self.assertEqual(res["anomalies"], [])

    def test_12_packager_writable_dirs_and_uninstall_guard(self):
        setup_cs = ROOT / "src" / "packager_stubs" / "GenericSetupStub.cs"
        if not packager.CSC_X64.is_file():
            self.skipTest("x64 csc.exe unavailable")
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            staged = td_p / "staged"
            staged.mkdir()
            (staged / "app.exe").write_bytes(b"MZ" + b"\x00" * 128)
            cfg = td_p / "setup.json"
            cfg.write_text(
                json.dumps(
                    {
                        "app_name": "WritableDirTest",
                        "version": "1.0.0",
                        "default_dir": str(td_p / "Out"),
                        "main_exe": "app.exe",
                        "uninstall_key": "GentoolWritableDirTest_Tmp",
                        "writable_dirs": ["Data", "Logs/Archive"],
                        "source_dir": str(staged),
                    }
                ),
                encoding="utf-8",
            )
            setup_exe = td_p / "Setup.exe"
            packager.build_installer(cfg, setup_exe, setup_cs)
            target_dir = td_p / "Installed"
            rc = subprocess.call([str(setup_exe), "/S", "/NOSHORTCUTS", f"--target={target_dir}"])
            self.assertEqual(rc, 0)
            self.assertTrue((target_dir / "Data").is_dir())
            self.assertTrue((target_dir / "Logs" / "Archive").is_dir())

            # Uninstall guard must reject root/unowned/metachar paths cleanly
            uninst = target_dir / "Uninstall.exe"
            self.assertEqual(subprocess.call([str(uninst), "/S", "/D=C:\\"]), 1)
            self.assertEqual(subprocess.call([str(uninst), "/S", f"--target={td_p / 'NotOwned'}"]), 1)
            self.assertEqual(subprocess.call([str(uninst), "/S"]), 0)


    def test_13_scan_sarif_and_markdown_formats(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            build_broken_win7_test_exe(td_p / "broken.exe")
            (td_p / "legacy.ini").write_text("[UI]\nWindowX=10000\n", encoding="ascii")
            report = scanner.scan_directory(td_p)

            sarif = scanner.scan_to_sarif(report)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(sarif["$schema"].endswith("sarif-2.1.0.json"))
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "gentool")
            rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
            self.assertTrue({"GENTOOL001", "GENTOOL004"}.issubset(rule_ids))
            result_rules = {r["ruleId"] for r in run["results"]}
            self.assertIn("GENTOOL001", result_rules)
            self.assertIn("GENTOOL004", result_rules)
            for res in run["results"]:
                self.assertTrue(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            json.dumps(sarif)  # must stay JSON-serialisable

            md = scanner.scan_to_markdown(report)
            self.assertIn("# gentool compatibility report", md)
            self.assertIn("WindowX=10000", md)
            self.assertIn("EnableWindow", md)

            # CLI plumb-through of every format
            cli = ROOT / "src" / "gentool_cli.py"
            for fmt, marker in (("sarif", "\"version\": \"2.1.0\""), ("md", "# gentool compatibility report"), ("json", "pe_binaries")):
                out = subprocess.run(
                    [sys.executable, "-B", str(cli), "scan", str(td_p), "--format", fmt],
                    capture_output=True, text=True, check=True,
                ).stdout
                self.assertIn(marker, out)

    def test_14_dialog_template_scanner(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            exe = _build_synthetic_pe32_with_dialog(td_p / "dlgapp.exe")
            meta = scanner.inspect_pe_metadata(exe)
            self.assertEqual(len(meta["dialogs"]), 1)
            dlg = meta["dialogs"][0]
            self.assertEqual(dlg["title"], "LegacyDlg")
            self.assertEqual(dlg["resource"], "#101")
            self.assertTrue(dlg["popup"])
            self.assertFalse(dlg["setfont"])
            self.assertEqual((dlg["x"], dlg["y"]), (10000, 10043))
            findings = "\n".join(dlg["findings"])
            self.assertIn("off-screen", findings)
            self.assertIn("DS_SETFONT", findings)

            report = scanner.scan_directory(td_p)
            self.assertEqual(report["pe_binaries"][0]["dialogs"][0]["title"], "LegacyDlg")
            sarif = scanner.scan_to_sarif(report)
            self.assertIn("GENTOOL005", {r["ruleId"] for r in sarif["runs"][0]["results"]})

    def test_15_create_shim_shortcut(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim = ROOT / "bin" / "wincompat32.dll"
        if not (launcher.is_file() and shim.is_file()):
            self.skipTest("Run tools/build_all.ps1 first")
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            # Resolve once, up front. tempfile can hand back the 8.3 short form
            # (C:\Users\RUNNER~1\...) while create_shim_shortcut() resolves to the long
            # form, so mixing the two makes every string comparison below flaky.
            exe = build_broken_win7_test_exe(td_p / "ShortcutApp.exe").resolve()
            lnk = (td_p / "Launch Shortcut.lnk").resolve()
            info = shortcut.create_shim_shortcut(exe, out_lnk=lnk, launcher_exe=launcher, shim_dll=shim)
            self.assertTrue(lnk.is_file())
            self.assertEqual(pathlib.Path(info["shortcut"]).resolve(), lnk)
            self.assertIn("WinCompatLaunch32.exe", info["launcher"])
            self.assertIn("--dll", info["arguments"])
            self.assertIn(str(exe), info["arguments"])
            raw = lnk.read_bytes()
            self.assertGreater(len(raw), 0x4C)
            self.assertEqual(struct.unpack_from("<I", raw, 0)[0], 0x4C)  # ShellLinkHeader size
            self.assertEqual(struct.unpack_from("<I", raw, 4)[0], 0x00021401)  # CLSID_ShellLink

            with self.assertRaises(FileNotFoundError):
                shortcut.create_shim_shortcut(td_p / "missing.exe", out_lnk=td_p / "x.lnk")

    def test_16_apply_profile_end_to_end(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim = ROOT / "bin" / "wincompat32.dll"
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            app_dir = td_p / "LegacyApp"
            app_dir.mkdir()
            build_broken_win7_test_exe(app_dir / "app.exe")
            (app_dir / "app.ini").write_text("[Win]\nLeft=10000\nPath=C:\\OldRoot\\Data\n", encoding="ascii")
            dll = _build_synthetic_pe32_with_reloc(app_dir / "target.dll")
            # Both SHA-256 locks are mandatory now (audit E3).
            dll_before = dll.read_bytes()
            dll_expect = bytearray(dll_before)
            dll_expect[0x200 : 0x206] = bytes.fromhex("909090909090")
            spec = td_p / "patch_spec.json"
            spec.write_text(
                json.dumps({"target.dll": {
                    "size": len(dll_before),
                    "orig_sha256": hashlib.sha256(dll_before).hexdigest(),
                    "patched_sha256": hashlib.sha256(bytes(dll_expect)).hexdigest(),
                    "regions": [[0x200, "0F8410000000", "909090909090"]],
                }}),
                encoding="utf-8",
            )
            profile = {
                "name": "Legacy Test Profile",
                "scan": {"threshold": 3200},
                "ini": {"clamp_x": 40, "clamp_y": 80, "replace": {"C:\\OldRoot": "C:\\NewRoot"}},
                "patch": {"spec": "patch_spec.json"},
            }
            if launcher.is_file() and shim.is_file():
                profile["shortcut"] = {
                    "exe": "app.exe",
                    "name": "LegacyApp (Shim)",
                    "launcher": str(launcher),
                    "dll": str(shim),
                }
            profile_path = td_p / "profile.json"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            orig_dll_sha = hashlib.sha256(dll.read_bytes()).hexdigest()

            dry = profile_runner.apply_profile(profile_path, app_dir, repo_root=ROOT, dry_run=True)
            self.assertTrue(dry["ok"])
            self.assertIn("Left=10000", (app_dir / "app.ini").read_text(encoding="ascii"))
            self.assertEqual(hashlib.sha256(dll.read_bytes()).hexdigest(), orig_dll_sha)

            res = profile_runner.apply_profile(profile_path, app_dir, repo_root=ROOT)
            self.assertTrue(res["ok"], res)
            steps = {s["step"]: s for s in res["steps"]}
            self.assertEqual(steps["scan"]["status"], "ok")
            self.assertEqual(steps["sanitize-ini"]["changed"], 1)
            self.assertEqual(steps["patch-pe"]["status"], "ok")
            updated_ini = (app_dir / "app.ini").read_text(encoding="ascii")
            self.assertIn("Left=40", updated_ini)
            self.assertIn("Path=C:\\NewRoot\\Data", updated_ini)
            self.assertNotEqual(hashlib.sha256(dll.read_bytes()).hexdigest(), orig_dll_sha)
            if "shortcut" in profile:
                self.assertEqual(steps["shortcut"]["status"], "ok")
                self.assertTrue((app_dir / "LegacyApp (Shim).lnk").is_file())

            bad = td_p / "bad.json"
            bad.write_text(json.dumps({"scan": True}), encoding="utf-8")
            with self.assertRaises(ValueError):
                profile_runner.apply_profile(bad, app_dir, repo_root=ROOT)
    def test_17_manifest_synthesizer_external_only(self):
        import xml.etree.ElementTree as ET

        xml = manifest.build_manifest("C:\\Legacy App\\setup.exe")
        root = ET.fromstring(xml)
        self.assertEqual(root.tag, "{urn:schemas-microsoft-com:asm.v1}assembly")
        identity = root.find("{urn:schemas-microsoft-com:asm.v1}assemblyIdentity")
        self.assertEqual(identity.get("name"), "Gentool.Compat.setup")
        guids = [e.get("Id") for e in root.iter("{urn:schemas-microsoft-com:compatibility.v1}supportedOS")]
        self.assertEqual(len(guids), 4)
        self.assertIn(manifest.SUPPORTED_OS_GUIDS["7"], guids)
        self.assertIn(manifest.SUPPORTED_OS_GUIDS["10"], guids)
        level = root.find(".//{urn:schemas-microsoft-com:asm.v3}requestedExecutionLevel")
        self.assertEqual(level.get("level"), "asInvoker")
        self.assertEqual(level.get("uiAccess"), "false")
        self.assertIn("PerMonitorV2", xml)

        with self.assertRaises(ValueError):
            manifest.build_manifest("a.exe", level="root")
        with self.assertRaises(ValueError):
            manifest.build_manifest("a.exe", supported_os=("xp",))

        with tempfile.TemporaryDirectory() as td:
            app = pathlib.Path(td)
            exe = _build_synthetic_pe32_with_reloc(app / "legacy.exe")
            before = hashlib.sha256(exe.read_bytes()).hexdigest()

            res = manifest.synthesize_manifest(exe, spoof_win7=True, force=True)
            self.assertTrue(res["ok"])
            out = app / "legacy.exe.manifest"
            self.assertTrue(out.is_file())
            self.assertEqual(res["supported_os"], ["7"])
            body = out.read_text(encoding="utf-8")
            ET.fromstring(body)  # well-formed despite CRLF line endings
            self.assertIn(manifest.SUPPORTED_OS_GUIDS["7"], body)
            self.assertNotIn(manifest.SUPPORTED_OS_GUIDS["10"], body)
            # The EXE must be untouched: signatures/docs stay valid.
            self.assertEqual(hashlib.sha256(exe.read_bytes()).hexdigest(), before)

            # Existing manifest is not clobbered without force.
            with self.assertRaises(FileExistsError):
                manifest.synthesize_manifest(exe)

            dry = manifest.synthesize_manifest(
                exe, out=app / "dry.manifest", level="requireAdministrator", dry_run=True
            )
            self.assertFalse(dry["written"])
            self.assertFalse((app / "dry.manifest").exists())
            self.assertEqual(dry["level"], "requireAdministrator")

            none_dpi = manifest.build_manifest("x.exe", dpi="none", long_path_aware=False)
            self.assertNotIn("dpiAware", none_dpi)
            self.assertNotIn("longPathAware", none_dpi)
    @unittest.skipUnless(IS_WINDOWS, "asserts against the real Windows system directory")
    def test_18_dependency_resolver_flags_missing_runtimes(self):
        self.assertIn("msvbvm60.dll", dep_resolver.RUNTIME_CATALOG)
        self.assertTrue(dep_resolver.RUNTIME_CATALOG["msvbvm60.dll"]["url"])

        with tempfile.TemporaryDirectory() as td:
            app = pathlib.Path(td)
            extra = app / "vendor"
            extra.mkdir()
            (extra / "msvbvm60.dll").write_bytes(b"MZplaceholder")

            res = dep_resolver.audit_imports(
                ["KERNEL32.dll", "api-ms-win-core-synch-l1-1-0.dll", "MFC42.dll",
                 "MSVBVM60.dll", "CRPE32.DLL", "bogus9.dll"],
                "pe32", app, extra_paths=[extra],
            )
            self.assertIn("MFC42.dll", res["found"])
            self.assertIn("MSVBVM60.dll", res["found"])
            self.assertEqual(sorted(res["missing"]), ["CRPE32.DLL", "bogus9.dll"])
            self.assertNotIn("KERNEL32.dll", res["found"])
            self.assertTrue(any("SysWOW64" in p for p in res["searched"]))
            self.assertTrue(any("System32" in p for p in res["searched"]))

            _build_synthetic_pe32_with_reloc(app / "legacy.exe")
            report = dep_resolver.audit_dependencies(app)
            self.assertEqual(report["target"], str(app))
            self.assertEqual([b["file"] for b in report["binaries"]], ["legacy.exe"])
            self.assertEqual(report["binaries"][0]["machine"], "pe32")
            self.assertTrue(report["ok"])

            empty = app / "empty"
            empty.mkdir()
            blank = dep_resolver.audit_dependencies(empty)
            self.assertTrue(blank["ok"])
            self.assertEqual(blank["binaries"], [])

        with tempfile.TemporaryDirectory() as td:
            single = dep_resolver.audit_dependencies(_build_synthetic_pe32_with_reloc(
                pathlib.Path(td) / "app.exe"))
            self.assertTrue(single["ok"])
            self.assertEqual([b["file"] for b in single["binaries"]], ["app.exe"])

        # Catalog lookups resolve for the classic VB6/MFC/OCX offenders.
        described = dep_resolver._describe_missing(["MSVBVM60.DLL", "COMCTL32.OCX", "nope.dll"])
        self.assertTrue(described[0]["known"])
        self.assertIn("Visual Basic 6.0", described[0]["package"])
        self.assertTrue(described[1]["known"])
        self.assertFalse(described[2]["known"])
    def test_19_trace_ui_timeline_analysis(self):
        def win(hwnd, cls="Dialog", title="", visible=True, enabled=True, hung=False, owner=None):
            return {"hwnd": hwnd, "class": cls, "title": title, "visible": visible,
                    "enabled": enabled, "hung": hung, "owner": owner, "rect": [0, 0, 100, 100]}

        hung = [{"t": i * 0.25, "windows": [win("#1", "Main", "App"),
                                            win("#2", "Dialog", "Working...", hung=True)]}
                for i in range(3)]
        rep = ui_verifier.analyze_timeline(hung)
        self.assertFalse(rep["ok"])
        self.assertIn("not_responding", {e["kind"] for e in rep["events"]})
        self.assertTrue(any("not_responding" in a for a in rep["anomalies"]))
        self.assertEqual(len(rep["timeline"]), 3)

        dead = [{"t": i * 0.25, "windows": [win("#10", "Main", "App", enabled=False),
                                            win("#11", "#32770", "Error")]}
                for i in range(4)]
        self.assertIn("modal_deadlock", {e["kind"] for e in
                                         ui_verifier.analyze_timeline(dead)["events"]})

        flash = [{"t": i * 0.25, "windows": [win("#20", "Splash", "Splash", visible=bool(i % 2))]}
                 for i in range(5)]
        self.assertIn("flashing", {e["kind"] for e in
                                   ui_verifier.analyze_timeline(flash)["events"]})

        # Owned dialog enumerated *after* its owner is hidden behind it.
        z = [{"t": 0.0, "windows": [win("#30", "Main", "App"),
                                     win("#31", "#32770", "About", owner="#30")]}]
        zev = [e for e in ui_verifier.analyze_timeline(z)["events"]
               if e["kind"] == "z_order_inversion"]
        self.assertEqual(len(zev), 1)
        self.assertIn("#30", zev[0]["detail"])

        # Dialog above its owner -> healthy trace.
        clean = [{"t": i * 0.25, "windows": [win("#41", "#32770", "About", owner="#40"),
                                              win("#40", "Main", "App")]}
                 for i in range(3)]
        rep = ui_verifier.analyze_timeline(clean)
        self.assertTrue(rep["ok"], rep["events"])
        self.assertEqual(rep["events"], [])
        self.assertEqual(rep["summary"], "no anomalies observed")
        self.assertEqual(ui_verifier.analyze_timeline([])["ok"], True)

        for kwargs in ({"duration": 0}, {"interval": 0}):
            with self.assertRaises(ValueError):
                ui_verifier.trace_window_events(pathlib.Path("missing.exe"), **kwargs)

    def test_21_shim_dpi_and_win7_spoof_are_opt_in(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim = ROOT / "bin" / "wincompat32.dll"
        if not (launcher.is_file() and shim.is_file()):
            self.skipTest("Run tools/build_all.ps1 first")

        flag_names = ("GENTOOL_SHIM_DPI", "GENTOOL_SHIM_METRICS", "GENTOOL_SHIM_SPOOF_WIN7")
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            exe = build_version_probe_exe(td_p / "VersionProbe.exe")
            out_file = td_p / "spoof_out.bin"

            def run(extras):
                env = os.environ.copy()
                for name in flag_names:
                    env.pop(name, None)
                env.update(extras)
                if out_file.exists():
                    out_file.unlink()
                proc = subprocess.run(
                    [str(launcher), str(exe)], env=env, capture_output=True, text=True, timeout=60
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(out_file.is_file())
                return struct.unpack("<8I", out_file.read_bytes())

            # Default: the new hooks stay off, so nothing about the host is spoofed.
            baseline = run({})
            self.assertNotEqual(baseline[0], 0x17710601)
            self.assertNotEqual(tuple(baseline[5:8]), (6, 1, 7601))

            win7 = run({"GENTOOL_SHIM_SPOOF_WIN7": "1"})
            self.assertEqual(win7[0], 0x17710601)  # GetVersion -> 6.1.7601
            self.assertEqual(win7[4], 1)
            self.assertEqual(tuple(win7[5:8]), (6, 1, 7601))  # GetVersionExA fields

            metrics = run({"GENTOOL_SHIM_METRICS": "1"})
            self.assertEqual((metrics[2], metrics[3]), (1024, 768))

            dpi = run({"GENTOOL_SHIM_DPI": "1"})
            self.assertEqual(dpi[1], 1)  # SetProcessDPIAware hook returns TRUE

            # Explicit "0" keeps a hook disabled.
            disabled = run({"GENTOOL_SHIM_SPOOF_WIN7": "0", "GENTOOL_SHIM_METRICS": "0"})
            self.assertNotEqual(disabled[0], 0x17710601)
            self.assertEqual(disabled[2], baseline[2])

    def test_23_shim_hkcu_registry_redirect(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim = ROOT / "bin" / "wincompat32.dll"
        if not (launcher.is_file() and shim.is_file()):
            self.skipTest("Run tools/build_all.ps1 first")
        try:
            import winreg
        except ImportError:
            self.skipTest("winreg is unavailable")

        key_name = r"Software\GentoolShimProbe"

        def cleanup():
            for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    handle = winreg.OpenKey(root, key_name, 0, winreg.KEY_ALL_ACCESS)
                except OSError:
                    continue
                try:
                    winreg.DeleteValue(handle, "Flag")
                except OSError:
                    pass
                winreg.CloseKey(handle)
                try:
                    winreg.DeleteKey(root, key_name)
                except OSError:
                    pass

        def hkcu_value():
            try:
                handle = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name)
            except OSError:
                return None
            try:
                return winreg.QueryValueEx(handle, "Flag")[0]
            finally:
                winreg.CloseKey(handle)

        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            exe = build_registry_probe_exe(td_p / "RegProbe.exe")
            out = td_p / "reg_out.bin"

            def run(enabled: bool):
                cleanup()
                if out.exists():
                    out.unlink()
                env = os.environ.copy()
                env.pop("GENTOOL_SHIM_HKCU", None)
                if enabled:
                    env["GENTOOL_SHIM_HKCU"] = "1"
                try:
                    proc = subprocess.run(
                        [str(launcher), str(exe)],
                        capture_output=True, timeout=30, env=env,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
                    self.assertTrue(out.is_file(), "registry probe produced no output")
                    vals = struct.unpack("<3I", out.read_bytes())
                    return vals, hkcu_value()
                finally:
                    cleanup()

            off_vals, off_hkcu = run(False)
            on_vals, on_hkcu = run(True)

            self.assertIsNone(off_hkcu, "shim must not redirect without GENTOOL_SHIM_HKCU")
            self.assertEqual(on_vals[0], 0)  # HKLM\Software\... create succeeded via HKCU
            self.assertEqual(on_vals[1] != 0, True)
            self.assertEqual(on_vals[2], 0)  # RegSetValueExA succeeded
            self.assertEqual(on_hkcu, 0x1234)
            self.assertIn(off_vals[0], (0, 5, 0xFFFFFFFF))  # host may deny HKLM writes

    def test_26_cave_builder_and_dialog_patch(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            dlg = _build_synthetic_pe32_with_dialog(td_p / "dlg.exe")
            before = list(cave_builder.iter_dialog_templates(dlg))
            self.assertEqual(len(before), 1)
            self.assertTrue(before[0]["is_popup"])

            out_dlg = td_p / "dlg_child.exe"
            res = cave_builder.patch_dialog_style(dlg, out_path=out_dlg)
            self.assertEqual(res["count"], 1)
            after = list(cave_builder.iter_dialog_templates(out_dlg))[0]
            self.assertFalse(after["is_popup"])
            self.assertTrue(after["is_child"])
            self.assertEqual(before[0]["setfont"], after["setfont"])
            expected = (before[0]["style"] & ~cave_builder.WS_POPUP) | cave_builder.WS_CHILD
            self.assertEqual(after["style"], expected)
            raw = out_dlg.read_bytes()
            self.assertEqual(pe_patcher.compute_pe_checksum(raw), res["checksum"])

            dll = _build_synthetic_pe32_with_reloc(td_p / "cave.dll")
            caves = cave_builder.find_code_caves(dll, min_size=16)
            self.assertTrue(caves)
            stub = cave_builder.build_pic_stub("eax")
            injected = td_p / "injected.dll"
            info = cave_builder.inject_code_cave(dll, stub, out_path=injected)
            raw = injected.read_bytes()
            off = int(info["file_offset"], 16)
            self.assertEqual(raw[off : off + len(stub)], stub)
            self.assertEqual(pe_patcher.compute_pe_checksum(raw), info["checksum"])

    def test_27_container_detection_and_zip_sfx(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            payload = td_p / "payload.zip"
            with zipfile.ZipFile(payload, "w") as zf:
                zf.writestr("folder/hello.txt", "hello")
                zf.writestr("../escape.txt", "nope")

            sfx = td_p / "setup.exe"
            sfx.write_bytes(b"MZ" + b"\x00" * 128 + payload.read_bytes())
            info = unpackers.detect_container(sfx)
            self.assertEqual(info["kind"], "zip-sfx")
            self.assertEqual(info["offset"], 130)
            names = [e["name"] for e in unpackers.list_zip_sfx(sfx)]
            self.assertIn("folder/hello.txt", names)

            out = td_p / "out"
            res = unpackers.extract_pkzip_sfx(sfx, out)
            self.assertEqual(res["written"], 1)  # traversal entry skipped
            self.assertEqual((out / "folder" / "hello.txt").read_text(), "hello")
            self.assertFalse((td_p / "escape.txt").exists())

            msi = td_p / "x.msi"
            msi.write_bytes(unpackers.MSI_MAGIC + b"\x00" * 64)
            self.assertEqual(unpackers.detect_container(msi)["kind"], "msi")
            wise = td_p / "wise.exe"
            wise.write_bytes(b"MZ...Wise Installation..." + b"\x00" * 32)
            self.assertEqual(unpackers.detect_container(wise)["kind"], "wise-sfx")
            isc = td_p / "data1.hdr"
            isc.write_bytes(b"ISc(" + struct.pack("<I", 6) + b"\x00" * 32)
            self.assertEqual(unpackers.detect_container(isc)["kind"], "is6")

    def test_28_diff_pe_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            old = _build_synthetic_pe32_with_reloc(td_p / "old.dll")
            patched = bytearray(old.read_bytes())
            patched[0x100] ^= 0x01
            pe_patcher.update_pe_checksum(patched)
            new = td_p / "new.dll"
            new.write_bytes(bytes(patched))

            spec = td_p / "spec.json"
            info = diff_pe.write_patch_spec(old, new, spec, rel_name="sample.dll")
            self.assertGreaterEqual(info["regions"], 1)
            work = td_p / "work"
            work.mkdir()
            shutil.copy2(old, work / "sample.dll")
            pe_patcher.apply_patch_spec(work, spec, backup=False)
            self.assertEqual(hashlib.sha256((work / "sample.dll").read_bytes()).hexdigest(),
                             hashlib.sha256(new.read_bytes()).hexdigest())

            wrong = td_p / "wrong-size.dll"
            wrong.write_bytes(b"x")
            with self.assertRaises(ValueError):
                diff_pe.diff_files(old, wrong)

    def test_29_split_gtpak_installer(self):
        setup_cs = ROOT / "src" / "packager_stubs" / "GenericSetupStub.cs"
        if not packager.CSC_X64.is_file():
            self.skipTest("x64 .NET csc.exe unavailable")
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            src = td_p / "src"
            src.mkdir()
            data = os.urandom(2 * 1024 * 1024 + 7)  # incompressible so the payload spans volumes
            (src / "big.bin").write_bytes(data)
            (src / "app.exe").write_bytes(b"MZ")
            cfg = td_p / "setup.json"
            cfg.write_text(json.dumps({
                "app_name": "SplitTest",
                "version": "1.0.0",
                "source_dir": "src",
                "main_exe": "app.exe",
                "default_dir": str(td_p / "installed"),
            }), encoding="utf-8")

            out = td_p / "Setup.exe"
            info = packager.build_installer(cfg, out, setup_cs, split_size=512 * 1024)
            self.assertIn("volumes", info)
            self.assertGreaterEqual(len(info["volumes"]), 2)
            self.assertTrue(all(pathlib.Path(v).is_file() for v in info["volumes"]))

            target = td_p / "installed"
            rc = subprocess.call([str(out), "/S", "/NOSHORTCUTS", f"--target={target}"])
            self.assertEqual(rc, 0)
            got = (target / "big.bin").read_bytes()
            self.assertEqual(hashlib.sha256(got).hexdigest(), hashlib.sha256(data).hexdigest())

    def test_25_shim_toggle_flags_env_and_ini(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim = ROOT / "bin" / "wincompat32.dll"
        if not (launcher.is_file() and shim.is_file()):
            self.skipTest("Run tools/build_all.ps1 first")

        managed = ("GENTOOL_SHIM_FLAGS", "GENTOOL_SHIM_SPOOF_WIN7", "GENTOOL_SHIM_METRICS",
                   "GENTOOL_SHIM_DPI", "GENTOOL_SHIM_HKCU")
        saved = {name: os.environ.get(name) for name in managed}

        def restore_env():
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            probe = build_version_probe_exe(td_p / "Probe.exe")
            out = td_p / "spoof_out.bin"
            app = build_broken_win7_test_exe(td_p / "App.exe")
            ini = td_p / "wincompat.ini"

            def run_probe(flags):
                for name in managed:
                    os.environ.pop(name, None)
                if flags is not None:
                    os.environ["GENTOOL_SHIM_FLAGS"] = flags
                if out.exists():
                    out.unlink()
                proc = subprocess.run(
                    [str(launcher), str(probe)], env=os.environ.copy(),
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(out.is_file(), "version probe produced no output")
                return struct.unpack("<8I", out.read_bytes())

            def run_ui(flags):
                for name in managed:
                    os.environ.pop(name, None)
                if flags is not None:
                    os.environ["GENTOOL_SHIM_FLAGS"] = flags
                return ui_verifier.verify_live_launch(
                    app, wait_seconds=1.5, launcher_exe=launcher,
                )

            try:
                ini.unlink(missing_ok=True)
                baseline = run_probe("")
                self.assertNotEqual(baseline[0], 0x17710601)
                # A 1024x768 CI runner already sits at the clamp target, so "baseline
                # differs from 1024x768" is not a portable assertion. The clamp itself
                # is asserted positively below.

                # GENTOOL_SHIM_FLAGS accepts comma-separated Name=1 pairs.
                spoofed = run_probe("SpoofWin7=1")
                self.assertEqual(spoofed[0], 0x17710601)
                metrics = run_probe("ScreenMetrics=1")
                self.assertEqual((metrics[2], metrics[3]), (1024, 768))
                spaced = run_probe("SpoofWin7 = 1 ; trailing comment")
                self.assertEqual(spaced[0], 0x17710601)

                # wincompat.ini beside the host EXE is parsed as well.
                ini.write_text("[shim]\n; comment\nSpoofWin7=1\nScreenMetrics=1\n", encoding="ascii")
                from_ini = run_probe(None)
                self.assertEqual(from_ini[0], 0x17710601)
                self.assertEqual((from_ini[2], from_ini[3]), (1024, 768))

                # Individual legacy env vars still override the INI.
                os.environ["GENTOOL_SHIM_SPOOF_WIN7"] = "0"
                if out.exists():
                    out.unlink()
                proc = subprocess.run(
                    [str(launcher), str(probe)], env=os.environ.copy(),
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotEqual(struct.unpack("<8I", out.read_bytes())[0], 0x17710601)
                os.environ.pop("GENTOOL_SHIM_SPOOF_WIN7", None)

                # Core hooks default on, can all be disabled via the env string...
                default_ui = run_ui(None)
                self.assertEqual(default_ui["anomalies"], [])
                disabled = run_ui("FixEnableWindow=0,FixOffscreenCoords=0,FixHiddenOwner=0")
                joined = "\n".join(disabled["anomalies"])
                self.assertIn("WS_DISABLED", joined)
                self.assertIn("parked offscreen", joined)

                # ...or disabled selectively from wincompat.ini.
                ini.write_text(
                    "FixEnableWindow=0\nFixOffscreenCoords=1\nFixHiddenOwner=1\n",
                    encoding="ascii",
                )
                selective = run_ui(None)
                joined = "\n".join(selective["anomalies"])
                self.assertIn("WS_DISABLED", joined)
                self.assertNotIn("parked offscreen", joined)

                # The popup/modeless guards are inert on ordinary windows.
                ini.unlink(missing_ok=True)
                for extra in ("FixPopupZOrder=1", "FixModelessEsc=1"):
                    self.assertEqual(run_ui(extra)["anomalies"], [])
            finally:
                ini.unlink(missing_ok=True)
                restore_env()

    def test_24_portable_zip_is_reproducible(self):
        script = ROOT / "tools" / "build_portable_zip.py"
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            archives = [td_p / "a.zip", td_p / "b.zip"]
            for out in archives:
                proc = subprocess.run(
                    [sys.executable, "-B", str(script), "--out", str(out)],
                    capture_output=True, text=True, timeout=120,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(out.is_file())

            digests = {hashlib.sha256(p.read_bytes()).hexdigest() for p in archives}
            self.assertEqual(len(digests), 1, "portable archive is not reproducible")

            with zipfile.ZipFile(archives[0]) as zf:
                names = zf.namelist()
            self.assertIn("src/gentool_cli.py", names)
            self.assertIn("docs/ARCHITECTURE.md", names)
            self.assertIn("pyproject.toml", names)
            self.assertFalse(any("__pycache__" in n or n.endswith(".pyc") for n in names))
            self.assertFalse(any(n.startswith("dist/") for n in names))

    def test_22_gui_cancel_terminates_worker(self):
        gui_exe = ROOT / "bin" / "gentool-gui.exe"
        if not gui_exe.is_file():
            self.skipTest("gentool-gui.exe not built")
        env = os.environ.copy()
        env["GENTOOL_CANCEL_SELFTEST"] = "1"
        # The GUI exits 0 only when the worker was actually cancelled (non-zero
        # exit) and the Cancel path re-enabled the UI via WM_APP_DONE.
        proc = subprocess.run([str(gui_exe)], env=env, timeout=60)
        self.assertEqual(proc.returncode, 0)

    def test_30_recipe_hub_validates_matches_and_applies(self):
        app_bytes = b"MZ" + b"recipe-hub-target".ljust(256, b"\x00")
        digest = hashlib.sha256(app_bytes).hexdigest()
        recipe = {
            "schema": 1,
            "id": "test-app-shim",
            "name": "Test app shim recipe",
            "description": "Synthetic recipe for the hub test.",
            "product": "TestApp",
            "targets": [{"file": "app.exe", "sha256": digest, "machine": "x86"}],
            "remediation": {
                "shim": {"FixEnableWindow": True, "SpoofWin7": False},
            },
            "references": ["https://example.com/notes"],
        }

        report = recipes.validate_recipe(recipe)
        self.assertTrue(report["ok"], report["errors"])

        # The validator is the hub's security boundary: no absolute paths, no
        # traversal, no embedded binaries, no unknown shim flags.
        self.assertFalse(
            recipes.validate_recipe({
                **recipe, "targets": [{"file": "C:\\LegacyApp\\app.exe", "sha256": digest}],
            })["ok"]
        )
        self.assertFalse(
            recipes.validate_recipe({
                **recipe, "targets": [{"file": "..\\..\\evil.exe", "sha256": digest}],
            })["ok"]
        )
        self.assertFalse(
            recipes.validate_recipe({**recipe, "payload": "TVqQAAMAAAAEAAAA//8AALg="})["ok"]
        )
        self.assertFalse(
            recipes.validate_recipe({
                **recipe, "remediation": {"shim": {"NotAFlag": True}},
            })["ok"]
        )
        self.assertFalse(
            recipes.validate_recipe({"schema": 1, "id": "x", "name": "", "targets": [], "remediation": {}})["ok"]
        )

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            hub = root / "profiles"
            app_dir = root / "app"
            hub.mkdir()
            app_dir.mkdir()
            exe = app_dir / "app.exe"
            exe.write_bytes(app_bytes)

            good = hub / "test-app-shim.json"
            good.write_text(json.dumps(recipe), encoding="utf-8")
            (hub / "broken.json").write_text(
                json.dumps({**recipe, "id": "Broken ID", "targets": []}), encoding="utf-8"
            )
            # schema.json is format documentation, never treated as a recipe.
            (hub / "schema.json").write_text(json.dumps({"$schema": "http://json-schema.org/draft-07/schema#"}), encoding="utf-8")

            hub_report = recipes.scan_hub(hub)
            self.assertEqual(hub_report["counts"], {"recipes": 2, "valid": 1, "invalid": 1})
            self.assertFalse(hub_report["ok"])

            verdict = recipes.match_recipe(recipes.load_recipe(good), exe)
            self.assertTrue(verdict["matched"])
            self.assertEqual(verdict["target_file"], "app.exe")

            # Dry run plans the config without touching disk.
            ini_path = app_dir / "wincompat.ini"
            planned = recipes.apply_recipe(good, app_dir, dry_run=True)
            self.assertTrue(planned["verified"])
            self.assertFalse(ini_path.exists())

            applied = recipes.apply_recipe(good, app_dir)
            self.assertTrue(applied["ok"])
            written = ini_path.read_text(encoding="utf-8")
            self.assertIn("[shim]", written)
            self.assertIn("FixEnableWindow=1", written)
            self.assertIn("SpoofWin7=0", written)

            # A different build must not inherit the recipe.
            other = app_dir / "other.exe"
            other.write_bytes(b"MZ" + b"different-build".ljust(256, b"\x00"))
            with self.assertRaises(ValueError):
                recipes.apply_recipe(good, app_dir, exe=other)
            forced = recipes.apply_recipe(good, app_dir, exe=other, force=True)
            self.assertFalse(forced["verified"])

    def test_31_sxs_manifest_reg_free_com(self):
        clsid = "{11111111-2222-3333-4444-555555555555}"
        libid = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
        files = [
            {
                "name": "widget.ocx",
                "hash": hashlib.sha1(b"ocx-bytes").hexdigest(),
                "classes": [
                    {
                        "clsid": clsid.lower(),
                        "progid": "Widget.Control.1",
                        "description": "Widget & Co \"control\"",
                        "threading_model": "Apartment",
                        "typelib": {"guid": libid, "version": "1.0"},
                    }
                ],
            },
            {"name": "plain.dll"},
        ]

        xml = sxs.build_sxs_manifest("legacy app.exe", files)
        self.assertEqual(sxs.validate_sxs_manifest(xml), [])
        self.assertIn("Gentool.SxS.legacyapp", xml)

        import xml.etree.ElementTree as ET

        root = ET.fromstring(xml)
        ns = {"s": sxs.SXS_NS}
        identity = root.find("s:assemblyIdentity", ns)
        self.assertEqual(identity.get("type"), "win32")
        self.assertEqual(identity.get("version"), "1.0.0.0")
        file_nodes = root.findall("s:file", ns)
        self.assertEqual([f.get("name") for f in file_nodes], ["widget.ocx", "plain.dll"])
        com_class = file_nodes[0].find("s:comClass", ns)
        self.assertEqual(com_class.get("clsid"), clsid)
        self.assertEqual(com_class.get("threadingModel"), "Apartment")
        self.assertEqual(com_class.find("s:typelib", ns).get("tlbid"), libid)

        # Broken manifests are reported, not silently written.
        self.assertIn(
            "comClass/@clsid is not a canonical GUID",
            "\n".join(
                sxs.validate_sxs_manifest(
                    xml.replace(clsid, "{not-a-guid}")
                )
            ),
        )

        with tempfile.TemporaryDirectory() as td:
            root_dir = pathlib.Path(td)
            app = build_version_probe_exe(root_dir / "Legacy.exe")
            server = root_dir / "Widget.ocx"
            server.write_bytes(build_version_probe_exe(root_dir / "tmp.exe").read_bytes())

            info = sxs.inspect_com_server(server)
            self.assertEqual(info["machine"], "x86")
            self.assertEqual(info["sha1"], hashlib.sha1(server.read_bytes()).hexdigest())
            self.assertFalse(info["dll_get_class_object"])

            out = root_dir / "Legacy.exe.manifest"
            res = sxs.write_sxs_manifest(
                app,
                [server],
                classes={server.name: [{"clsid": clsid}]},
            )
            self.assertTrue(res["written"])
            self.assertEqual(res["com_classes"], 1)
            written = out.read_text(encoding="utf-8")
            self.assertEqual(sxs.validate_sxs_manifest(written), [])
            self.assertIn("Widget.ocx", written)
            self.assertIn(hashlib.sha1(server.read_bytes()).hexdigest(), written)

            # Existing manifests are protected unless forced.
            with self.assertRaises(FileExistsError):
                sxs.write_sxs_manifest(app, [server], classes={server.name: [{"clsid": clsid}]})
            forced = sxs.write_sxs_manifest(
                app, [server], classes={server.name: [{"clsid": clsid}]}, force=True, dry_run=True
            )
            self.assertFalse(forced["written"])

            with self.assertRaises(ValueError):
                sxs.write_sxs_manifest(app, [], classes={})

        # GUIDs arrive as Windows mixed-endian bytes; decode them exactly.
        raw = struct.pack("<IHH", 0x11111111, 0x2222, 0x3333) + bytes(
            [0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55]
        )
        self.assertEqual(sxs.guid_from_le_bytes(raw), clsid)
        with self.assertRaises(ValueError):
            sxs.normalize_guid("nope")

    def test_32_minidump_triage_resolves_faults(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) NULL read inside a known module -> module + offset, null-deref hint.
            dump_path = build_minidump(root / "null.dmp")
            report = dmp.triage_dump(dump_path)
            self.assertEqual(report["system"]["architecture"], "x86")
            self.assertEqual(report["system"]["os_version"], "10.0.19045")
            self.assertEqual(report["misc"]["process_id"], 4242)
            self.assertEqual([m["name"] for m in report["modules"]], ["LegacyApp.exe"])

            fault = report["fault"]
            self.assertEqual(fault["exception"], "access violation")
            self.assertEqual(fault["module"], "LegacyApp.exe")
            self.assertEqual(fault["module_offset"], 0x1234)
            self.assertEqual(fault["module_offset_hex"], "0x1234")
            self.assertEqual(fault["thread_id"], 77)
            self.assertTrue(fault["code_bytes"])
            self.assertEqual(len(bytes.fromhex(fault["code_bytes"])), 16)
            joined = "\n".join(report["suggestions"])
            self.assertIn("near-NULL pointer dereference", joined)

            # 2) DEP/NX execute fault carries its own remediation advice.
            dep = dmp.triage_dump(
                build_minidump(
                    root / "dep.dmp",
                    parameters=(8, 0x00000010, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                )
            )
            self.assertIn("DEP/NX", "\n".join(dep["suggestions"]))

            # 3) A fault outside every module is reported as unmapped, not guessed.
            unmapped = dmp.triage_dump(
                build_minidump(root / "unmapped.dmp", exception_address=0x7FFF0000)
            )
            self.assertIsNone(unmapped["fault"]["module"])
            self.assertIn("not inside any dump module", "\n".join(unmapped["suggestions"]))

            # 4) Unhandled C++ exceptions are named and point at runtime audits.
            cxx = dmp.triage_dump(
                build_minidump(root / "cxx.dmp", exception_code=0xE06D7363)
            )
            self.assertEqual(cxx["fault"]["exception"], "C++ exception")
            self.assertIn("audit-deps", "\n".join(cxx["suggestions"]))

            # 5) Truncated / foreign files fail loudly instead of half-reporting.
            bad = root / "bad.dmp"
            bad.write_bytes(b"NOTADUMP" * 8)
            with self.assertRaises(dmp.MinidumpError):
                dmp.triage_dump(bad)

    @unittest.skipUnless(IS_WINDOWS, "needs the .NET Framework x64 csc.exe")
    def test_33_packager_signs_stub_before_overlay(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            src = td_p / "src"
            src.mkdir()
            (src / "app.exe").write_bytes(b"MZ" + b"\x00" * 64)
            (src / "data.txt").write_text("payload", encoding="ascii")

            # A stand-in for signtool: records what it was asked to sign, then marks
            # the file so the test can prove the overlay was appended afterwards.
            log_path = td_p / "sign.log"
            fake = td_p / "fake_signtool.py"
            fake.write_text(
                "import hashlib, json, pathlib, sys\n"
                "log = pathlib.Path(sys.argv[0] and r'" + str(log_path) + "')\n"
                "target = pathlib.Path(sys.argv[-1])\n"
                "mode = 'verify' if 'verify' in sys.argv[1:3] else 'sign'\n"
                "entry = {'mode': mode, 'argv': sys.argv[1:],\n"
                "         'size': target.stat().st_size,\n"
                "         'sha256': hashlib.sha256(target.read_bytes()).hexdigest()}\n"
                "if mode == 'sign':\n"
                "    with target.open('ab') as fh:\n"
                "        fh.write(b'\\nGENTOOL_FAKE_SIGNATURE\\n')\n"
                "with log.open('a', encoding='utf-8') as fh:\n"
                "    fh.write(json.dumps(entry) + '\\n')\n",
                encoding="utf-8",
            )

            cfg = td_p / "setup.json"
            cfg.write_text(
                json.dumps(
                    {
                        "app_name": "SignTest",
                        "version": "1.0.0",
                        "source_dir": "src",
                        "main_exe": "app.exe",
                        "default_dir": str(td_p / "installed"),
                        "signing": {
                            "enabled": True,
                            "command": [sys.executable, str(fake)],
                            "cert": "cert.pfx",
                            "password": "s3cret",
                            "timestamp_url": "http://ts.example/",
                            "additional_args": ["/d", "Gentool test"],
                        },
                    }
                ),
                encoding="utf-8",
            )

            setup_cs = ROOT / "src" / "packager_stubs" / "GenericSetupStub.cs"
            out = td_p / "Setup.exe"
            info = packager.build_installer(cfg, out, setup_cs)

            signed = info["signing"]
            self.assertTrue(signed["signed"])
            self.assertIn("***", signed["command"])
            self.assertNotIn("s3cret", " ".join(signed["command"]))

            # Verification is on by default now, so the fake is called twice:
            # sign first, then verify. The log appends one line per invocation.
            entries = [json.loads(line) for line in
                       log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(entries[0]["mode"], "sign", "the first call must be sign")
            self.assertEqual([e["mode"] for e in entries], ["sign", "verify"],
                             "signing must be followed by verification")
            entry = entries[0]
            argv = entry["argv"]
            self.assertEqual(argv[0], "sign")
            self.assertIn("/fd", argv)
            self.assertIn("cert.pfx", argv)
            self.assertIn("http://ts.example/", argv)
            self.assertIn("/tr", argv)
            self.assertIn("Gentool test", argv)

            # The signature happened on the bare stub: the overlay is appended after.
            final = out.read_bytes()
            self.assertNotEqual(entry["sha256"], hashlib.sha256(final).hexdigest())
            marker = final.index(b"GENTOOL_FAKE_SIGNATURE")
            self.assertLess(marker, final.index(b"PK\x03\x04"))

            # Disabled signing must not touch the artifact at all.
            disabled = td_p / "disabled.json"
            data = json.loads(cfg.read_text(encoding="utf-8"))
            data["signing"] = {"enabled": False}
            disabled.write_text(json.dumps(data), encoding="utf-8")
            log_path.unlink()
            info2 = packager.build_installer(disabled, td_p / "Unsigned.exe", setup_cs)
            self.assertFalse(info2["signing"]["signed"])
            self.assertNotIn(b"GENTOOL_FAKE_SIGNATURE", (td_p / "Unsigned.exe").read_bytes())
            self.assertFalse(log_path.exists())

            # A failing signer aborts the build instead of shipping an unsigned EXE.
            fail = td_p / "fail_signtool.py"
            fail.write_text("import sys; sys.exit(3)\n", encoding="utf-8")
            data["signing"] = {"command": [sys.executable, str(fail)]}
            failing = td_p / "failing.json"
            failing.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                packager.build_installer(failing, td_p / "Never.exe", setup_cs)
            self.assertFalse((td_p / "Never.exe").exists())


    def test_34_sxs_discovers_dotnet_guid_metadata(self):
        """Verify GUIDs stored in .NET metadata surface as canonical CLSIDs.

        csc keeps the ``[Guid("...")]`` literals in the ``#GUID`` metadata heap. This
        test pins both halves of the contract: the field is populated from a .NET build,
        and every candidate is a canonical ``{8-4-4-4-12}`` uppercase GUID, so callers can
        compare it to ``normalize_guid()`` output without re-formatting. ``discover=True``
        adds the opt-in UTF-16LE scan and must not lose the ASCII matches.
        """
        csc = packager.CSC_X64
        if not csc.is_file():
            self.skipTest("64-bit csc.exe not available")

        iface = "77777777-1111-2222-3333-444444444444"
        class_a = "66666666-7777-8888-9999-AAAAAAAAAAAA"
        class_b = "11111111-2222-3333-4444-555555555555"
        expected = {sxs.normalize_guid(class_a), sxs.normalize_guid(class_b)}

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            source = root / "ComServer.cs"
            source.write_text(
                "using System;\n"
                "using System.Runtime.InteropServices;\n"
                "\n"
                "[assembly: ComVisible(true)]\n"
                "\n"
                "[ComVisible(true)]\n"
                "[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]\n"
                f'[Guid("{iface}")]\n'
                "public interface IWidget { int Ping(); }\n"
                "\n"
                "[ComVisible(true)]\n"
                f'[Guid("{class_a}")]\n'
                "[ClassInterface(ClassInterfaceType.None)]\n"
                "public class Widget : IWidget { public int Ping() { return 42; } }\n"
                "\n"
                "[ComVisible(true)]\n"
                f'[Guid("{class_b}")]\n'
                "[ClassInterface(ClassInterfaceType.None)]\n"
                "public class Gizmo { public string Name { get { return \"Gizmo\"; } } }\n",
                encoding="utf-8",
            )
            built = root / "Widget.dll"
            proc = subprocess.run(
                [str(csc), "/nologo", "/target:library", "/platform:x86",
                 f"/out:{built}", str(source)],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            info = sxs.inspect_com_server(built)
            self.assertEqual(info["machine"], "x86")
            self.assertFalse(info["dll_get_class_object"])
            found = set(info["candidate_clsids"])
            self.assertTrue(expected.issubset(found), f"missing {expected - found}")
            for guid in found:
                self.assertEqual(sxs.normalize_guid(guid), guid)

            # The opt-in wide scan must not lose the ANSI matches it already had.
            wide = sxs.inspect_com_server(built, discover=True)
            self.assertTrue(wide["discover"])
            self.assertTrue(expected.issubset(set(wide["candidate_clsids"])))

    def test_35_shim_telemetry_jsonl(self):
        launcher = ROOT / "bin" / "WinCompatLaunch32.exe"
        shim = ROOT / "bin" / "wincompat32.dll"
        # test_05 rebuilds the shim; rewriting it here would fail while a previous
        # live test still has it mapped, so just require the built artifact.
        if not (launcher.is_file() and shim.is_file()):
            self.skipTest("Run tools/build_all.ps1 first to compile launcher & shim")

        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            exe = build_version_probe_exe(td_p / "VersionProbe.exe")
            default_log = td_p / "wincompat32.jsonl"

            def run(extras):
                env = os.environ.copy()
                for name in ("GENTOOL_SHIM_TELEMETRY", "GENTOOL_SHIM_LOG", "GENTOOL_SHIM_FLAGS"):
                    env.pop(name, None)
                env.update(extras)
                proc = subprocess.run(
                    [str(launcher), str(exe)], env=env, capture_output=True, text=True, timeout=60
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

            # Off by default: no log is created next to the host executable.
            run({})
            self.assertFalse(default_log.exists())

            # Enabling the flag defaults the log beside the host EXE.
            run({"GENTOOL_SHIM_TELEMETRY": "1"})
            self.assertTrue(default_log.is_file(), "telemetry did not create the default log")

            summary = shim_telemetry.summarize(default_log)
            self.assertTrue(summary["enabled"])
            self.assertEqual(summary["skipped"], 0)
            self.assertIn("attach", summary["events"])
            self.assertEqual(summary["unknown_events"], [])
            self.assertTrue(summary["pids"])
            records = shim_telemetry.read_jsonl(default_log)["records"]
            self.assertTrue(all(record["pid"] in summary["pids"] for record in records))

            # GENTOOL_SHIM_LOG overrides the location.
            explicit = td_p / "custom-telemetry.jsonl"
            default_log.unlink()
            run({"GENTOOL_SHIM_TELEMETRY": "1", "GENTOOL_SHIM_LOG": str(explicit)})
            self.assertTrue(explicit.is_file())
            self.assertFalse(default_log.exists())

            # A truncated/corrupt tail is counted, never raised.
            with explicit.open("a", encoding="utf-8") as fh:
                fh.write('{"t":1,"p":2,"e":"trunc')
            damaged = shim_telemetry.summarize(explicit)
            self.assertEqual(damaged["skipped"], 1)
            self.assertGreaterEqual(damaged["records"], 1)
