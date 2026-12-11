"""Unified CLI entry point for gentool."""

import argparse
import json
import pathlib
import sys

# Ensure src/ is importable when executed directly as python src/gentool_cli.py
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from gentool import __version__
from gentool._win32 import IS_WINDOWS, PORTABLE_COMMANDS, WINDOWS_ONLY_COMMANDS
from gentool.config import ConfigError
from gentool.cave_builder import (
    build_pic_stub,
    find_code_caves,
    inject_code_cave,
    iter_dialog_templates,
    patch_dialog_style,
)
from gentool.dep_resolver import audit_dependencies
from gentool.diff_pe import write_patch_spec
from gentool.dmp import triage_dump
from gentool.ini_sanitizer import sanitize_ini_file
from gentool.manifest import EXECUTION_LEVELS, synthesize_manifest
from gentool.is6_cab import extract_is6_cab, parse_is6_header
from gentool.packager import build_installer, build_patcher
from gentool.pe_patcher import apply_patch_spec, restore_backup
from gentool.profile_runner import apply_profile
from gentool.recipes import apply_recipe, load_recipe, match_recipe, scan_hub
from gentool.report import diff_reports, scan_to_html
from gentool.scanner import (
    baseline_fingerprints,
    count_findings,
    inspect_pe_metadata,
    scan_directory,
    scan_to_markdown,
    scan_to_sarif,
)
from gentool.shim_builder import build_wincompat32_dll
from gentool.journal import Journal
from gentool.shim_config import render_shim_ini, validate_shim_ini
from gentool.shim_telemetry import summarize as summarize_shim_log
from gentool.shortcut import create_shim_shortcut
from gentool.sxs import write_sxs_manifest
from gentool.ui_verifier import trace_window_events, verify_live_launch
from gentool.unpackers import (
    extract_pkzip_sfx,
    detect_container,
    list_is_cab,
    list_msi_tables,
    list_zip_sfx,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="gentool",
        description="Universal Legacy Win32 Compatibility, Diagnostics & Packaging Toolkit",
    )
    parser.add_argument("--version", action="version", version=f"gentool {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan a legacy app directory for Win10/11 risks")
    p_scan.add_argument("target", type=pathlib.Path, help="Legacy application directory to scan")
    p_scan.add_argument("--threshold", type=int, default=3200, help="Absolute coordinate at or beyond which a window is treated as off-screen")
    p_scan.add_argument(
        "--format",
        choices=("text", "json", "sarif", "md", "html"),
        default=None,
        help="Output format (sarif emits SARIF v2.1.0 for GitHub Code Scanning)",
    )
    p_scan.add_argument("--json", action="store_true", help="Alias for --format json")
    p_scan.add_argument(
        "--baseline",
        type=pathlib.Path,
        help="Existing SARIF log; matching findings are marked unchanged (new ones only)",
    )
    p_scan.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 when the scan finds anything, including files it could not read",
    )

    p_diffscan = sub.add_parser(
        "scan-diff", help="Compare two scan JSON reports: fixed, remaining, added"
    )
    p_diffscan.add_argument("before", type=pathlib.Path, help="Earlier scan JSON, from 'scan --format json'")
    p_diffscan.add_argument("after", type=pathlib.Path, help="Later scan JSON to compare against")

    p_pe = sub.add_parser("inspect-pe", help="Inspect PE32/PE64 flags, ASLR, and imports")
    p_pe.add_argument("file", type=pathlib.Path, help="PE binary to inspect")
    p_pe.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_ini = sub.add_parser("sanitize-ini", help="Clamp offscreen coords & repair INI files")
    p_ini.add_argument("ini_file", type=pathlib.Path, help="INI file to repair")
    p_ini.add_argument("--threshold", type=int, default=3200, help="Absolute coordinate at or beyond which a value is clamped")
    p_ini.add_argument("--clamp-x", type=int, default=40, help="Value written for an off-screen horizontal coordinate")
    p_ini.add_argument("--clamp-y", type=int, default=80, help="Value written for an off-screen vertical coordinate")
    p_ini.add_argument("--replace", action="append", default=[], help="OLD=NEW path rewrite")
    p_ini.add_argument(
        "--section",
        action="append",
        default=[],
        metavar="NAME",
        help="Only clamp coordinates inside this section; repeatable",
    )
    p_ini.add_argument(
        "--key",
        action="append",
        default=[],
        metavar="NAME=x|y",
        help="Extra coordinate key to treat as horizontal (x) or vertical (y); repeatable",
    )
    p_ini.add_argument("--no-backup", action="store_true", help="Do not write a .bak_<timestamp> copy before modifying")
    p_ini.add_argument("--dry-run", action="store_true", help="Report what would change without writing")

    p_is6l = sub.add_parser("is6-list", help="List entries inside InstallShield 6 data1.hdr")
    p_is6l.add_argument("disk1_dir", type=pathlib.Path, help="InstallShield Disk1 folder containing data1.hdr")

    p_is6x = sub.add_parser("is6-extract", help="Extract & MD5-verify InstallShield 6 CABs")
    p_is6x.add_argument("disk1_dir", type=pathlib.Path, help="InstallShield Disk1 folder containing data1.hdr")
    p_is6x.add_argument("--out", type=pathlib.Path, required=True, help="Directory to extract into")
    p_is6x.add_argument("--backup", action="store_true", help="Back up files that would be overwritten")
    p_is6x.add_argument("--dry-run", action="store_true", help="Verify entries and show the plan")
    p_is6x.add_argument(
        "--apply",
        action="store_true",
        help="Actually extract (without this, the plan is printed and the exit code is 1)",
    )

    p_patch = sub.add_parser("patch-pe", help="Apply or restore a JSON PE patch spec")
    p_patch.add_argument("target_dir", type=pathlib.Path, help="Directory containing the files named in the spec")
    p_patch.add_argument("--spec", type=pathlib.Path, help="Patch spec JSON; generate one with 'diff-pe'")
    p_patch.add_argument("--dry-run", action="store_true", help="Show the plan and exit 0")
    p_patch.add_argument(
        "--apply",
        action="store_true",
        help="Actually write the patched bytes (without this, the plan is printed and the exit code is 1)",
    )
    p_patch.add_argument("--no-backup", action="store_true", help="Do not write a _gentool_backup_<timestamp> copy")
    p_patch.add_argument("--restore", action="store_true", help="Restore files from the most recent backup and exit")

    p_undo = sub.add_parser(
        "undo", help="Reverse recent file changes recorded in the journal"
    )
    p_undo.add_argument("--journal", type=pathlib.Path, default=None,
                        help="Journal file; defaults to the per-user location")
    p_undo.add_argument("--last", type=int, default=1,
                        help="How many recent changes to reverse")
    p_undo.add_argument("--all", action="store_true",
                        help="Reverse every change in the journal")
    p_undo.add_argument("--dry-run", action="store_true",
                        help="Report what would be restored without writing")
    p_undo.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_shimini = sub.add_parser(
        "shim-ini", help="Validate a wincompat.ini against the keys the shim understands"
    )
    p_shimini.add_argument("ini_file", type=pathlib.Path, help="wincompat.ini to validate")
    p_shimini.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    p_shimini.add_argument(
        "--render",
        action="store_true",
        help="Also print a commented wincompat.ini reflecting the effective flags",
    )

    p_shim = sub.add_parser("build-shim", help="Build native 32-bit wincompat32.dll IAT shim")
    p_shim.add_argument("--out", type=pathlib.Path, default=pathlib.Path("bin/wincompat32.dll"), help="Path of the wincompat32.dll to write")

    p_ui = sub.add_parser("verify-ui", help="Launch app and inspect Win32 windows/anomalies")
    p_ui.add_argument("exe", type=pathlib.Path, help="Executable to launch and inspect")
    p_ui.add_argument("--wait", type=float, default=3.5, help="Deadline in seconds for the window tree to settle")
    p_ui.add_argument("--launcher", type=pathlib.Path, help="Optional WinCompatLaunch32.exe path")
    p_ui.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_inst = sub.add_parser("build-installer", help="Build standalone x64 Setup.exe from config")
    p_inst.add_argument("--config", type=pathlib.Path, required=True, help="Setup config JSON, as in examples/sample_setup_config.json")
    p_inst.add_argument("--out", type=pathlib.Path, required=True, help="Path of the Setup .exe to write")
    p_inst.add_argument("--arch", choices=("x64", "x86"), default=None,
                        help="Stub architecture, overriding the config; ARM64 is unavailable for .NET Framework")

    p_pk = sub.add_parser("build-patcher", help="Build standalone x64 Patch.exe from config")
    p_pk.add_argument("--config", type=pathlib.Path, required=True, help="Patch config JSON, as in examples/sample_patch_config.json")
    p_pk.add_argument("--out", type=pathlib.Path, required=True, help="Path of the Patch .exe to write")
    p_pk.add_argument("--arch", choices=("x64", "x86"), default=None,
                      help="Stub architecture, overriding the config; ARM64 is unavailable for .NET Framework")

    p_prof = sub.add_parser("apply-profile", help="Run a declarative JSON compatibility profile")
    p_prof.add_argument("profile", type=pathlib.Path, help="Profile JSON describing the steps to run")
    p_prof.add_argument("target_dir", type=pathlib.Path, help="Application directory the profile operates on")
    p_prof.add_argument("--dry-run", action="store_true", help="Run every step in plan mode without writing")
    p_prof.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_trace = sub.add_parser("trace-ui", help="Poll the window tree over time; flag hung/flashing/Z-order anomalies")
    p_trace.add_argument("exe", type=pathlib.Path, help="Executable to launch and watch")
    p_trace.add_argument("--duration", type=float, default=5.0, help="How long to watch, in seconds")
    p_trace.add_argument("--interval", type=float, default=0.25, help="Seconds between window-tree snapshots")
    p_trace.add_argument("--launcher", type=pathlib.Path, help="Launcher executable to start the app through")
    p_trace.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_dep = sub.add_parser("audit-deps", help="Report missing legacy runtimes (VB6/MFC/OCX) for an app")
    p_dep.add_argument("target", type=pathlib.Path, help="EXE or app directory")
    p_dep.add_argument(
        "--offline",
        action="store_true",
        help="Omit install URLs and print the redistributable list to fetch elsewhere",
    )
    p_dep.add_argument("--extra-path", type=pathlib.Path, action="append", default=[],
                       help="Additional DLL search directory (repeatable)")
    p_dep.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_man = sub.add_parser("synthesize-manifest", help="Write an external <app>.exe.manifest without touching the EXE")
    p_man.add_argument("exe", type=pathlib.Path, help="Executable the manifest describes")
    p_man.add_argument("--out", type=pathlib.Path, help="Manifest path; defaults to <exe>.manifest")
    p_man.add_argument("--level", choices=EXECUTION_LEVELS, default="asInvoker", help="Requested execution level")
    p_man.add_argument("--dpi", choices=("none", "true", "per-monitor"), default="per-monitor", help="DPI awareness mode to declare")
    p_man.add_argument("--os", dest="os_list", default="7,8,8.1,10",
                       help="Comma-separated supportedOS entries from 7,8,8.1,10")
    p_man.add_argument("--ui-access", action="store_true", help="Request uiAccess; needs a signed binary in a trusted location")
    p_man.add_argument("--no-long-paths", action="store_true", help="Do not declare longPathAware")
    p_man.add_argument(
        "--active-code-page",
        action="store_true",
        help="Declare activeCodePage=UTF-8 (Windows 10 1903+); fixes mojibake, may break ANSI assumptions",
    )
    p_man.add_argument(
        "--gdi-scaling",
        action="store_true",
        help="Declare gdiScaling=true (Windows 10 1607+) to let GDI scale a non-DPI-aware app",
    )
    p_man.add_argument("--spoof-win7", action="store_true",
                       help="Advertise only Windows 7 (6.1.7601) so GetVersionEx sees 6.1")
    p_man.add_argument("--force", action="store_true", help="Overwrite an existing manifest")
    p_man.add_argument("--dry-run", action="store_true", help="Print the manifest without writing it")

    p_caves = sub.add_parser("find-caves", help="List executable zero/INT3 padding usable as code caves")
    p_caves.add_argument("file", type=pathlib.Path, help="PE binary to search")
    p_caves.add_argument("--min-size", type=int, default=16, help="Smallest usable cave, in bytes")
    p_caves.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_inject = sub.add_parser("inject-cave", help="Write a PIC stub or hex bytes into an existing code cave")
    p_inject.add_argument("file", type=pathlib.Path, help="PE binary to inject into")
    p_inject.add_argument("--hex", help="Machine-code bytes as hex (overrides --pic-stub)")
    p_inject.add_argument("--pic-stub", choices=("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi"),
                          default="eax", help="Emit call $+5; pop <reg>")
    p_inject.add_argument("--out", type=pathlib.Path, help="Path of the modified binary to write")
    p_inject.add_argument("--min-size", type=int, default=16, help="Smallest acceptable cave, in bytes")

    p_dlg = sub.add_parser("patch-dialog", help="Convert RT_DIALOG WS_POPUP templates to WS_CHILD")
    p_dlg.add_argument("file", type=pathlib.Path, help="PE binary whose dialog templates to patch")
    p_dlg.add_argument("--resource", help="Dialog resource name or numeric ID")
    p_dlg.add_argument("--out", type=pathlib.Path, help="Path of the modified binary to write")
    p_dlg.add_argument("--list", action="store_true", help="Only list dialog templates")

    p_diff = sub.add_parser("diff-pe", help="Generate a SHA-256-locked patch spec from two binaries")
    p_diff.add_argument("old", type=pathlib.Path, help="Binary before the change")
    p_diff.add_argument("new", type=pathlib.Path, help="Binary after the change")
    p_diff.add_argument("--out", type=pathlib.Path, required=True, help="Path of the patch spec JSON to write")
    p_diff.add_argument("--name", help="Relative target name recorded in the spec")

    p_detect = sub.add_parser("detect-archive", help="Identify IS5/IS6, ZIP-SFX, MSI or Wise containers")
    p_detect.add_argument("file", type=pathlib.Path, help="File to identify")

    p_sfx = sub.add_parser("extract-sfx", help="Extract a ZIP or PKZIP self-extracting payload")
    p_sfx.add_argument("file", type=pathlib.Path, help="Self-extracting archive to unpack")
    p_sfx.add_argument("--out", type=pathlib.Path, required=True, help="Directory to extract into")
    p_sfx.add_argument("--list", action="store_true", help="List the contents without extracting")

    p_msi = sub.add_parser("msi-list", help="List MSI tables and Property rows")
    p_msi.add_argument("file", type=pathlib.Path, help="MSI package to list")

    p_is5 = sub.add_parser("is5-list", help="List InstallShield 5/6 ISc( files (IS5 is experimental)")
    p_is5.add_argument("disk1_dir", type=pathlib.Path, help="InstallShield 5 Disk1 folder")

    p_hub = sub.add_parser("list-recipes", help="Validate and list a community compatibility recipe hub")
    p_hub.add_argument("hub_dir", type=pathlib.Path, help="Recipe hub directory to scan")
    p_hub.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_match = sub.add_parser("match-recipe", help="Find recipes whose PE SHA-256 matches an executable")
    p_match.add_argument("exe", type=pathlib.Path, help="Executable to match against the hub")
    p_match.add_argument("--hub", type=pathlib.Path, default=pathlib.Path("profiles"), help="Recipe hub directory")
    p_match.add_argument("--json", action="store_true", help="Emit JSON instead of text")

    p_apply = sub.add_parser("apply-recipe", help="Apply a recipe's shim toggles and INI clamp to an app")
    p_apply.add_argument("recipe", type=pathlib.Path, help="Recipe JSON to apply")
    p_apply.add_argument("target_dir", type=pathlib.Path, help="Application directory the recipe operates on")
    p_apply.add_argument("--exe", type=pathlib.Path, help="Executable override (defaults to the recipe's target file)")
    p_apply.add_argument("--force", action="store_true", help="Apply even if the SHA-256 does not match")
    p_apply.add_argument("--dry-run", action="store_true", help="Report what would change without writing")

    p_sxs = sub.add_parser("sxs-manifest", help="Write a registration-free COM manifest for .ocx/.dll servers")
    p_sxs.add_argument("app_exe", type=pathlib.Path, help="Application executable that will use the COM servers")
    p_sxs.add_argument("servers", type=pathlib.Path, nargs="+", help="One or more COM server files to make registration-free")
    p_sxs.add_argument("--out", type=pathlib.Path, help="Manifest path; defaults to <app>.manifest")
    p_sxs.add_argument("--description", default=None, help="Assembly description written into the manifest")
    p_sxs.add_argument("--clsid", action="append", default=[], metavar="FILE=GUID",
                      help="Explicit CLSID for a server file (repeatable)")
    p_sxs.add_argument("--discover", action="store_true",
                       help="Also treat GUIDs found in the server as classes (heuristic)")
    p_sxs.add_argument("--force", action="store_true", help="Overwrite an existing manifest")
    p_sxs.add_argument("--dry-run", action="store_true", help="Print the manifest without writing it")

    p_dmp = sub.add_parser("triage-dmp", help="Triage a Windows minidump: faulting module, exception, fixes")
    p_dmp.add_argument("dump", type=pathlib.Path, help="Minidump (.dmp) file to triage")
    p_dmp.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    p_dmp.add_argument("--max-modules", type=int, default=20,
                       help="Modules to print in text output (0 = all)")

    p_log = sub.add_parser("shim-log", help="Summarize a wincompat32.dll JSONL telemetry log")
    p_log.add_argument("log", type=pathlib.Path, help="JSONL telemetry log written by the shim")
    p_log.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    p_log.add_argument("--samples", type=int, default=10,
                       help="Clamped-coordinate samples to print (default 10)")

    p_lnk = sub.add_parser("create-shim-shortcut", help="Create a .lnk that launches an app via the shim")
    p_lnk.add_argument("exe", type=pathlib.Path, help="Executable the shortcut should launch")
    p_lnk.add_argument("--out", type=pathlib.Path, help="Path of the .lnk to write")
    p_lnk.add_argument("--launcher", type=pathlib.Path, help="Launcher executable to launch the app through")
    p_lnk.add_argument("--dll", type=pathlib.Path, help="Shim DLL to pass to the launcher")
    p_lnk.add_argument("--icon", type=pathlib.Path, help="Icon file for the shortcut")
    p_lnk.add_argument("--args", default="", help="Extra arguments passed to the target application")
    p_lnk.add_argument("--description", default="", help="Shortcut description text")

    args = parser.parse_args()
    repo_root = pathlib.Path(__file__).resolve().parent.parent

    # Off Windows, a Windows-only command used to fail somewhere deep with a traceback
    # (verify-ui) or, worse, with a misleading one (trace-ui reported "Permission denied"
    # because it tried to open a PE as a process). Say what is actually true, and use exit
    # code 3 so a script can tell "needs Windows" from "found a problem" (1) and "bad
    # usage" (2).
    if not IS_WINDOWS and args.cmd in WINDOWS_ONLY_COMMANDS:
        print(
            f"[ERR] {args.cmd} requires Windows; this process is running on {sys.platform}. "
            "Portable commands that need no Windows API: "
            + ", ".join(PORTABLE_COMMANDS)
            + ".",
            file=sys.stderr,
        )
        return 3

    if args.cmd == "scan":
        fmt = args.format or ("json" if args.json else "text")
        try:
            res = scan_directory(args.target, offscreen_threshold=args.threshold)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        baseline = None
        if args.baseline is not None:
            try:
                baseline = baseline_fingerprints(
                    json.loads(args.baseline.read_text(encoding="utf-8"))
                )
            except (OSError, json.JSONDecodeError) as exc:
                print(f"error: cannot read baseline {args.baseline}: {exc}", file=sys.stderr)
                return 2
        if fmt == "json":
            print(json.dumps(res, indent=2))
        elif fmt == "sarif":
            print(json.dumps(scan_to_sarif(res, baseline=baseline), indent=2))
        elif fmt == "md":
            print(scan_to_markdown(res), end="")
        elif fmt == "html":
            print(scan_to_html(res), end="")
        else:
            print(f"Target: {res['target']}")
            print(f"Counts: {res['counts']}")
            print(f"UAC Program Files risk: {res['uac_program_files_risk']}")
            print(f"Win16/DOS binaries: {len(res['win16_or_dos_binaries'])}")
            print(f"Kernel drivers: {len(res['kernel_drivers'])}")
            print(f"InstallShield ISc( CABs: {len(res['installshield_cabs'])}")
            print(f"ReadOnly binaries: {len(res['readonly_binaries'])}")
            print(f"Offscreen INI keys: {len(res['offscreen_ini_keys'])}")
            print(f"Files that could not be read: {len(res['unparsed'])}")
            for item in res["unparsed"]:
                print(f"  ! {item['file']}: {item['error']}")
        if args.strict and count_findings(res):
            return 1
        return 0

    if args.cmd == "scan-diff":
        try:
            before = json.loads(args.before.read_text(encoding="utf-8"))
            after = json.loads(args.after.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        diff = diff_reports(before, after)
        print(json.dumps(diff, indent=2))
        return 0

    if args.cmd == "inspect-pe":
        meta = inspect_pe_metadata(args.file)
        print(json.dumps(meta, indent=2))
        return 0

    if args.cmd == "sanitize-ini":
        reps = []
        for item in args.replace:
            if "=" not in item:
                parser.error("--replace must be OLD=NEW")
            a, b = item.split("=", 1)
            reps.append((a, b))
        extra = {}
        for item in args.key:
            if "=" not in item:
                parser.error("--key must be NAME=x or NAME=y")
            name, axis = item.split("=", 1)
            if axis.strip().lower() not in ("x", "y"):
                parser.error("--key axis must be x or y")
            extra[name.strip()] = axis.strip().lower()
        res = sanitize_ini_file(
            args.ini_file,
            threshold=args.threshold,
            clamp_x=args.clamp_x,
            clamp_y=args.clamp_y,
            path_replacements=reps or None,
            extra_keys=extra or None,
            sections=args.section or None,
            backup=not args.no_backup,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "is6-list":
        # A folder that is not an InstallShield 6 disk1 is user error, not a crash: the
        # parser raises FileNotFoundError for a missing data1.hdr and it used to escape as
        # a traceback all the way out of main().
        try:
            entries = parse_is6_header(args.disk1_dir)
        except FileNotFoundError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 2
        for e in entries:
            print(f"vol={e.volume_id} {e.expanded_size:10d} {e.rel_path}")
        print(f"Total: {len(entries)} files")
        return 0

    if args.cmd == "is6-extract":
        dry = args.dry_run or not args.apply
        try:
            res = extract_is6_cab(
                args.disk1_dir, args.out,
                backup_overwritten=args.backup, dry_run=dry,
            )
        except FileNotFoundError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, indent=2))
        if not args.dry_run and not args.apply:
            print(
                "No files written. Re-run with --apply to extract.",
                file=sys.stderr,
            )
            return 1
        return 0

    if args.cmd == "patch-pe":
        if args.restore:
            restored = restore_backup(args.target_dir)
            print(json.dumps({"restored": restored}, indent=2))
            return 0
        if not args.spec:
            parser.error("patch-pe requires --spec unless --restore is set")
        dry = args.dry_run or not args.apply
        res = apply_patch_spec(
            args.target_dir, args.spec,
            backup=not args.no_backup, dry_run=dry,
        )
        print(json.dumps(res, indent=2))
        if not args.dry_run and not args.apply:
            print(
                "No bytes written. Re-run with --apply to patch.",
                file=sys.stderr,
            )
            return 1
        return 0

    if args.cmd == "undo":
        book = Journal(args.journal)
        if not book.entries():
            print(f"No journal entries in {book.path}", file=sys.stderr)
            return 1
        count = 0 if args.all else max(1, args.last)
        res = book.undo(count, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Journal: {res['journal']}")
            for item in res["results"]:
                print(f"  {item['status']:18s} {item['target']}")
                if item["reason"]:
                    print(f"                     {item['reason']}")
            print(f"\n{res['restored']} restored, {res['skipped']} skipped")
        return 0 if res["skipped"] == 0 else 1

    if args.cmd == "shim-ini":
        try:
            res = validate_shim_ini(args.ini_file)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"File      : {res['file']}")
            print(f"Recognised: {res['recognised']} key(s)")
            print(f"Status    : {'ok' if res['ok'] else 'problems found'}")
            for item in res["unknown"]:
                print(f"  line {item['line']}: unknown key '{item['key']}' (the shim ignores it)")
            for item in res["invalid"]:
                print(f"  line {item['line']}: {item['key']}={item['value']!r} is not a flag "
                      f"(use 1/0, t/f, y/n)")
            for error in res["errors"]:
                print(f"  {error}")
            print("Effective flags:")
            for name, value in res["flags"].items():
                print(f"  {name:22s} {'on' if value else 'off'}")
        if args.render:
            print()
            print(render_shim_ini(res["flags"]), end="")
        return 0 if res["ok"] else 1

    if args.cmd == "build-shim":
        out = build_wincompat32_dll(args.out)
        print(f"Built {out} ({out.stat().st_size} bytes)")
        return 0

    if args.cmd == "verify-ui":
        res = verify_live_launch(args.exe, wait_seconds=args.wait, launcher_exe=args.launcher)
        print(json.dumps(res, indent=2))
        return 1 if res.get("anomalies") else 0

    if args.cmd == "build-installer":
        stub = repo_root / "src" / "packager_stubs" / "GenericSetupStub.cs"
        try:
            res = build_installer(args.config, args.out, stub)
        except (ConfigError, OSError, ValueError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "build-patcher":
        stub = repo_root / "src" / "packager_stubs" / "GenericPatchStub.cs"
        try:
            res = build_patcher(args.config, args.out, stub)
        except (ConfigError, OSError, ValueError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "apply-profile":
        res = apply_profile(args.profile, args.target_dir, repo_root=repo_root, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Profile: {res['profile']}")
            print(f"Target : {res['target']}")
            for step in res["steps"]:
                detail = step.get("error") or step.get("shortcut") or step.get("spec") or ""
                print(f"  [{step['status']:>7}] {step['step']} {detail}".rstrip())
            for warning in res["warnings"]:
                print(f"  [warn] {warning}")
        return 0 if res["ok"] else 1

    if args.cmd == "trace-ui":
        try:
            res = trace_window_events(
                args.exe, duration=args.duration, interval=args.interval, launcher_exe=args.launcher
            )
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Trace  : {res['exe']} ({res['duration']}s, {res['samples']} samples)")
            for row in res["timeline"]:
                titles = " | ".join(t for t in row["titles"] if t)[:70]
                print(f"  t={row['t']:>5.2f}s  win={row['windows']:<3} vis={row['visible']:<3} "
                      f"hung={row['hung']:<3} {titles}")
            if res["events"]:
                print("\nEvents:")
                for ev in res["events"]:
                    print(f"  [{ev['severity']:>6}] {ev['kind']}: {ev['detail']}")
                    print(f"           {ev['class']} :: {ev['title']!r} ({ev['hwnd']})")
            else:
                print("\nNo anomalies observed.")
            print(f"\n{res['summary']}")
        return 0 if res["ok"] else 1

    if args.cmd == "audit-deps":
        try:
            res = audit_dependencies(args.target, extra_paths=args.extra_path)
        except OSError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Target : {res['target']}")
            for b in res["binaries"]:
                machine = b.get("machine") or "-"
                print(f"  {b['file']:<34}{machine:>6}  imports={b['imports']:<4} missing={len(b['missing'])}")
            if res["missing"]:
                print("\nMissing runtime components:")
                for m in res["missing"]:
                    print(f"  {m['dll']}  |  {m['package']}")
                    print(f"    needed by : {', '.join(m['required_by'])}")
                    print(f"    fix       : {m['hint']}")
                    if m["url"] and not args.offline:
                        print(f"    install   : {m['url']}")
                if args.offline:
                    print("\nOffline: fetch these redistributables on a connected machine and")
                    print("install them on the target. Nothing here is downloadable from this one.")
            else:
                print("\nAll imported DLLs resolve.")
        return 0 if res["ok"] else 1

    if args.cmd == "synthesize-manifest":
        supported = tuple(v.strip() for v in args.os_list.split(",") if v.strip())
        try:
            res = synthesize_manifest(
                args.exe,
                out=args.out,
                level=args.level,
                dpi=args.dpi,
                supported_os=supported,
                ui_access=args.ui_access,
                long_path_aware=not args.no_long_paths,
                active_code_page=args.active_code_page,
                gdi_scaling=args.gdi_scaling,
                spoof_win7=args.spoof_win7,
                force=args.force,
                dry_run=args.dry_run,
            )
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        for warning in res["warnings"]:
            print(f"[warn] {warning}", file=sys.stderr)
        return 0

    if args.cmd == "find-caves":
        caves = find_code_caves(args.file, min_size=args.min_size)
        if args.json:
            print(json.dumps(caves, indent=2))
        else:
            print(f"{args.file}: {len(caves)} executable cave(s)")
            for c in caves:
                print(f"  {c['section']:<10} {c['va']:#010x} rva={c['rva']:#x} size={c['size']} ({c['filler']})")
        return 0

    if args.cmd == "inject-cave":
        try:
            code = bytes.fromhex(args.hex) if args.hex else build_pic_stub(args.pic_stub)
            res = inject_code_cave(args.file, code, out_path=args.out, min_size=args.min_size)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "patch-dialog":
        try:
            if args.list:
                print(json.dumps(list(iter_dialog_templates(args.file)), indent=2))
                return 0
            res = patch_dialog_style(args.file, resource=args.resource, out_path=args.out)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "diff-pe":
        try:
            res = write_patch_spec(args.old, args.new, args.out, rel_name=args.name)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "detect-archive":
        print(json.dumps(detect_container(args.file), indent=2))
        return 0

    if args.cmd == "extract-sfx":
        try:
            if args.list:
                print(json.dumps(list_zip_sfx(args.file), indent=2))
                return 0
            res = extract_pkzip_sfx(args.file, args.out)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "msi-list":
        try:
            res = list_msi_tables(args.file)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "is5-list":
        try:
            res = list_is_cab(args.disk1_dir)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "triage-dmp":
        try:
            res = triage_dump(args.dump)
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            system = res.get("system") or {}
            print(f"Dump   : {res['dump']} ({res['bytes']} bytes, {res['version']})")
            print(f"System : {system.get('architecture', '?')} Windows {system.get('os_version', '?')}")
            fault = res.get("fault")
            if not fault:
                print("\nNo exception stream; see suggestions below.")
            else:
                print(f"Fault  : {fault['exception']} ({fault['code']}) at {fault['address_hex']}")
            if fault.get("probable_cause"):
                print(f"Cause  : {fault['probable_cause']}")
                where = "unmapped memory"
                if fault["module"]:
                    where = f"{fault['module']}+{fault['module_offset_hex']}"
                print(f"Location: {where} (thread {fault['thread_id']})")
                if fault["parameters"]:
                    print(f"Params : {[hex(p) for p in fault['parameters']]}")
                if fault["code_bytes"]:
                    print(f"Code   : {fault['code_bytes']}")
            modules = res.get("modules") or []
            limit = args.max_modules if args.max_modules else len(modules)
            print(f"\nModules ({len(modules)}):")
            for module in modules[:limit]:
                print(f"  {module['base']:#010x}  {module['size']:#08x}  {module['name']}")
            if limit < len(modules):
                print(f"  ... {len(modules) - limit} more")
            print("\nSuggestions:")
            for hint in res["suggestions"]:
                print(f"  - {hint}")
        return 0

    if args.cmd == "shim-log":
        try:
            res = summarize_shim_log(args.log, sample_limit=args.samples)
        except OSError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Log    : {res['path']}")
            print(f"Records: {res['records']} ({res['skipped']} malformed line(s) skipped)")
            if not res["enabled"]:
                print("No telemetry records. Enable with Telemetry=1 in wincompat.ini or")
                print("set GENTOOL_SHIM_TELEMETRY=1 before launching the app through the shim.")
            else:
                print(f"PIDs   : {', '.join(str(p) for p in res['pids']) or '?'}")
                span = res["tick_span"]
                print(f"Span   : {span['first_tick']}..{span['last_tick']} ms ({span['duration_ms']} ms)")
                print("\nEvents:")
                for name, count in sorted(res["events"].items(), key=lambda kv: (-kv[1], kv[0])):
                    print(f"  {count:>6}  {name}")
                samples = res["clamp_samples"]
                if samples:
                    print("\nClamped coordinates:")
                    for rec in samples:
                        print(f"  t={rec['tick']:<10} {rec['event']:<16} x={rec['a']} y={rec['b']}")
                if res["unknown_events"]:
                    print(f"\nUnknown events: {', '.join(res['unknown_events'])}")
        return 0

    if args.cmd == "list-recipes":
        try:
            res = scan_hub(args.hub_dir)
        except OSError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Hub: {res['hub']}  ({res['counts']['valid']}/{res['counts']['recipes']} valid)")
            for row in res["recipes"]:
                state = "ok" if row.get("ok") else "INVALID"
                print(f"  [{state:>7}] {row.get('id') or row.get('file')}: {row.get('name') or ''}")
                for err in row.get("errors") or []:
                    print(f"            {err}")
        return 0 if res["ok"] else 1

    if args.cmd == "match-recipe":
        try:
            hub = scan_hub(args.hub)
            matches = []
            for row in hub["recipes"]:
                if not row.get("ok"):
                    continue
                recipe = load_recipe(pathlib.Path(row["path"]))
                verdict = match_recipe(recipe, args.exe)
                if verdict["matched"]:
                    matches.append({"id": recipe.get("id"), "name": recipe.get("name"), **verdict})
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps({"exe": str(args.exe), "matches": matches}, indent=2))
        else:
            print(f"{args.exe}: {len(matches)} matching recipe(s)")
            for m in matches:
                print(f"  {m['id']} - {m['name']}")
        return 0 if matches else 1

    if args.cmd == "apply-recipe":
        try:
            res = apply_recipe(
                args.recipe,
                args.target_dir,
                exe=args.exe,
                force=args.force,
                dry_run=args.dry_run,
            )
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        for warning in res["warnings"]:
            print(f"[warn] {warning}", file=sys.stderr)
        return 0

    if args.cmd == "sxs-manifest":
        classes = {}
        for item in args.clsid:
            if "=" not in item:
                parser.error("--clsid must be FILE=GUID")
            file_name, guid = item.split("=", 1)
            classes.setdefault(file_name.lower(), []).append({"clsid": guid})
        try:
            res = write_sxs_manifest(
                args.app_exe,
                args.servers,
                out=args.out,
                force=args.force,
                dry_run=args.dry_run,
                classes=classes,
                description=args.description,
                discover=args.discover,
            )
        except (OSError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        for warning in res["warnings"]:
            print(f"[warn] {warning}", file=sys.stderr)
        return 0

    if args.cmd == "create-shim-shortcut":
        try:
            res = create_shim_shortcut(
                args.exe,
                out_lnk=args.out,
                launcher_exe=args.launcher or repo_root / "bin" / "WinCompatLaunch32.exe",
                shim_dll=args.dll or repo_root / "bin" / "wincompat32.dll",
                app_args=args.args,
                icon=args.icon,
                description=args.description,
            )
        except (OSError, FileNotFoundError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=2))
        return 0

    return 1


def cli() -> int:
    """The entry point, with an error boundary main() never had.

    Every subcommand parses untrusted files. When one of them raised ValueError or
    FileNotFoundError - `inspect-pe /etc/hostname` did exactly that - the traceback escaped
    all the way out and a user saw a Python stack instead of one sentence. The specific
    handlers inside main() stay (they are more precise); this is the net under them.

    Exit codes: 0 ok, 1 a real finding, 2 bad input or usage, 3 needs Windows.
    """
    try:
        return main()
    except (ValueError, FileNotFoundError, OSError, RuntimeError) as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(cli())
