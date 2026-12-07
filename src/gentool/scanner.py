"""Static compatibility scanner for legacy Windows software directories."""

import hashlib
import pathlib
import struct
from typing import Any, Dict, List, Optional

from .ini_keys import COORD_RE as OFFSCREEN_KEY_RE


def classify_executable(path: pathlib.Path) -> str:
    """Classify a binary by DOS/NE/PE32/PE32+ header bytes without external deps."""
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
            if len(head) < 64 or head[:2] != b"MZ":
                return "not_mz"
            # Follow e_lfanew to the real header instead of assuming it lies in
            # the first 4 KiB: a large DOS stub is legal, and used to make such a
            # binary report as a 16-bit DOS program.
            e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            fh.seek(e_lfanew)
            block = fh.read(26)
    except OSError:
        return "unreadable"

    if len(block) < 4:
        return "DOS_MZ"

    sig = block[:4]
    if sig == b"PE\x00\x00" and len(block) >= 26:
        machine = struct.unpack_from("<H", block, 4)[0]
        opt_magic = struct.unpack_from("<H", block, 24)[0]
        if opt_magic == 0x20B or machine == 0x8664:
            return "PE64"
        if opt_magic == 0x10B or machine == 0x014C:
            return "PE32"
        return f"PE(0x{machine:04x})"
    if sig[:2] == b"NE":
        return "NE16"
    if sig[:2] == b"LE":
        return "LE_VxD"
    return "DOS_MZ"


RT_DIALOG = 5
WS_POPUP = 0x80000000
WS_CHILD = 0x40000000
WS_DISABLED = 0x08000000
DS_SETFONT = 0x0040
DS_MODALFRAME = 0x0080
DS_CONTROL = 0x0400
# Dialog-template coordinates are in dialog units; anything this large is a legacy sentinel.
DLG_SENTINEL_COORD = 2000


RISK_APIS = {
    "EnableWindow",
    "GetLastActivePopup",
    "CreateWindowExA",
    "CreateWindowExW",
    "MoveWindow",
    "SetWindowPos",
    "DialogBoxParamA",
    "DialogBoxIndirectParamA",
    "GetVersion",
    "GetVersionExA",
    "GetVersionExW",
}


def _read_sz_or_ord(data: bytes, off: int) -> tuple[str, int]:
    """Read a DIALOGTEMPLATE sz_or_ordinal field (0x0000, 0xFFFF+ordinal, or UTF-16 string)."""
    if off + 2 > len(data):
        return "", off + 2
    first = struct.unpack_from("<H", data, off)[0]
    if first == 0x0000:
        return "", off + 2
    if first == 0xFFFF:
        ordinal = struct.unpack_from("<H", data, off + 2)[0] if off + 4 <= len(data) else 0
        return f"#{ordinal}", off + 4
    end = off
    while end + 1 < len(data):
        if struct.unpack_from("<H", data, end)[0] == 0:
            break
        end += 2
    return data[off:end].decode("utf-16-le", errors="replace"), end + 2


def _parse_dialog_template(data: bytes, off: int, size: int) -> Dict[str, Any] | None:
    """Parse an RT_DIALOG (DIALOG / DIALOGEX) template and flag Win10/11 regression triggers."""
    limit = min(len(data), off + max(size, 0))
    if off + 4 > limit:
        return None

    pos = off
    is_extended = struct.unpack_from("<H", data, pos)[0] == 0x0001
    if is_extended:
        if struct.unpack_from("<H", data, pos + 2)[0] != 0xFFFF:
            return None
        pos += 4  # dlgVer + signature
        if pos + 4 > limit:
            return None
        help_id = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        ex_style = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        style = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        item_count = struct.unpack_from("<H", data, pos)[0]
        pos += 2
    else:
        help_id = 0
        style = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        ex_style = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        item_count = struct.unpack_from("<H", data, pos)[0]
        pos += 2

    if pos + 8 > limit:
        return None
    x, y, cx, cy = struct.unpack_from("<HHHH", data, pos)
    pos += 8

    menu, pos = _read_sz_or_ord(data, pos)
    window_class, pos = _read_sz_or_ord(data, pos)
    title, pos = _read_sz_or_ord(data, pos)

    pointsize = 0
    typeface = ""
    if is_extended and pos + 6 <= limit:
        pointsize = struct.unpack_from("<H", data, pos)[0]
        pos += 6  # pointsize, weight, italic, charset
        typeface, pos = _read_sz_or_ord(data, pos)

    findings: List[str] = []
    if style & WS_POPUP:
        if abs(x) >= DLG_SENTINEL_COORD or abs(y) >= DLG_SENTINEL_COORD:
            findings.append(f"WS_POPUP dialog positioned off-screen at ({x}, {y}) dialog units")
        else:
            findings.append("WS_POPUP dialog (can open off-screen when its owner window is parked)")
    if not (style & DS_SETFONT):
        findings.append("missing DS_SETFONT (0x40) legacy dialog font")
    if style & WS_DISABLED:
        findings.append("dialog template starts disabled (WS_DISABLED)")

    return {
        "title": title,
        "class": window_class,
        "menu": menu,
        "style": f"0x{style:08X}",
        "ex_style": f"0x{ex_style:08X}",
        "help_id": help_id,
        "items": item_count,
        "x": x,
        "y": y,
        "cx": cx,
        "cy": cy,
        "dialogex": is_extended,
        "popup": bool(style & WS_POPUP),
        "setfont": bool(style & DS_SETFONT),
        "pointsize": pointsize,
        "typeface": typeface,
        "findings": findings,
    }


def _res_dir_name(data: bytes, off: int) -> str:
    """Read an IMAGE_RESOURCE_DIRECTORY_STRING (length-prefixed UTF-16)."""
    if off + 2 > len(data):
        return ""
    length = struct.unpack_from("<H", data, off)[0]
    raw = data[off + 2 : off + 2 + length * 2]
    return raw.decode("utf-16-le", errors="replace")


def _scan_dialog_resources(
    data: bytes, rsrc_off: int, rva_to_off, max_dialogs: int = 200
) -> List[Dict[str, Any]]:
    """Walk the PE resource tree and parse every RT_DIALOG template."""
    dialogs: List[Dict[str, Any]] = []
    if rsrc_off < 0:
        return dialogs

    def walk(dir_off: int, depth: int, path: List[str]) -> None:
        if len(dialogs) >= max_dialogs or depth > 3:
            return
        base = rsrc_off + dir_off
        if base + 16 > len(data):
            return
        named, ids = struct.unpack_from("<HH", data, base + 12)
        for i in range(named + ids):
            entry = base + 16 + i * 8
            if entry + 8 > len(data):
                return
            name_field, target = struct.unpack_from("<II", data, entry)
            if name_field & 0x80000000:
                label = _res_dir_name(data, rsrc_off + (name_field & 0x7FFFFFFF))
            else:
                label = f"#{name_field}"
            if target & 0x80000000:
                walk(target & 0x7FFFFFFF, depth + 1, path + [label])
                continue
            data_entry = rsrc_off + target
            if data_entry + 16 > len(data):
                continue
            rva, size = struct.unpack_from("<II", data, data_entry)
            if depth != 2 or not path or path[0] != f"#{RT_DIALOG}":
                continue
            tpl_off = rva_to_off(rva)
            if tpl_off < 0:
                continue
            parsed = _parse_dialog_template(data, tpl_off, size)
            if parsed is None:
                continue
            parsed["resource"] = path[1] if len(path) > 1 else ""
            parsed["language"] = label
            dialogs.append(parsed)

    walk(0, 0, [])
    return dialogs


def inspect_pe_metadata(path: pathlib.Path) -> Dict[str, Any]:
    """Extract basic PE32/PE64 characteristics, imports, risk APIs, and ASLR flags."""
    data = path.read_bytes()
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid MZ/PE binary: {path}")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 26 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"Not a PE binary: {path}")
    coff_off = e_lfanew + 4
    machine, num_sec, _, _, _, opt_sz, chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    if opt_off + 72 > len(data):
        raise ValueError(f"Truncated PE optional header: {path}")
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    is_64 = opt_magic == 0x20B
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]

    sec_off = opt_off + opt_sz
    sections = []
    for i in range(num_sec):
        s_off = sec_off + i * 40
        if s_off + 40 > len(data):
            break
        name = data[s_off : s_off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsz, rva, rsz, ptr = struct.unpack_from("<IIII", data, s_off + 8)
        sections.append({"name": name, "rva": rva, "vsize": vsz, "raw_off": ptr, "raw_size": rsz})

    def rva_to_off(rva: int) -> int:
        for s in sections:
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["raw_size"]):
                return s["raw_off"] + (rva - s["rva"])
        return -1

    dd_off = opt_off + (112 if is_64 else 96)
    if dd_off + 48 > len(data):
        raise ValueError(f"Truncated PE data directories: {path}")
    imp_rva, imp_sz = struct.unpack_from("<II", data, dd_off + 8)
    rsrc_rva, rsrc_sz = struct.unpack_from("<II", data, dd_off + 16)
    reloc_rva, reloc_sz = struct.unpack_from("<II", data, dd_off + 40)

    imports: List[str] = []
    risk_imports: List[str] = []
    ordinal_flag = 1 << 63 if is_64 else 1 << 31
    thunk_sz = 8 if is_64 else 4
    thunk_fmt = "<Q" if is_64 else "<I"

    if imp_rva and imp_sz:
        pos = rva_to_off(imp_rva)
        while pos >= 0 and pos + 20 <= len(data):
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", data, pos)
            if ilt == 0 and name_rva == 0 and iat == 0:
                break
            n_off = rva_to_off(name_rva)
            if n_off >= 0:
                end = data.find(b"\x00", n_off)
                if end > n_off:
                    imports.append(data[n_off:end].decode("ascii", errors="replace"))
            tbl_off = rva_to_off(ilt if ilt else iat)
            while tbl_off >= 0 and tbl_off + thunk_sz <= len(data):
                entry = struct.unpack_from(thunk_fmt, data, tbl_off)[0]
                if entry == 0:
                    break
                if not (entry & ordinal_flag):
                    fn_off = rva_to_off(entry & 0x7FFFFFFF)
                    if fn_off >= 0 and fn_off + 2 < len(data):
                        fn_end = data.find(b"\x00", fn_off + 2)
                        if fn_end > fn_off + 2:
                            fn = data[fn_off + 2 : fn_end].decode("ascii", errors="replace")
                            if fn in RISK_APIS and fn not in risk_imports:
                                risk_imports.append(fn)
                tbl_off += thunk_sz
            pos += 20

    dialogs: List[Dict[str, Any]] = []
    if rsrc_rva and rsrc_sz:
        try:
            dialogs = _scan_dialog_resources(data, rva_to_off(rsrc_rva), rva_to_off)
        except (struct.error, ValueError):
            dialogs = []

    return {
        "file": str(path),
        "arch": "x64" if is_64 else "x86",
        "is_dll": bool(chars & 0x2000),
        "aslr_dynamic_base": bool(dll_chars & 0x0040),
        "nx_compat": bool(dll_chars & 0x0100),
        "has_reloc": bool(reloc_rva and reloc_sz),
        "imports": imports,
        "risk_imports": risk_imports,
        "dialogs": dialogs,
    }


def scan_directory(target_dir: pathlib.Path, offscreen_threshold: int = 3200) -> Dict[str, Any]:
    """Scan a legacy application directory for Windows 10/11 compatibility risks."""
    if not target_dir.is_dir():
        raise NotADirectoryError(f"Directory not found: {target_dir}")

    report: Dict[str, Any] = {
        "schema_version": SCAN_REPORT_SCHEMA_VERSION,
        "target": str(target_dir.resolve()),
        "uac_program_files_risk": "program files" in str(target_dir.resolve()).lower(),
        "counts": {"PE32": 0, "PE64": 0, "NE16": 0, "DOS_MZ": 0, "drivers": 0, "installshield_cabs": 0},
        "win16_or_dos_binaries": [],
        "kernel_drivers": [],
        "installshield_cabs": [],
        "readonly_binaries": [],
        "mfc_consumers": [],
        "pe_binaries": [],
        "offscreen_ini_keys": [],
        #: Files the scanner could not read. Absence of findings must never be
        #: presented as evidence of safety, so an unreadable binary is reported
        #: rather than skipped.
        "unparsed": [],
    }

    for p in sorted(target_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(target_dir).as_posix()
        low_name = p.name.lower()

        if low_name == "data1.hdr":
            try:
                if p.open("rb").read(4) == b"ISc(":
                    report["counts"]["installshield_cabs"] += 1
                    report["installshield_cabs"].append(rel)
            except OSError:
                pass

        if p.suffix.lower() in (".sys", ".vxd"):
            report["counts"]["drivers"] += 1
            report["kernel_drivers"].append(rel)
            continue

        if p.suffix.lower() in (".exe", ".dll", ".ocx", ".scr"):
            kind = classify_executable(p)
            if kind in report["counts"]:
                report["counts"][kind] += 1
            if kind in ("NE16", "DOS_MZ", "LE_VxD"):
                report["win16_or_dos_binaries"].append({"file": rel, "type": kind})
            if not (p.stat().st_mode & 0o200):
                report["readonly_binaries"].append(rel)
            if kind in ("PE32", "PE64"):
                # Parse once: this used to run inspect_pe_metadata() twice per
                # PE32 file, reading and walking the whole binary each time.
                try:
                    meta = inspect_pe_metadata(p)
                except Exception as exc:  # noqa: BLE001 - reported, not swallowed
                    report["unparsed"].append({"file": rel, "error": f"{type(exc).__name__}: {exc}"})
                else:
                    if kind == "PE32" and any(
                        imp.lower().startswith("mfc") for imp in meta["imports"]
                    ):
                        report["mfc_consumers"].append(rel)
                    report["pe_binaries"].append(
                        {
                            "file": rel,
                            "arch": meta["arch"],
                            "is_dll": meta["is_dll"],
                            "aslr_dynamic_base": meta["aslr_dynamic_base"],
                            "nx_compat": meta["nx_compat"],
                            "has_reloc": meta["has_reloc"],
                            "risk_imports": meta["risk_imports"],
                            "dialogs": meta["dialogs"],
                        }
                    )

        elif p.suffix.lower() == ".ini":
            try:
                lines = p.read_text(encoding="latin-1", errors="replace").splitlines()
                for idx, ln in enumerate(lines, 1):
                    m = OFFSCREEN_KEY_RE.match(ln.strip())
                    if m:
                        val = int(m.group(2))
                        if abs(val) >= offscreen_threshold:
                            report["offscreen_ini_keys"].append(
                                {"file": rel, "line": idx, "key": m.group(1), "value": val}
                            )
            except OSError as exc:
                report["unparsed"].append({"file": rel, "error": f"{type(exc).__name__}: {exc}"})

    return report


SCAN_REPORT_SCHEMA_VERSION = "1.0"

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SARIF_INFORMATION_URI = "https://github.com/drsamonline/GENTOOL"
SARIF_DOCS = "https://github.com/drsamonline/GENTOOL/blob/main/docs/"


def _rule(rule_id, name, level, short, full, help_text, tags, doc):
    """One SARIF rule with the metadata GitHub Code Scanning actually uses."""
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": short},
        "fullDescription": {"text": full},
        "defaultConfiguration": {"level": level},
        "help": {"text": help_text, "markdown": help_text},
        "helpUri": SARIF_DOCS + doc,
        "properties": {
            "tags": tags,
            # SARIF `fixes` need a byte-exact replacement we cannot always
            # compute, and a wrong fix is worse than none. The remedy is stated
            # instead, and the CLI command is in `help`.
            "remediation": help_text,
        },
    }


SARIF_RULES: List[Dict[str, Any]] = [
    _rule(
        "GENTOOL001", "OffscreenIniCoordinate", "error",
        "INI window coordinate parked off-screen",
        "A legacy INI key stores a sentinel window coordinate (for example 10000 or "
        "65535) that places the window outside every Windows 10/11 display.",
        "Run 'gentool sanitize-ini <file>' (or 'gentool apply-profile') to clamp the coordinate back on-screen.",
        ["compatibility", "ini", "window-placement"], "BINARY_PATCHING_GUIDE.md",
    ),
    _rule(
        "GENTOOL002", "Win16OrDosBinary", "error",
        "16-bit or DOS binary cannot run on 64-bit Windows",
        "NE/LE/MZ 16-bit binaries are unsupported by WoW64 and must be replaced, "
        "repackaged, or run inside a 32-bit virtual machine.",
        "Replace the binary or install a 32-bit (x86) build before deploying on Windows 10/11.",
        ["compatibility", "win16", "blocking"], "ARCHITECTURE.md",
    ),
    _rule(
        "GENTOOL003", "LegacyKernelDriver", "warning",
        "Legacy kernel driver or VxD present",
        "Windows 10/11 requires signed WDM/KMDF drivers; legacy .sys/.vxd drivers will not load.",
        "Remove the legacy driver dependency or obtain a signed replacement.",
        ["compatibility", "driver"], "ARCHITECTURE.md",
    ),
    _rule(
        "GENTOOL004", "LegacyWindowApiImport", "warning",
        "Legacy window management API import",
        "The binary imports window APIs (EnableWindow, GetLastActivePopup, CreateWindowEx, "
        "MoveWindow, SetWindowPos, GetVersion*) that trigger modal deadlocks, hidden-owner "
        "focus traps, or off-screen windows on Windows 10/11.",
        "Launch the app through WinCompatLaunch32.exe with wincompat32.dll, or patch the affected call sites.",
        ["compatibility", "shim", "win32"], "RUNTIME_SHIM.md",
    ),
    _rule(
        "GENTOOL005", "LegacyDialogTemplate", "warning",
        "Legacy dialog template regression",
        "An RT_DIALOG resource uses WS_POPUP sentinel coordinates, starts disabled, or omits "
        "DS_SETFONT, which can leave dialogs unreadable or off-screen on modern DWM.",
        "Rewrite the dialog template (WS_POPUP -> WS_CHILD plus DS_SETFONT) or install the runtime shim.",
        ["compatibility", "dialog", "win32"], "RUNTIME_SHIM.md",
    ),
    _rule(
        "GENTOOL006", "ReadOnlyBinary", "note",
        "Binary is read-only",
        "Read-only executables and DLLs block in-place PE patching and may live in a "
        "write-protected Program Files install.",
        "Clear the read-only attribute before patching, or install into a user-writable folder.",
        ["packaging", "permissions"], "PACKAGING_GUIDE.md",
    ),
    _rule(
        "GENTOOL007", "InstallShield6CabSet", "note",
        "InstallShield 6 ISc( cabinet set",
        "The directory contains an InstallShield 6 data1.hdr/data*.cab set, which can be "
        "unpacked with 'gentool is6-extract'.",
        "Run 'gentool is6-list <Disk1>' and 'gentool is6-extract <Disk1> --out <dir>'.",
        ["packaging", "installer", "installshield"], "INSTALLSHIELD_IS6.md",
    ),
    _rule(
        "GENTOOL008", "UnreadableBinary", "error",
        "File could not be read or parsed",
        "The scanner could not analyse this file, so it cannot report it as safe. A clean "
        "result does not cover files listed under this rule.",
        "Check the file is readable and not corrupt; re-run 'gentool inspect-pe <file>' for the exact error.",
        ["compatibility", "diagnostics", "false-negative"], "AUDIT.md",
    ),
]

_RULE_INDEX = {rule["id"]: index for index, rule in enumerate(SARIF_RULES)}


def _sarif_uri(path: str) -> str:
    """Absolute filesystem path to a SARIF artifact URI."""
    posix = path.replace("\\", "/")
    if not posix.startswith("/"):
        posix = "/" + posix  # Windows drive path: C:/x -> /C:/x
    return "file://" + posix


def _sarif_location(file_rel: str, line: int | None = None) -> Dict[str, Any]:
    physical: Dict[str, Any] = {
        "artifactLocation": {"uri": file_rel.replace("\\", "/"), "uriBaseId": "SRCROOT"},
    }
    if line is not None:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def _fingerprint(rule_id: str, file_rel: str, message: str) -> Dict[str, str]:
    """Stable identity so GitHub tracks a finding across commits.

    Without partialFingerprints every push closes and reopens the same alerts.
    """
    digest = hashlib.sha256(f"{rule_id}|{file_rel}|{message}".encode("utf-8")).hexdigest()
    return {"gentool/v1": digest[:32]}


def scan_to_sarif(
    report: Dict[str, Any],
    tool_version: str | None = None,
    baseline: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Convert a scan_directory() report into a SARIF v2.1.0 log for GitHub Code Scanning.

    ``baseline`` maps fingerprint to baselineState (see :func:`baseline_fingerprints`),
    which marks pre-existing findings so a pull request reports only what it added.
    """
    from . import __version__

    results: List[Dict[str, Any]] = []
    level_by_rule = {r["id"]: r["defaultConfiguration"]["level"] for r in SARIF_RULES}

    def add(rule_id: str, file_rel: str, message: str, line: int | None = None) -> None:
        fingerprint = _fingerprint(rule_id, file_rel, message)
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": _RULE_INDEX[rule_id],
            "level": level_by_rule[rule_id],
            "message": {"text": message},
            "locations": [_sarif_location(file_rel, line)],
            "partialFingerprints": fingerprint,
        }
        if baseline:
            key = next(iter(fingerprint.values()))
            result["baselineState"] = baseline.get(key, "new")
        results.append(result)

    for item in report.get("offscreen_ini_keys", []):
        add(
            "GENTOOL001",
            item["file"],
            f"{item['key']}={item['value']} places the window off-screen (line {item['line']})",
            item["line"],
        )
    for item in report.get("win16_or_dos_binaries", []):
        add("GENTOOL002", item["file"], f"{item['type']} binary cannot execute under WoW64")
    for drv in report.get("kernel_drivers", []):
        add("GENTOOL003", drv, "Legacy kernel driver (.sys/.vxd) present")
    for pe in report.get("pe_binaries", []):
        if pe.get("risk_imports"):
            add(
                "GENTOOL004",
                pe["file"],
                "Imports legacy window APIs: " + ", ".join(pe["risk_imports"]),
            )
        for dlg in pe.get("dialogs", []):
            if dlg.get("findings"):
                label = dlg.get("title") or dlg.get("resource") or "dialog"
                add("GENTOOL005", pe["file"], f"{label}: " + "; ".join(dlg["findings"]))
    for ro in report.get("readonly_binaries", []):
        add("GENTOOL006", ro, "Binary is read-only; in-place patching will fail")
    for cab in report.get("installshield_cabs", []):
        add("GENTOOL007", cab, "InstallShield 6 ISc( cabinet header")
    for item in report.get("unparsed", []):
        add("GENTOOL008", item["file"], f"Could not be analysed: {item['error']}")

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "gentool",
                "fullName": "gentool legacy Win32 compatibility toolkit",
                "informationUri": SARIF_INFORMATION_URI,
                "version": tool_version or __version__,
                "rules": SARIF_RULES,
                "supportedTaxonomies": [],
            }
        },
        "originalUriBaseIds": {"SRCROOT": {"uri": _sarif_uri(report.get("target", "")) + "/"}},
        "results": results,
        "invocations": [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": (
                    [
                        {
                            "level": "warning",
                            "message": {"text": f"{len(report['unparsed'])} file(s) could not be read"},
                        }
                    ]
                    if report.get("unparsed")
                    else []
                ),
            }
        ],
        "properties": {"schemaVersion": report.get("schema_version", "")},
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def baseline_fingerprints(sarif: Dict[str, Any]) -> Dict[str, str]:
    """Collect every fingerprint in a SARIF log, for use as a baseline."""
    found: Dict[str, str] = {}
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            for value in (result.get("partialFingerprints") or {}).values():
                found[value] = "unchanged"
    return found


def scan_to_markdown(report: Dict[str, Any]) -> str:
    """Render a scan_directory() report as a GitHub-flavoured Markdown risk report."""
    counts = report.get("counts", {})
    lines: List[str] = []
    lines.append("# gentool compatibility report")
    lines.append("")
    lines.append(f"**Target:** `{report.get('target', '')}`")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    lines.append(f"| PE32 binaries | {counts.get('PE32', 0)} |")
    lines.append(f"| PE64 binaries | {counts.get('PE64', 0)} |")
    lines.append(f"| 16-bit / DOS binaries | {len(report.get('win16_or_dos_binaries', []))} |")
    lines.append(f"| Legacy kernel drivers | {len(report.get('kernel_drivers', []))} |")
    lines.append(f"| InstallShield 6 CAB sets | {len(report.get('installshield_cabs', []))} |")
    lines.append(f"| Off-screen INI keys | {len(report.get('offscreen_ini_keys', []))} |")
    lines.append(f"| Read-only binaries | {len(report.get('readonly_binaries', []))} |")
    lines.append(f"| Files that could not be read | {len(report.get('unparsed', []))} |")
    lines.append("")
    if report.get("unparsed"):
        lines.append("> Files listed under **Unreadable** were not analysed. A clean result "
                     "below does not cover them.")
        lines.append("")
    lines.append(f"UAC Program Files risk: **{'yes' if report.get('uac_program_files_risk') else 'no'}**")
    lines.append("")

    def section(title: str, rows: List[str]) -> None:
        lines.append(f"## {title}")
        lines.append("")
        if not rows:
            lines.append("_None found._")
        else:
            lines.extend(rows)
        lines.append("")

    section(
        "Off-screen INI coordinates",
        [f"- `{i['file']}:{i['line']}` — `{i['key']}={i['value']}`" for i in report.get("offscreen_ini_keys", [])],
    )
    section(
        "16-bit / DOS binaries",
        [f"- `{i['file']}` — {i['type']}" for i in report.get("win16_or_dos_binaries", [])],
    )
    section("Legacy kernel drivers", [f"- `{i}`" for i in report.get("kernel_drivers", [])])

    pe_rows: List[str] = []
    for pe in report.get("pe_binaries", []):
        if pe.get("risk_imports"):
            pe_rows.append(f"- `{pe['file']}` — {', '.join(pe['risk_imports'])}")
    section("Legacy window API imports", pe_rows)

    dlg_rows: List[str] = []
    for pe in report.get("pe_binaries", []):
        for dlg in pe.get("dialogs", []):
            if dlg.get("findings"):
                label = dlg.get("title") or dlg.get("resource") or "dialog"
                dlg_rows.append(f"- `{pe['file']}` — {label}: {'; '.join(dlg['findings'])}")
    section("Legacy dialog templates", dlg_rows)
    section("InstallShield 6 CAB sets", [f"- `{i}`" for i in report.get("installshield_cabs", [])])
    section("Read-only binaries", [f"- `{i}`" for i in report.get("readonly_binaries", [])])
    return "\n".join(lines).rstrip() + "\n"


def count_findings(report: Dict[str, Any]) -> int:
    """Total problems a scan found, including files it could not read.

    A file that could not be parsed is counted as a finding: the tool cannot say
    it is safe, and reporting zero would be a false negative.
    """
    return (
        len(report.get("win16_or_dos_binaries") or [])
        + len(report.get("kernel_drivers") or [])
        + len(report.get("installshield_cabs") or [])
        + len(report.get("readonly_binaries") or [])
        + len(report.get("offscreen_ini_keys") or [])
        + len(report.get("unparsed") or [])
        + sum(
            len(binary.get("risk_imports") or []) + len(binary.get("dialogs") or [])
            for binary in report.get("pe_binaries") or []
        )
    )
