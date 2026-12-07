"""Rich dependency resolver & missing-runtime inspector.

Legacy 32-bit apps usually fail at startup with "component not found" or a bare
``0xc0000135`` when a runtime they import (VB6, VC6, MFC, an ActiveX control, a
Crystal Reports engine) is absent from the machine. This module reads each
binary's PE import table, resolves every imported DLL against the directories
Windows would actually search - the app folder, ``SysWOW64`` for PE32 images and
``System32`` for PE64 - and reports what is missing together with the exact
runtime package that provides it.

Pure standard library. Nothing is installed or modified; this is a read-only audit.
"""

from __future__ import annotations

import os
import pathlib
from typing import Any, Dict, Iterable, List

from .scanner import inspect_pe_metadata

# Basename (lowercase) -> what supplies it and where the user obtains it.
RUNTIME_CATALOG: Dict[str, Dict[str, str]] = {
    "mfc42.dll": {
        "package": "Visual C++ 6.0 MFC runtime",
        "hint": "Redistribute MFC42.DLL (and MFC42U.DLL for Unicode builds) next to the EXE.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "mfc42u.dll": {
        "package": "Visual C++ 6.0 MFC runtime (Unicode)",
        "hint": "Ships with MFC42.DLL; copy both beside the EXE.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "mfc70.dll": {
        "package": "Visual C++ .NET 2002 MFC runtime",
        "hint": "Install the VC++ 2002 redistributable or copy the MFC70 set locally.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "mfc71.dll": {
        "package": "Visual C++ .NET 2003 MFC runtime",
        "hint": "Copy MFC71.DLL + MFC71U.DLL + MSVCR71.DLL beside the EXE.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "mfc80.dll": {
        "package": "Visual C++ 2005 SP1 redistributable",
        "hint": "Install vcredist_x86.exe (2005 SP1).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=5638",
    },
    "mfc90.dll": {
        "package": "Visual C++ 2008 SP1 redistributable",
        "hint": "Install vcredist_x86.exe (2008 SP1).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=29",
    },
    "mfc100.dll": {
        "package": "Visual C++ 2010 SP1 redistributable",
        "hint": "Install vcredist_x86.exe (2010 SP1).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=26999",
    },
    "mfc120.dll": {
        "package": "Visual C++ 2013 redistributable",
        "hint": "Install vcredist_x86.exe (2013).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=40784",
    },
    "msvcp140.dll": {
        "package": "Visual C++ 2015-2022 C++ runtime",
        "hint": "Install the latest 'Microsoft Visual C++ 2015-2022 Redistributable' (x86) — one package covers every version from 14.0 onward.",
        "url": "https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist",
    },
    "vcruntime140_1.dll": {
        "package": "Visual C++ 2019-2022 C++ runtime (split)",
        "hint": "Split out of vcruntime140.dll in VS2019. Installing the 2015-2022 x86 redistributable supplies it; copying only vcruntime140.dll is not enough.",
        "url": "https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist",
    },
    "ucrtbase.dll": {
        "package": "Universal C Runtime (UCRT)",
        "hint": "Ships with Windows 10/11. If it is genuinely absent the system files are damaged: run 'sfc /scannow'. Never copy ucrtbase.dll next to the app.",
        "url": "https://learn.microsoft.com/cpp/windows/universal-crt-deployment",
    },
    "msvcp120.dll": {
        "package": "Visual C++ 2013 C++ runtime",
        "hint": "Install the 'Microsoft Visual C++ 2013 Redistributable' (x86). MSVCR120 alone is not sufficient for C++ binaries.",
        "url": "https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist",
    },
    "msvcp100.dll": {
        "package": "Visual C++ 2010 C++ runtime",
        "hint": "Install the 'Microsoft Visual C++ 2010 Redistributable' (x86); it is not covered by the 2015-2022 package.",
        "url": "https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist",
    },
    "msvcp60.dll": {
        "package": "Visual C++ 6.0 C++ runtime",
        "hint": "Copy MSVCP60.DLL beside the EXE; it is freely redistributable with the app.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "msvcp50.dll": {
        "package": "Visual C++ 5.0 C++ runtime",
        "hint": "Copy MSVCP50.DLL beside the EXE.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "msvcr70.dll": {
        "package": "Visual C++ .NET 2002 C runtime",
        "hint": "Copy MSVCR70.DLL beside the EXE or install the 2002 redistributable.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "msvcr71.dll": {
        "package": "Visual C++ .NET 2003 C runtime",
        "hint": "Copy MSVCR71.DLL beside the EXE.",
        "url": "https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    },
    "msvcr80.dll": {
        "package": "Visual C++ 2005 SP1 redistributable",
        "hint": "Install vcredist_x86.exe (2005 SP1).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=5638",
    },
    "msvcr90.dll": {
        "package": "Visual C++ 2008 SP1 redistributable",
        "hint": "Install vcredist_x86.exe (2008 SP1).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=29",
    },
    "msvcr100.dll": {
        "package": "Visual C++ 2010 SP1 redistributable",
        "hint": "Install vcredist_x86.exe (2010 SP1).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=26999",
    },
    "msvcr120.dll": {
        "package": "Visual C++ 2013 redistributable",
        "hint": "Install vcredist_x86.exe (2013).",
        "url": "https://www.microsoft.com/en-us/download/details.aspx?id=40784",
    },
    "vcruntime140.dll": {
        "package": "Visual C++ 2015-2022 redistributable",
        "hint": "Install the latest vc_redist.x86.exe.",
        "url": "https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist",
    },
    "msvbvm60.dll": {
        "package": "Visual Basic 6.0 runtime",
        "hint": "Install the VB6 runtime (also present with any VB6-authored app's redistributable installer).",
        "url": "https://learn.microsoft.com/previous-versions/visualstudio/visual-basic-6/downloads/",
    },
    "msvbvm50.dll": {
        "package": "Visual Basic 5.0 runtime",
        "hint": "Install the VB5 runtime package.",
        "url": "https://learn.microsoft.com/previous-versions/visualstudio/visual-basic-6/downloads/",
    },
    "vbrun300.dll": {
        "package": "Visual Basic 3.0 runtime",
        "hint": "16-bit VB3 runtime; requires an NTVDM/WOW era environment, not supported on 64-bit Windows 11.",
        "url": "https://learn.microsoft.com/previous-versions/visualstudio/visual-basic-6/downloads/",
    },
    "comctl32.ocx": {
        "package": "Windows Common Controls ActiveX (VB6)",
        "hint": "Ship COMCTL32.OCX and register it: regsvr32 COMCTL32.OCX (as admin).",
        "url": "https://learn.microsoft.com/troubleshoot/windows-client/shell-experience/common-controls-activex-control-registration",
    },
    "mscomctl.ocx": {
        "package": "Microsoft Windows Common Controls 6.0 (SP6)",
        "hint": "Install the VB6 SP6 common controls update, then regsvr32 MSCOMCTL.OCX.",
        "url": "https://learn.microsoft.com/troubleshoot/windows-client/shell-experience/common-controls-activex-control-registration",
    },
    "msflxgrd.ocx": {
        "package": "Microsoft FlexGrid Control 6.0",
        "hint": "Ship MSFLXGRD.OCX with the app and register it via regsvr32.",
        "url": "https://learn.microsoft.com/troubleshoot/windows-client/shell-experience/common-controls-activex-control-registration",
    },
    "richtx32.ocx": {
        "package": "Microsoft Rich Textbox Control 6.0",
        "hint": "Ship RICHTX32.OCX with the app and register it via regsvr32.",
        "url": "https://learn.microsoft.com/troubleshoot/windows-client/shell-experience/common-controls-activex-control-registration",
    },
    "tabctl32.ocx": {
        "package": "Microsoft Tabbed Dialog Control 6.0",
        "hint": "Ship TABCTL32.OCX with the app and register it via regsvr32.",
        "url": "https://learn.microsoft.com/troubleshoot/windows-client/shell-experience/common-controls-activex-control-registration",
    },
    "crpe32.dll": {
        "package": "Crystal Reports 8.5 print engine",
        "hint": "Install the matching Crystal Reports runtime that shipped with the app's vendor media.",
        "url": "https://www.sap.com/products/technology-platform/crystal-reports.html",
    },
    "msado15.dll": {
        "package": "Microsoft Data Access Components (ADO)",
        "hint": "Enable the legacy MDAC/ADO feature set; present on Windows but blocked in some hardened images.",
        "url": "https://learn.microsoft.com/previous-versions/windows/desktop/ms692502(v=vs.85)",
    },
    "sqlsrv32.dll": {
        "package": "ODBC SQL Server driver",
        "hint": "Install the Microsoft ODBC Driver for SQL Server.",
        "url": "https://learn.microsoft.com/sql/connect/odbc/download-odbc-driver-for-sql-server",
    },
}

# Import names that are never real files on disk: API sets are resolved through
# the schema in the registry, and these core DLLs are always loaded.
_ALWAYS_PRESENT_PREFIXES = ("api-ms-win-", "ext-ms-win-", "api-ms-onecore")
_ALWAYS_PRESENT = {
    "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll",
    "ole32.dll", "oleaut32.dll", "shlwapi.dll", "comdlg32.dll", "comctl32.dll",
    "ws2_32.dll", "winmm.dll", "version.dll", "imm32.dll", "uxtheme.dll",
    "msvcrt.dll", "ntdll.dll", "rpcrt4.dll", "setupapi.dll", "wininet.dll",
}

BINARY_SUFFIXES = (".exe", ".dll", ".ocx")


def _windows_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows")


def search_paths(app_dir: pathlib.Path, machine: str, extra: Iterable[pathlib.Path] = ()) -> List[pathlib.Path]:
    """Directories Windows searches, narrowed to the right bitness system folder."""
    win = _windows_dir()
    candidates = [app_dir]
    if machine == "pe32":
        candidates.append(win / "SysWOW64")
    candidates.append(win / "System32")
    candidates.extend(pathlib.Path(p) for p in extra)
    seen, out = set(), []
    for c in candidates:
        key = str(c).lower()
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _is_ignorable(name: str) -> bool:
    low = name.lower()
    return low in _ALWAYS_PRESENT or low.startswith(_ALWAYS_PRESENT_PREFIXES)


def audit_imports(
    imports: Iterable[str],
    machine: str,
    app_dir: pathlib.Path,
    extra_paths: Iterable[pathlib.Path] = (),
) -> Dict[str, Any]:
    """Resolve a single binary's import list; return found/missing details."""
    dirs = search_paths(app_dir, machine, extra_paths)
    found: List[str] = []
    missing: List[str] = []
    for raw in imports:
        name = raw.strip()
        if not name:
            continue
        if _is_ignorable(name):
            continue
        hit = None
        for d in dirs:
            if (d / name).is_file():
                hit = str(d / name)
                break
        if hit:
            found.append(name)
        elif name not in missing:
            missing.append(name)
    return {"found": found, "missing": missing, "searched": [str(d) for d in dirs]}


def _describe_missing(names: List[str]) -> List[Dict[str, str]]:
    out = []
    for name in names:
        entry = RUNTIME_CATALOG.get(name.lower())
        if entry:
            out.append({"dll": name, "package": entry["package"],
                        "hint": entry["hint"], "url": entry["url"], "known": True})
        else:
            out.append({"dll": name, "package": "unknown component",
                        "hint": "Not a known redistributable; ship the DLL from the vendor media "
                                "or repair the installation.", "url": "", "known": False})
    return out


def audit_dependencies(
    target: pathlib.Path,
    extra_paths: Iterable[pathlib.Path] = (),
) -> Dict[str, Any]:
    """Audit one executable or every EXE/DLL/OCX in a directory (non-recursive)."""
    target = pathlib.Path(target)
    if target.is_file():
        binaries = [target]
        app_dir = target.parent
    elif target.is_dir():
        binaries = sorted(p for p in target.iterdir() if p.suffix.lower() in BINARY_SUFFIXES)
        app_dir = target
    else:
        raise FileNotFoundError(f"target not found: {target}")

    if not binaries:
        return {"ok": True, "target": str(target), "binaries": [], "missing": [],
                "summary": "no EXE/DLL/OCX files to audit"}

    extra = [pathlib.Path(p) for p in extra_paths]
    per_binary: List[Dict[str, Any]] = []
    aggregate: Dict[str, List[str]] = {}
    machine_seen = set()

    for binary in binaries:
        try:
            meta = inspect_pe_metadata(binary)
        except Exception:
            meta = {}
        arch = meta.get("arch")
        if arch not in ("x86", "x64"):
            per_binary.append({"file": binary.name, "machine": None,
                               "imports": 0, "missing": [],
                               "note": "not a PE image, skipped"})
            continue
        machine = "pe32" if arch == "x86" else "pe64"
        machine_seen.add(machine)
        res = audit_imports(meta.get("imports", []), machine, app_dir, extra)
        per_binary.append({
            "file": binary.name,
            "machine": machine,
            "imports": len(res["found"]) + len(res["missing"]),
            "found": len(res["found"]),
            "missing": res["missing"],
        })
        for name in res["missing"]:
            aggregate.setdefault(name, []).append(binary.name)

    missing_report = []
    for name, users in sorted(aggregate.items()):
        detail = _describe_missing([name])[0]
        detail["required_by"] = users
        missing_report.append(detail)

    return {
        "ok": not missing_report,
        "target": str(target),
        "app_dir": str(app_dir),
        "search_paths": search_paths(app_dir, "pe32" if "pe32" in machine_seen else "pe64", extra),
        "binaries": per_binary,
        "missing": missing_report,
        "summary": ("all imported DLLs resolve" if not missing_report
                    else f"{len(missing_report)} missing component(s) across "
                         f"{len({u for v in aggregate.values() for u in v})} binary/binaries"),
    }
