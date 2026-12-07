"""External application-manifest synthesizer.

Legacy apps often refuse to start, or render blurry/mis-scaled, on Windows 10/11
because they carry no manifest: the OS then applies installer-detection heuristics
(forcing elevation for names like ``setup.exe``), lies about the OS version to
``GetVersionEx``, and renders DPI-unaware. Dropping a neutral ``<app>.exe.manifest``
next to the executable fixes those without patching or re-signing the binary - the
loader prefers an external manifest over an embedded one only when the embedded one
is absent, so we detect that case and warn instead of silently doing nothing.

Everything here is pure standard library and never mutates the EXE.
"""

from __future__ import annotations

import pathlib
from .fsutil import atomic_write
from xml.sax.saxutils import escape

# Microsoft's documented application-compatibility GUIDs.
SUPPORTED_OS_GUIDS = {
    "7": "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}",
    "8": "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}",
    "8.1": "{1f676c76-80e1-4239-95bb-83d0f6d0da78}",
    "10": "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}",
}
# "10" also covers Windows 11; there is no separate GUID.

EXECUTION_LEVELS = ("asInvoker", "highestAvailable", "requireAdministrator")
DPI_MODES = ("none", "true", "per-monitor")

_NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")


def _identity_name(executable: str | None) -> str:
    # PureWindowsPath, not Path: a manifest always describes a Windows PE, and on
    # a POSIX host Path does not treat "\\" as a separator, so
    # "C:\\Legacy App\\setup.exe" would yield the stem "C:\\Legacy App\\setup"
    # and an assembly identity of "Gentool.Compat.CLegacyAppsetup".
    stem = pathlib.PureWindowsPath(executable).stem if executable else "LegacyApp"
    clean = "".join(c for c in stem if c in _NAME_OK) or "LegacyApp"
    return f"Gentool.Compat.{clean}"


def build_manifest(
    executable: str | None = None,
    *,
    level: str = "asInvoker",
    dpi: str = "per-monitor",
    supported_os: tuple[str, ...] = ("7", "8", "8.1", "10"),
    ui_access: bool = False,
    long_path_aware: bool = True,
    active_code_page: bool = False,
    gdi_scaling: bool = False,
) -> str:
    """Return the manifest XML for ``executable`` (name is used for identity only)."""
    if level not in EXECUTION_LEVELS:
        raise ValueError(f"level must be one of {EXECUTION_LEVELS}, got {level!r}")
    if dpi not in DPI_MODES:
        raise ValueError(f"dpi must be one of {DPI_MODES}, got {dpi!r}")
    unknown = [v for v in supported_os if v not in SUPPORTED_OS_GUIDS]
    if unknown:
        raise ValueError(f"unsupported OS entries {unknown}; known: {sorted(SUPPORTED_OS_GUIDS)}")

    os_lines = "\n".join(
        f'      <supportedOS Id="{SUPPORTED_OS_GUIDS[v]}"/>' for v in supported_os
    )

    settings = []
    if dpi == "per-monitor":
        settings.append(
            '      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>\n'
            '      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>'
        )
    elif dpi == "true":
        settings.append(
            '      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>'
        )
    if long_path_aware:
        settings.append(
            '      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
        )
    # Both are opt-in: each changes process-wide behaviour that a legacy app may
    # depend on, so they are never written without being asked for.
    if active_code_page:
        # Windows 10 1903+. Makes the ANSI code page UTF-8, which fixes mojibake
        # in legacy apps on non-Western systems — and breaks any app that assumes
        # the old ANSI page, hence the opt-in.
        settings.append(
            '      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
        )
    if gdi_scaling:
        # Windows 10 1607+. Lets GDI scale a non-DPI-aware app's drawing to the
        # display, which is the only option when the app cannot be made aware.
        settings.append(
            '      <gdiScaling xmlns="http://schemas.microsoft.com/SMI/2017/WindowsSettings">true</gdiScaling>'
        )
    windows_settings = ""
    if settings:
        windows_settings = (
            '  <application xmlns="urn:schemas-microsoft-com:asm.v3">\n'
            "    <windowsSettings>\n" + "\n".join(settings) + "\n"
            "    </windowsSettings>\n"
            "  </application>\n"
        )

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n'
        f'  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" '
        f'name="{escape(_identity_name(executable))}" type="win32"/>\n'
        "  <description>Gentool compatibility manifest</description>\n"
        '  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">\n'
        "    <security>\n"
        "      <requestedPrivileges>\n"
        f'        <requestedExecutionLevel level="{level}" uiAccess="{str(ui_access).lower()}"/>\n'
        "      </requestedPrivileges>\n"
        "    </security>\n"
        "  </trustInfo>\n"
        '  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">\n'
        "    <application>\n"
        f"{os_lines}\n"
        "    </application>\n"
        "  </compatibility>\n"
        f"{windows_settings}"
        "</assembly>\n"
    )


def has_embedded_manifest(exe_path: pathlib.Path) -> bool | None:
    """True/False when pefile can tell, None when pefile is unavailable."""
    try:
        import pefile  # type: ignore
    except Exception:
        return None
    try:
        pe = pefile.PE(str(exe_path), fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
            )
            resources = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
            if resources is None:
                return False  # no resource section at all
            for entry in resources.entries or []:
                if entry.id == 24:  # RT_MANIFEST
                    for item in entry.directory.entries:
                        if item.directory.entries:
                            return True
        finally:
            pe.close()
        return False
    except Exception:
        return None


def synthesize_manifest(
    exe_path: pathlib.Path,
    out: pathlib.Path | None = None,
    *,
    level: str = "asInvoker",
    dpi: str = "per-monitor",
    supported_os: tuple[str, ...] = ("7", "8", "8.1", "10"),
    ui_access: bool = False,
    long_path_aware: bool = True,
    active_code_page: bool = False,
    gdi_scaling: bool = False,
    spoof_win7: bool = False,
    force: bool = False,
    dry_run: bool = False,
) -> dict:
    """Write ``<exe>.manifest`` (or ``out``) and report what was done.

    The target EXE is only read, never modified, so Authenticode signatures stay
    intact. Refuses to clobber an existing file unless ``force`` is set.
    """
    exe_path = pathlib.Path(exe_path)
    if not exe_path.is_file():
        raise FileNotFoundError(f"executable not found: {exe_path}")
    if out is None:
        out = exe_path.with_name(exe_path.name + ".manifest")
    out = pathlib.Path(out)

    if spoof_win7:
        # Listing only the 6.1 GUID makes GetVersionEx report Windows 7, which is
        # what shims relying on the classic "6.1.7601" check expect.
        supported_os = ("7",)

    xml = build_manifest(
        exe_path.name,
        level=level,
        dpi=dpi,
        supported_os=supported_os,
        ui_access=ui_access,
        long_path_aware=long_path_aware,
        active_code_page=active_code_page,
        gdi_scaling=gdi_scaling,
    )

    warnings = []
    embedded = has_embedded_manifest(exe_path)
    if embedded:
        warnings.append(
            "the EXE already carries an embedded manifest; Windows ignores the external one "
            "until the embedded resource is removed"
        )
    elif embedded is None:
        warnings.append("could not inspect the EXE for an embedded manifest (pefile unavailable)")

    if out.exists() and not force:
        raise FileExistsError(f"{out} already exists (use force=True to overwrite)")

    written = False
    if not dry_run:
        atomic_write(out, xml.replace("\n", "\r\n").encode("utf-8"))
        written = True

    return {
        "ok": True,
        "exe": str(exe_path),
        "manifest": str(out),
        "written": written,
        "level": level,
        "dpi": dpi,
        "supported_os": list(supported_os),
        "spoof_win7": spoof_win7,
        "bytes": len(xml),
        "warnings": warnings,
    }
