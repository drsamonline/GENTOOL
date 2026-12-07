"""Windows shortcut (.lnk) generator that launches 32-bit apps through the runtime shim.

Uses IShellLinkW / IPersistFile through ctypes so the toolkit keeps zero third-party
dependencies; no pywin32 or comtypes install required.
"""

import ctypes
import ctypes.wintypes as wt
import pathlib
from typing import Any, Dict

ole32 = ctypes.WinDLL("ole32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32")

HRESULT = ctypes.c_long
COINIT_APARTMENTTHREADED = 0x2
CLSCTX_INPROC_SERVER = 0x1
SW_SHOWNORMAL = 1


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    def __init__(self, text: str | None = None) -> None:
        super().__init__()
        if text:
            ole32.CLSIDFromString(ctypes.c_wchar_p(text), ctypes.byref(self))


CLSID_SHELLLINK = GUID("{00021401-0000-0000-C000-000000000046}")
IID_ISHELLLINKW = GUID("{000214F9-0000-0000-C000-000000000046}")
IID_IPERSISTFILE = GUID("{0000010B-0000-0000-C000-000000000046}")

ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
ole32.CoInitializeEx.restype = HRESULT
ole32.CoCreateInstance.argtypes = [
    ctypes.POINTER(GUID),
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(GUID),
    ctypes.POINTER(ctypes.c_void_p),
]
ole32.CoCreateInstance.restype = HRESULT
ole32.CoUninitialize.argtypes = []
ole32.CoUninitialize.restype = None

# IShellLinkW vtable slots (after the three IUnknown slots).
SL_GET_PATH = 3
SL_SET_DESCRIPTION = 7
SL_GET_WORKING_DIRECTORY = 8
SL_SET_WORKING_DIRECTORY = 9
SL_GET_ARGUMENTS = 10
SL_SET_ARGUMENTS = 11
SL_GET_SHOW_CMD = 14
SL_SET_SHOW_CMD = 15
SL_GET_ICON_LOCATION = 16
SL_SET_ICON_LOCATION = 17
SL_SET_PATH = 20
SL_RELEASE = 2
PF_GET_CLASSID = 3
PF_SAVE = 6


def _vtbl_call(iface: ctypes.c_void_p, index: int, restype, *argtypes):
    """Bind one vtable slot of a raw COM interface pointer."""
    vtable = ctypes.cast(iface, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return proto(vtable[index])


def _check(hr: int, what: str) -> None:
    if hr < 0:
        raise OSError(f"{what} failed (HRESULT 0x{hr & 0xFFFFFFFF:08X})")


def create_shim_shortcut(
    target_exe: pathlib.Path,
    out_lnk: pathlib.Path | None = None,
    launcher_exe: pathlib.Path | None = None,
    shim_dll: pathlib.Path | None = None,
    app_args: str = "",
    icon: pathlib.Path | None = None,
    description: str = "",
) -> Dict[str, Any]:
    """Create a .lnk that runs target_exe through WinCompatLaunch32.exe + wincompat32.dll.

    Returns a summary dict describing the shortcut, launcher command line, and target.
    """
    target_exe = pathlib.Path(target_exe).resolve()
    if not target_exe.is_file():
        raise FileNotFoundError(f"Target executable not found: {target_exe}")

    launcher_exe = pathlib.Path(launcher_exe).resolve() if launcher_exe else target_exe.parent / "WinCompatLaunch32.exe"
    shim_dll = pathlib.Path(shim_dll).resolve() if shim_dll else launcher_exe.parent / "wincompat32.dll"
    if not launcher_exe.is_file():
        raise FileNotFoundError(f"WinCompatLaunch32.exe not found: {launcher_exe}")
    if not shim_dll.is_file():
        raise FileNotFoundError(f"wincompat32.dll not found: {shim_dll}")

    out_lnk = pathlib.Path(out_lnk) if out_lnk else target_exe.with_name(target_exe.stem + " (Shim).lnk")
    out_lnk = out_lnk.resolve()
    out_lnk.parent.mkdir(parents=True, exist_ok=True)
    if out_lnk.suffix.lower() != ".lnk":
        out_lnk = out_lnk.with_suffix(".lnk")

    arguments = f'--dll "{shim_dll}" --no-wait "{target_exe}"'
    if app_args.strip():
        arguments += " " + app_args.strip()

    hr = ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED)
    initialized = hr >= 0
    link = ctypes.c_void_p()
    persist = ctypes.c_void_p()
    try:
        _check(
            ole32.CoCreateInstance(
                ctypes.byref(CLSID_SHELLLINK), None, CLSCTX_INPROC_SERVER, ctypes.byref(IID_ISHELLLINKW), ctypes.byref(link)
            ),
            "CoCreateInstance(ShellLink)",
        )
        _check(
            _vtbl_call(link, SL_SET_PATH, HRESULT, wt.LPCWSTR)(link, str(launcher_exe)),
            "IShellLink::SetPath",
        )
        _check(
            _vtbl_call(link, SL_SET_ARGUMENTS, HRESULT, wt.LPCWSTR)(link, arguments),
            "IShellLink::SetArguments",
        )
        _check(
            _vtbl_call(link, SL_SET_WORKING_DIRECTORY, HRESULT, wt.LPCWSTR)(link, str(target_exe.parent)),
            "IShellLink::SetWorkingDirectory",
        )
        _check(_vtbl_call(link, SL_SET_SHOW_CMD, HRESULT, ctypes.c_int)(link, SW_SHOWNORMAL), "IShellLink::SetShowCmd")
        icon_path = pathlib.Path(icon).resolve() if icon else target_exe
        _check(
            _vtbl_call(link, SL_SET_ICON_LOCATION, HRESULT, wt.LPCWSTR, ctypes.c_int)(link, str(icon_path), 0),
            "IShellLink::SetIconLocation",
        )
        desc = description.strip() or f"Launch {target_exe.name} with wincompat32.dll"
        _check(
            _vtbl_call(link, SL_SET_DESCRIPTION, HRESULT, wt.LPCWSTR)(link, desc),
            "IShellLink::SetDescription",
        )
        _check(
            _vtbl_call(link, 0, HRESULT, ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p))(
                link, ctypes.byref(IID_IPERSISTFILE), ctypes.byref(persist)
            ),
            "QueryInterface(IPersistFile)",
        )
        _check(
            _vtbl_call(persist, PF_SAVE, HRESULT, wt.LPCWSTR, ctypes.c_int)(persist, str(out_lnk), 1),
            "IPersistFile::Save",
        )
    finally:
        for iface in (persist, link):
            if iface:
                try:
                    _vtbl_call(iface, SL_RELEASE, ctypes.c_ulong)(iface)
                except Exception:
                    pass
        if initialized:
            ole32.CoUninitialize()

    return {
        "shortcut": str(out_lnk),
        "launcher": str(launcher_exe),
        "shim_dll": str(shim_dll),
        "target": str(target_exe),
        "arguments": arguments,
    }
