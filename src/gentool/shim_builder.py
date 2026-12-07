r"""Build pure native 32-bit x86 PE DLL (wincompat32.dll) with zero external C compiler.

All code inside wincompat32.dll is 100% position-independent (PIC via call $+5; pop reg)
with zero absolute relocation fixups, making it ASLR-safe across Windows 10/11 processes.

Hooks installed on USER32.dll / KERNEL32.dll IAT slots in the host EXE (and loaded MFC42 DLLs):
  1. EnableWindow       - prevents disabling top-level non-child app frames (WS_DISABLED)
  2. CreateWindowExA/W  - reparents hidden-owner popups to a visible owner & clamps offscreen coords
  3. GetLastActivePopup - ignores offscreen/invisible/zero-size popups so clicks aren't swallowed
  4. MoveWindow / SetWindowPos - clamps offscreen top-level parked coordinates back onto screen

The DPI and Windows-7 compatibility hooks are opt-in (default off) and read
`GENTOOL_SHIM_DPI`, `GENTOOL_SHIM_METRICS` and `GENTOOL_SHIM_SPOOF_WIN7` from the
injected process environment. Any value other than empty or "0" enables the hook:
  5. SetProcessDPIAware - returns TRUE without registering DPI awareness (legacy bitmap scaling)
  6. GetSystemMetrics   - reports 1024x768 for SM_CXSCREEN/SM_CYSCREEN and legacy scroll metrics
  7. GetVersionExA / GetVersion - report Windows 7 6.1.7601
  8. RegCreateKeyExA/W, RegOpenKeyExA/W - redirect HKLM\\Software to HKCU (opt-in)

The HKLM-to-HKCU redirect reads `GENTOOL_SHIM_HKCU` and only rewrites keys whose
subkey starts with `Software\` (case-insensitive); all other registry access is
passed through untouched.

The core hook set is configurable through `GENTOOL_SHIM_FLAGS` or a `wincompat.ini`
next to the host EXE (see docs/RUNTIME_SHIM.md), so individual fixes can be disabled
when they interfere with an application.

Optional JSONL telemetry (`Telemetry=1` / `GENTOOL_SHIM_TELEMETRY=1`) appends one
JSON object per intercepted call to `GENTOOL_SHIM_LOG`, or to `wincompat32.jsonl`
beside the host EXE when that variable is unset. The writer is best-effort: a
failed open disables logging for the process instead of raising inside a hook.
"""

import pathlib
import struct
from .fsutil import atomic_write
from typing import Dict, List


IMAGE_BASE = 0x67100000

# RVA Layout:
#   0x1000 (.text,  0x2000 reserved) - PIC code
#   0x3000 (.rdata, 0x0800) - Imports, Exports, Strings, flag table
#   0x4000 (.data,  0x0800) - Saved originals, flags, env/INI buffers
RVA_TEXT = 0x1000
RVA_RDATA = 0x3000
RVA_DATA = 0x4000


def _build_rdata(export_rvas: Dict[str, int]):
    """Construct .rdata containing KERNEL32/USER32 IATs, ILTs, exports, and ASCII strings.

    Layout is allocated sequentially so adding an import or string can never
    silently overwrite another (the previous fixed offsets did exactly that):
      0x000  KERNEL32 IAT/ILT
      0x040  USER32 IAT/ILT
      0x080  IMAGE_IMPORT_DESCRIPTOR[2]
      0x0B0  IMAGE_EXPORT_DIRECTORY
      0x0E0  export address / name / ordinal tables
      0x120+ DLL names, API names and env-var names
      then   IMAGE_IMPORT_BY_NAME hint/name entries
    """
    rdata = bytearray(0x0800)

    def put(off: int, data: bytes) -> int:
        rdata[off : off + len(data)] = data
        return RVA_RDATA + off

    k32_funcs = [
        b"GetModuleHandleA",
        b"GetProcAddress",
        b"VirtualProtect",
        b"OutputDebugStringA",
        b"GetEnvironmentVariableA",
        b"GetModuleFileNameA",
        b"CreateFileA",
        b"ReadFile",
        b"CloseHandle",
        b"WriteFile",
        b"GetTickCount",
        b"GetCurrentProcessId",
    ]
    u32_funcs = [
        b"GetWindowLongA",
        b"IsWindowVisible",
        b"GetWindow",
        b"GetWindowRect",
        b"GetClassNameA",
        b"GetParent",
        b"IsWindowEnabled",
    ]

    k32_ilt = 0x000
    u32_ilt = 0x040
    desc_off = 0x080
    exp_dir = 0x0B0
    exp_func = 0x0E0
    exp_name = 0x0F0
    exp_ord = 0x100
    cursor = [0x120]

    def add_str(raw: bytes) -> int:
        rva = put(cursor[0], raw)
        cursor[0] += len(raw)
        return rva

    p_k32_name = add_str(b"KERNEL32.dll\x00")
    p_u32_name = add_str(b"USER32.dll\x00")
    p_dll_name = add_str(b"wincompat32.dll\x00")

    strings = {
        "str_user32": p_u32_name,
        "str_kernel32": p_k32_name,
        "str_mfc42": add_str(b"mfc42.dll\x00"),
        "str_mfc42u": add_str(b"mfc42u.dll\x00"),
        "fn_EnableWindow": add_str(b"EnableWindow\x00"),
        "fn_CreateWindowExA": add_str(b"CreateWindowExA\x00"),
        "fn_CreateWindowExW": add_str(b"CreateWindowExW\x00"),
        "fn_GetLastActivePopup": add_str(b"GetLastActivePopup\x00"),
        "fn_MoveWindow": add_str(b"MoveWindow\x00"),
        "fn_SetWindowPos": add_str(b"SetWindowPos\x00"),
        "fn_IsDialogMessageA": add_str(b"IsDialogMessageA\x00"),
        "str_dialog_class": add_str(b"#32770\x00"),
        "fn_SetProcessDPIAware": add_str(b"SetProcessDPIAware\x00"),
        "fn_GetSystemMetrics": add_str(b"GetSystemMetrics\x00"),
        "fn_GetVersionExA": add_str(b"GetVersionExA\x00"),
        "fn_GetVersion": add_str(b"GetVersion\x00"),
        "env_dpi": add_str(b"GENTOOL_SHIM_DPI\x00"),
        "env_metrics": add_str(b"GENTOOL_SHIM_METRICS\x00"),
        "env_win7": add_str(b"GENTOOL_SHIM_SPOOF_WIN7\x00"),
        "env_hkcu": add_str(b"GENTOOL_SHIM_HKCU\x00"),
        "str_advapi32": add_str(b"advapi32.dll\x00"),
        "fn_RegCreateKeyExA": add_str(b"RegCreateKeyExA\x00"),
        "fn_RegCreateKeyExW": add_str(b"RegCreateKeyExW\x00"),
        "fn_RegOpenKeyExA": add_str(b"RegOpenKeyExA\x00"),
        "fn_RegOpenKeyExW": add_str(b"RegOpenKeyExW\x00"),
        "env_flags": add_str(b"GENTOOL_SHIM_FLAGS\x00"),
        "ini_name": add_str(b"wincompat.ini\x00"),
        "dbg_attached": add_str(b"[gentool] wincompat32 attached\n\x00"),
        "author_sig": add_str(b"Author: Dr. Sohil Momin, BHMS\x00"),
        # JSONL telemetry: fixed fragments plus the event names recorded by hooks.
        "env_telemetry": add_str(b"GENTOOL_SHIM_TELEMETRY\x00"),
        "env_log": add_str(b"GENTOOL_SHIM_LOG\x00"),
        "log_filename": add_str(b"wincompat32.jsonl\x00"),
        "log_prefix": add_str(b'{"t":\x00'),
        "log_pid": add_str(b',"p":\x00'),
        "log_event": add_str(b',"e":"\x00'),
        "log_quote": add_str(b'"\x00'),
        "log_a": add_str(b',"a":\x00'),
        "log_b": add_str(b',"b":\x00'),
        "log_tail": add_str(b"}\n\x00"),
        "ev_attach": add_str(b"attach\x00"),
        "ev_enable_window": add_str(b"enable_window\x00"),
        "ev_clamp_create": add_str(b"clamp_create\x00"),
        "ev_move_window": add_str(b"move_window\x00"),
        "ev_set_window_pos": add_str(b"set_window_pos\x00"),
        "ev_popup_zorder": add_str(b"popup_zorder\x00"),
        "ev_modeless_esc": add_str(b"modeless_esc\x00"),
        "ev_spoof_win7": add_str(b"spoof_win7\x00"),
        "ev_reg_hkcu": add_str(b"reg_hkcu\x00"),
    }

    # Export directory + tables are placed in their fixed slots; export names are
    # appended to the string pool so they cannot collide with API names.
    exp_names = sorted(export_rvas.keys())
    if exp_names:
        for i, name in enumerate(exp_names):
            nrva = add_str(name.encode("ascii") + b"\x00")
            struct.pack_into("<I", rdata, exp_func + i * 4, export_rvas[name])
            struct.pack_into("<I", rdata, exp_name + i * 4, nrva)
            struct.pack_into("<H", rdata, exp_ord + i * 2, i)
        struct.pack_into(
            "<IIHHIIIIIII",
            rdata,
            exp_dir,
            0, 0, 0, 0,
            p_dll_name,
            1,
            len(exp_names),
            len(exp_names),
            RVA_RDATA + exp_func,
            RVA_RDATA + exp_name,
            RVA_RDATA + exp_ord,
        )

    k32_hints = []
    for fn in k32_funcs:
        if cursor[0] % 2:
            cursor[0] += 1
        k32_hints.append(put(cursor[0], b"\x00\x00" + fn + b"\x00"))
        cursor[0] += 2 + len(fn) + 1

    u32_hints = []
    for fn in u32_funcs:
        if cursor[0] % 2:
            cursor[0] += 1
        u32_hints.append(put(cursor[0], b"\x00\x00" + fn + b"\x00"))
        cursor[0] += 2 + len(fn) + 1

    for i, r in enumerate(k32_hints):
        struct.pack_into("<I", rdata, k32_ilt + i * 4, r)
    for i, r in enumerate(u32_hints):
        struct.pack_into("<I", rdata, u32_ilt + i * 4, r)

    # Import descriptors (OriginalFirstThunk == FirstThunk: loader resolves in place)
    struct.pack_into("<IIIII", rdata, desc_off, RVA_RDATA + k32_ilt, 0, 0, p_k32_name, RVA_RDATA + k32_ilt)
    struct.pack_into("<IIIII", rdata, desc_off + 20, RVA_RDATA + u32_ilt, 0, 0, p_u32_name, RVA_RDATA + u32_ilt)

    # Flag-name table (name offset/len -> byte offset in .data) and the packed
    # name blob. Absolute pointers are avoided so .rdata needs no relocations.
    flag_table_off = 0x600
    flag_blob_off = 0x640
    flag_names = (
        (b"FixEnableWindow", 0x60),
        (b"FixOffscreenCoords", 0x64),
        (b"FixHiddenOwner", 0x68),
        (b"FixPopupZOrder", 0x6C),
        (        b"FixModelessEsc", 0x70),
        (b"Telemetry", 0x74),
        (b"SpoofWin7", 0x4C),
        (b"DpiAware", 0x44),
        (b"ScreenMetrics", 0x48),
        (b"RegistryHKCU", 0x50),
    )
    assert cursor[0] <= flag_table_off, f".rdata strings collide with flag table: {cursor[0]}"
    blob = bytearray()
    for idx, (name, slot) in enumerate(flag_names):
        struct.pack_into("<HBB", rdata, flag_table_off + idx * 4, len(blob), len(name), slot)
        blob += name + b"\x00"
    struct.pack_into("<HBB", rdata, flag_table_off + len(flag_names) * 4, 0, 0, 0)
    assert flag_blob_off + len(blob) <= 0x800, f".rdata flag names overflow: {len(blob)}"
    rdata[flag_blob_off : flag_blob_off + len(blob)] = blob
    strings["flag_table"] = RVA_RDATA + flag_table_off
    strings["flag_blob"] = RVA_RDATA + flag_blob_off

    assert cursor[0] <= 0x800, f".rdata overflow: {cursor[0]}"

    iat = {
        "GetModuleHandleA": RVA_RDATA + k32_ilt + 0x00,
        "GetProcAddress": RVA_RDATA + k32_ilt + 0x04,
        "VirtualProtect": RVA_RDATA + k32_ilt + 0x08,
        "OutputDebugStringA": RVA_RDATA + k32_ilt + 0x0C,
        "GetEnvironmentVariableA": RVA_RDATA + k32_ilt + 0x10,
        "GetModuleFileNameA": RVA_RDATA + k32_ilt + 0x14,
        "CreateFileA": RVA_RDATA + k32_ilt + 0x18,
        "ReadFile": RVA_RDATA + k32_ilt + 0x1C,
        "CloseHandle": RVA_RDATA + k32_ilt + 0x20,
        "WriteFile": RVA_RDATA + k32_ilt + 0x24,
        "GetTickCount": RVA_RDATA + k32_ilt + 0x28,
        "GetCurrentProcessId": RVA_RDATA + k32_ilt + 0x2C,
        "GetWindowLongA": RVA_RDATA + u32_ilt + 0x00,
        "IsWindowVisible": RVA_RDATA + u32_ilt + 0x04,
        "GetWindow": RVA_RDATA + u32_ilt + 0x08,
        "GetWindowRect": RVA_RDATA + u32_ilt + 0x0C,
        "GetClassNameA": RVA_RDATA + u32_ilt + 0x10,
        "GetParent": RVA_RDATA + u32_ilt + 0x14,
        "IsWindowEnabled": RVA_RDATA + u32_ilt + 0x18,
    }
    return rdata, iat, strings


def _emit_pic_base(code: bytearray) -> int:
    """Emit `call $+5; pop ebx` and return the RVA that ebx points to."""
    code.extend(b"\xe8\x00\x00\x00\x00")
    base_rva = RVA_TEXT + len(code)
    code.append(0x5B)  # pop ebx
    return base_rva


def _build_text(iat: Dict[str, int], strings: Dict[str, int]):
    """Assemble all PIC hooks, IAT patcher, and DllMain into .text."""
    code = bytearray()
    labels: Dict[str, int] = {}
    fixups_rel32: List[tuple] = []  # (patch_off, target_label)

    # .data slots for saved original pointers, feature flags and the env buffer
    DATA_ORIG = {
        "EnableWindow": RVA_DATA + 0x00,
        "CreateWindowExA": RVA_DATA + 0x04,
        "CreateWindowExW": RVA_DATA + 0x08,
        "GetLastActivePopup": RVA_DATA + 0x0C,
        "MoveWindow": RVA_DATA + 0x10,
        "SetWindowPos": RVA_DATA + 0x14,
        "SetProcessDPIAware": RVA_DATA + 0x18,
        "GetSystemMetrics": RVA_DATA + 0x1C,
        "GetVersionExA": RVA_DATA + 0x20,
        "GetVersion": RVA_DATA + 0x24,
        "RegCreateKeyExA": RVA_DATA + 0x28,
        "RegCreateKeyExW": RVA_DATA + 0x2C,
        "RegOpenKeyExA": RVA_DATA + 0x30,
        "RegOpenKeyExW": RVA_DATA + 0x34,
        "IsDialogMessageA": RVA_DATA + 0x38,
    }
    DATA_INIT_FLAG = RVA_DATA + 0x40
    DATA_FLAG_DPI = RVA_DATA + 0x44
    DATA_FLAG_METRICS = RVA_DATA + 0x48
    DATA_FLAG_WIN7 = RVA_DATA + 0x4C
    DATA_FLAG_HKCU = RVA_DATA + 0x50
    DATA_FLAG_EW = RVA_DATA + 0x60
    DATA_FLAG_OFFSCREEN = RVA_DATA + 0x64
    DATA_FLAG_HIDDEN = RVA_DATA + 0x68
    DATA_FLAG_POPUP = RVA_DATA + 0x6C  # reserved for the Z-order keeper
    DATA_FLAG_MODELESS = RVA_DATA + 0x70  # reserved for the modeless dialog guard
    DATA_ENV_BUF = RVA_DATA + 0x80  # 64-byte per-hook env destination
    DATA_CLASS_BUF = RVA_DATA + 0xC0  # 64-byte GetClassNameA destination
    DATA_CONFIG_BUF = RVA_DATA + 0x100  # 0x400 bytes: env/INI text
    DATA_PATH_BUF = RVA_DATA + 0x500  # 0x2F0 bytes: host EXE path + wincompat.ini
    DATA_FLAG_TELEMETRY = RVA_DATA + 0x74
    DATA_LOG_HANDLE = RVA_DATA + 0x7F0  # 0=untried, -1=disabled, else append handle
    DATA_BYTES_READ = RVA_DATA + 0x7FC

    def mark(name: str):
        labels[name] = RVA_TEXT + len(code)

    def call_iat(ebx_base: int, target_rva: int):
        # call dword ptr [ebx + disp32] -> ff 93 <disp32>
        code.extend(b"\xff\x93" + struct.pack("<i", target_rva - ebx_base))

    def mov_eax_slot(ebx_base: int, target_rva: int):
        # mov eax, dword ptr [ebx + disp32] -> 8b 83 <disp32>
        code.extend(b"\x8b\x83" + struct.pack("<i", target_rva - ebx_base))

    def jmp_slot(ebx_base: int, target_rva: int):
        # jmp dword ptr [ebx + disp32] -> ff a3 <disp32>
        code.extend(b"\xff\xa3" + struct.pack("<i", target_rva - ebx_base))

    def lea_ecx(ebx_base: int, target_rva: int):
        # lea ecx, [ebx + disp32] -> 8d 8b <disp32>
        code.extend(b"\x8d\x8b" + struct.pack("<i", target_rva - ebx_base))

    def lea_eax(ebx_base: int, target_rva: int):
        # lea eax, [ebx + disp32] -> 8d 83 <disp32>
        code.extend(b"\x8d\x83" + struct.pack("<i", target_rva - ebx_base))

    def lea_esi(ebx_base: int, target_rva: int):
        # lea esi, [ebx + disp32] -> 8d b3 <disp32>
        code.extend(b"\x8d\xb3" + struct.pack("<i", target_rva - ebx_base))

    def rel32_call(target_label: str):
        code.append(0xE8)
        fixups_rel32.append((len(code), target_label))
        code.extend(b"\x00\x00\x00\x00")

    def jcc32(opcode2: bytes, target_label: str):
        code.extend(opcode2)
        fixups_rel32.append((len(code), target_label))
        code.extend(b"\x00\x00\x00\x00")

    def jmp32(target_label: str):
        code.append(0xE9)
        fixups_rel32.append((len(code), target_label))
        code.extend(b"\x00\x00\x00\x00")

    # ------------------------------------------------------------------
    # Telemetry helpers (opt-in; default off, so the hooks stay silent).
    # CopyStr: esi -> NUL-terminated literal, edi -> destination (advanced).
    # AppendUInt: eax value -> decimal at edi (advanced); clobbers eax/ecx/edx/esi.
    # Both preserve ebx so hook bodies can call them with the PIC base live.
    # ------------------------------------------------------------------
    mark("CopyStr")
    mark("CS_Loop")
    code.extend(b"\x8a\x06")  # mov al, [esi]
    code.extend(b"\x84\xc0")  # test al, al
    jcc32(b"\x0f\x84", "CS_Done")
    code.extend(b"\x88\x07")  # mov [edi], al
    code.extend(b"\x46\x47")  # inc esi; inc edi
    jmp32("CS_Loop")
    mark("CS_Done")
    code.extend(b"\xc3")  # ret

    mark("AppendUInt")
    code.extend(b"\x56\x52")  # push esi; push edx
    code.extend(b"\x83\xec\x10")  # sub esp, 16 (backwards digit scratch)
    code.extend(b"\x8d\x74\x24\x10")  # lea esi, [esp+16] (one past scratch end)
    code.extend(b"\xb9\x0a\x00\x00\x00")  # mov ecx, 10
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "AU_Zero")
    mark("AU_Loop")
    code.extend(b"\x33\xd2")  # xor edx, edx
    code.extend(b"\xf7\xf1")  # div ecx -> eax quotient, edx remainder
    code.extend(b"\x80\xc2\x30")  # add dl, '0'
    code.extend(b"\x4e")  # dec esi
    code.extend(b"\x88\x16")  # mov [esi], dl
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x85", "AU_Loop")
    code.extend(b"\x8d\x4c\x24\x10")  # lea ecx, [esp+16] (scratch end)
    mark("AU_Copy")
    code.extend(b"\x8a\x06")  # mov al, [esi]
    code.extend(b"\x88\x07")  # mov [edi], al
    code.extend(b"\x46\x47")  # inc esi; inc edi
    code.extend(b"\x3b\xf1")  # cmp esi, ecx
    jcc32(b"\x0f\x82", "AU_Copy")
    jmp32("AU_Fin")
    mark("AU_Zero")
    code.extend(b"\xc6\x07\x30")  # mov byte [edi], '0'
    code.extend(b"\x47")  # inc edi
    mark("AU_Fin")
    code.extend(b"\x83\xc4\x10")  # add esp, 16
    code.extend(b"\x5a\x5e\xc3")  # pop edx; pop esi; ret

    # ------------------------------------------------------------------
    # GtLogOpen() -> eax handle (or -1). Builds GENTOOL_SHIM_LOG when set,
    # otherwise <host EXE dir>\wincompat32.jsonl, then opens it for append.
    # Preserves ebx/esi/edi.
    # ------------------------------------------------------------------
    mark("GtLogOpen")
    code.extend(b"\x53\x56\x57")  # push ebx; push esi; push edi
    b = _emit_pic_base(code)
    code.extend(b"\x68\xf0\x02\x00\x00")  # push 0x2F0
    lea_eax(b, DATA_PATH_BUF)
    code.extend(b"\x50")  # push buf
    lea_eax(b, strings["env_log"])
    code.extend(b"\x50")  # push name
    call_iat(b, iat["GetEnvironmentVariableA"])
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x85", "GLO_Open")
    # No override: derive the path from GetModuleFileNameA(NULL, ...).
    lea_eax(b, DATA_PATH_BUF)
    code.extend(b"\x8b\xf8")  # mov edi, eax
    code.extend(b"\x68\xf0\x02\x00\x00")  # push 0x2F0
    code.extend(b"\x57")  # push edi
    code.extend(b"\x6a\x00")  # push NULL
    call_iat(b, iat["GetModuleFileNameA"])
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "GLO_Fail")
    code.extend(b"\x8d\x34\x07")  # lea esi, [edi+eax] (end of path)
    mark("GLO_Back")
    code.extend(b"\x3b\xf7")  # cmp esi, edi
    jcc32(b"\x0f\x86", "GLO_Fail")
    code.extend(b"\x4e")  # dec esi
    code.extend(b"\x8a\x06")  # mov al, [esi]
    code.extend(b"\x3c\x5c")  # cmp al, '\\'
    jcc32(b"\x0f\x84", "GLO_Join")
    code.extend(b"\x3c\x2f")  # cmp al, '/'
    jcc32(b"\x0f\x85", "GLO_Back")
    mark("GLO_Join")
    code.extend(b"\x46")  # inc esi (keep the separator)
    lea_eax(b, strings["log_filename"])
    code.extend(b"\xb9\x12\x00\x00\x00")  # mov ecx, 18 (17 chars + NUL)
    mark("GLO_Copy")
    code.extend(b"\x8a\x10")  # mov dl, [eax]
    code.extend(b"\x88\x16")  # mov [esi], dl
    code.extend(b"\x84\xd2")  # test dl, dl
    jcc32(b"\x0f\x84", "GLO_Open")
    code.extend(b"\x40\x46\x49")  # inc eax; inc esi; dec ecx
    jcc32(b"\x0f\x85", "GLO_Copy")
    mark("GLO_Open")
    # CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ|WRITE, NULL, OPEN_ALWAYS, NORMAL, NULL)
    code.extend(b"\x68\x00\x00\x00\x00")  # push NULL (template)
    code.extend(b"\x68\x80\x00\x00\x00")  # push FILE_ATTRIBUTE_NORMAL
    code.extend(b"\x6a\x04")  # push OPEN_ALWAYS
    code.extend(b"\x6a\x00")  # push NULL (security)
    code.extend(b"\x6a\x03")  # push FILE_SHARE_READ|FILE_SHARE_WRITE
    code.extend(b"\x6a\x04")  # push FILE_APPEND_DATA
    lea_eax(b, DATA_PATH_BUF)
    code.extend(b"\x50")  # push path
    call_iat(b, iat["CreateFileA"])
    code.extend(b"\x83\xf8\xff")  # cmp eax, INVALID_HANDLE_VALUE
    jcc32(b"\x0f\x85", "GLO_Store")
    mark("GLO_Fail")
    code.extend(b"\xb8\xff\xff\xff\xff")  # mov eax, -1 (disable for this process)
    mark("GLO_Store")
    code.extend(b"\x89\x83" + struct.pack("<i", DATA_LOG_HANDLE - b))
    code.extend(b"\x5f\x5e\x5b\xc3")  # pop edi/esi/ebx; ret

    # ------------------------------------------------------------------
    # GtLog(name, a, b) - append one JSONL record. stdcall 3 args, preserves
    # ebx/esi/edi; returns immediately when telemetry is off or unopenable.
    # ------------------------------------------------------------------
    mark("GtLog")
    code.extend(b"\x55\x89\xe5")  # push ebp; mov ebp, esp
    code.extend(b"\x53\x56\x57")  # push ebx; push esi; push edi
    code.extend(b"\x81\xec\x18\x01\x00\x00")  # sub esp, 0x118 (line buf + written)
    b = _emit_pic_base(code)
    mov_eax_slot(b, DATA_FLAG_TELEMETRY)
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "GT_Done")
    mov_eax_slot(b, DATA_LOG_HANDLE)
    code.extend(b"\x83\xf8\x00")  # cmp eax, 0
    jcc32(b"\x0f\x85", "GT_Have")
    rel32_call("GtLogOpen")
    mov_eax_slot(b, DATA_LOG_HANDLE)
    mark("GT_Have")
    code.extend(b"\x83\xf8\x00")  # cmp eax, 0
    jcc32(b"\x0f\x8e", "GT_Done")
    code.extend(b"\x8d\x3c\x24")  # lea edi, [esp] (line buffer)
    lea_esi(b, strings["log_prefix"])
    rel32_call("CopyStr")
    call_iat(b, iat["GetTickCount"])
    rel32_call("AppendUInt")
    lea_esi(b, strings["log_pid"])
    rel32_call("CopyStr")
    call_iat(b, iat["GetCurrentProcessId"])
    rel32_call("AppendUInt")
    lea_esi(b, strings["log_event"])
    rel32_call("CopyStr")
    code.extend(b"\x8b\x75\x08")  # mov esi, [ebp+8] (event name)
    rel32_call("CopyStr")
    lea_esi(b, strings["log_quote"])
    rel32_call("CopyStr")
    lea_esi(b, strings["log_a"])
    rel32_call("CopyStr")
    code.extend(b"\x8b\x45\x0c")  # mov eax, [ebp+12] (a)
    rel32_call("AppendUInt")
    lea_esi(b, strings["log_b"])
    rel32_call("CopyStr")
    code.extend(b"\x8b\x45\x10")  # mov eax, [ebp+16] (b)
    rel32_call("AppendUInt")
    lea_esi(b, strings["log_tail"])
    rel32_call("CopyStr")
    # WriteFile(handle, buf, edi-esp, &written, NULL); append access set the offset.
    code.extend(b"\x89\xfa")  # mov edx, edi
    code.extend(b"\x2b\xd4")  # sub edx, esp
    mov_eax_slot(b, DATA_LOG_HANDLE)
    code.extend(b"\x6a\x00")  # push NULL (overlapped)
    code.extend(b"\x8d\x8c\x24\x04\x01\x00\x00")  # lea ecx, [esp+0x104] (&written)
    code.extend(b"\x51\x52")  # push &written; push length
    code.extend(b"\x8d\x4c\x24\x0c")  # lea ecx, [esp+12] (line buffer)
    code.extend(b"\x51\x50")  # push buffer; push handle
    call_iat(b, iat["WriteFile"])  # stdcall: the callee pops the 20 argument bytes
    mark("GT_Done")
    code.extend(b"\x81\xc4\x18\x01\x00\x00")  # add esp, 0x118
    code.extend(b"\x5f\x5e\x5b\x5d")  # pop edi/esi/ebx/ebp
    code.extend(b"\xc2\x0c\x00")  # ret 12

    # ------------------------------------------------------------------
    # Helper: ClampCoord(int val) -> eax (if val >= 3200 || val <= -3200 => 100)
    # stdcall 1 arg [esp+4]
    # ------------------------------------------------------------------
    mark("ClampCoord")
    code.extend(b"\x8b\x44\x24\x04")  # mov eax, [esp+4]
    code.extend(b"\x3d\x80\x0c\x00\x00")  # cmp eax, 3200
    jcc32(b"\x0f\x8d", "ClampHit")  # jge ClampHit
    code.extend(b"\x3d\x80\xf3\xff\xff")  # cmp eax, -3200
    jcc32(b"\x0f\x8e", "ClampHit")  # jle ClampHit
    code.extend(b"\xc2\x04\x00")  # ret 4
    mark("ClampHit")
    code.extend(b"\xb8\x64\x00\x00\x00")  # mov eax, 100
    code.extend(b"\xc2\x04\x00")  # ret 4

    # ------------------------------------------------------------------
    # 1. Hook_EnableWindow(HWND hWnd, BOOL bEnable) -> [esp+4], [esp+8]
    # ------------------------------------------------------------------
    mark("Hook_EnableWindow")
    code.extend(b"\x53")  # push ebx
    b = _emit_pic_base(code)
    code.extend(b"\x83\x7c\x24\x0c\x00")  # cmp dword ptr [esp+12], 0 (bEnable)
    jcc32(b"\x0f\x85", "EW_Pass")  # jne EW_Pass
    code.extend(b"\x6a\xf0")  # push -16 (GWL_STYLE)
    code.extend(b"\xff\x74\x24\x0c")  # push [esp+12] (hWnd)
    call_iat(b, iat["GetWindowLongA"])
    code.extend(b"\xa9\x00\x00\x00\x40")  # test eax, 0x40000000 (WS_CHILD)
    jcc32(b"\x0f\x85", "EW_Pass")  # jne EW_Pass (child windows behave normally)
    # Record the block (telemetry is a no-op unless enabled at attach time).
    lea_eax(b, strings["ev_enable_window"])
    code.extend(b"\x6a\x00")  # push 0 (b)
    code.extend(b"\xff\x74\x24\x0c")  # push [esp+12] (hWnd) -> a
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    # Block disabling top-level frame window: pop ebx; xor eax, eax; ret 8
    code.extend(b"\x5b\x33\xc0\xc2\x08\x00")
    mark("EW_Pass")
    mov_eax_slot(b, DATA_ORIG["EnableWindow"])
    code.extend(b"\x5b\xff\xe0")  # pop ebx; jmp eax

    # ------------------------------------------------------------------
    # 2. Shared helper for CreateWindowExA / CreateWindowExW:
    #    SanitizeCreateArgs(DWORD* pFrame) where pFrame points to [ret][dwExStyle]...[x][y]...[hWndParent]
    #    Offsets from pFrame: +0x10=dwStyle, +0x14=X, +0x18=Y, +0x24=hWndParent
    #    stdcall 1 arg
    # ------------------------------------------------------------------
    mark("SanitizeCreateArgs")
    code.extend(b"\x53\x56")  # push ebx; push esi (esp shifted +8 -> pFrame=[esp+12])
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x0c")  # mov esi, [esp+12] (pFrame)
    code.extend(b"\xf7\x46\x10\x00\x00\x00\x40")  # test dword ptr [esi+0x10], 0x40000000 (WS_CHILD)
    jcc32(b"\x0f\x85", "SCA_Done")
    # Clamp X ([esi+0x14]) & Y ([esi+0x18])
    code.extend(b"\xff\x76\x14")  # push [esi+0x14]
    rel32_call("ClampCoord")
    code.extend(b"\x89\x46\x14")  # mov [esi+0x14], eax
    code.extend(b"\xff\x76\x18")  # push [esi+0x18]
    rel32_call("ClampCoord")
    code.extend(b"\x89\x46\x18")  # mov [esi+0x18], eax
    lea_eax(b, strings["ev_clamp_create"])
    code.extend(b"\xff\x76\x18")  # push Y (b)
    code.extend(b"\xff\x76\x14")  # push X (a)
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    # Walk hidden owner on hWndParent ([esi+0x24])
    code.extend(b"\x8b\x46\x24")  # mov eax, [esi+0x24]
    mark("SCA_OwnerLoop")
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "SCA_Done")
    code.extend(b"\x50\x50")  # push eax; push eax
    call_iat(b, iat["IsWindowVisible"])
    code.extend(b"\x85\xc0\x58")  # test eax, eax; pop eax
    jcc32(b"\x0f\x85", "SCA_SetOwner")  # visible -> update owner
    code.extend(b"\x6a\x04\x50")  # push GW_OWNER(4); push eax
    call_iat(b, iat["GetWindow"])
    jmp32("SCA_OwnerLoop")
    mark("SCA_SetOwner")
    code.extend(b"\x89\x46\x24")  # mov [esi+0x24], eax
    mark("SCA_Done")
    code.extend(b"\x5e\x5b\xc2\x04\x00")  # pop esi; pop ebx; ret 4

    mark("Hook_CreateWindowExA")
    code.extend(b"\x8d\x44\x24\x00")  # lea eax, [esp]
    code.extend(b"\x50")  # push eax
    rel32_call("SanitizeCreateArgs")
    code.extend(b"\x53")
    b = _emit_pic_base(code)
    mov_eax_slot(b, DATA_ORIG["CreateWindowExA"])
    code.extend(b"\x5b\xff\xe0")

    mark("Hook_CreateWindowExW")
    code.extend(b"\x8d\x44\x24\x00")
    code.extend(b"\x50")
    rel32_call("SanitizeCreateArgs")
    code.extend(b"\x53")
    b = _emit_pic_base(code)
    mov_eax_slot(b, DATA_ORIG["CreateWindowExW"])
    code.extend(b"\x5b\xff\xe0")

    # ------------------------------------------------------------------
    # 3. Hook_GetLastActivePopup(HWND hWnd) -> [esp+4]
    #    Suppresses offscreen / invisible / empty popups so clicks reach main frame
    # ------------------------------------------------------------------
    mark("Hook_GetLastActivePopup")
    code.extend(b"\x53\x56")  # push ebx; push esi (esp shifted +8 -> hWnd=[esp+12])
    code.extend(b"\x83\xec\x10")  # sub esp, 16 (RECT at [esp]) -> hWnd=[esp+28]
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x1c")  # mov esi, [esp+28] (hWnd)
    code.extend(b"\x56")  # push hWnd
    call_iat(b, DATA_ORIG["GetLastActivePopup"])
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "GLAP_RetSelf")
    code.extend(b"\x3b\xc6")  # cmp eax, esi
    jcc32(b"\x0f\x84", "GLAP_RetEax")
    code.extend(b"\x50\x50")  # push eax; push eax
    call_iat(b, iat["IsWindowVisible"])
    code.extend(b"\x85\xc0\x58")  # test eax, eax; pop eax
    jcc32(b"\x0f\x84", "GLAP_RetSelf")
    # GetWindowRect(eax, &rc)
    code.extend(b"\x50")  # save popup hwnd
    code.extend(b"\x8d\x4c\x24\x04")  # lea ecx, [esp+4] (&rc)
    code.extend(b"\x51\x50")  # push &rc; push eax
    call_iat(b, iat["GetWindowRect"])
    code.extend(b"\x85\xc0\x58")  # test eax, eax; pop popup_hwnd
    jcc32(b"\x0f\x84", "GLAP_RetSelf")
    # Check rc.left ([esp+0]) and rc.top ([esp+4]) against +/-3200, and right<=left / bottom<=top
    code.extend(b"\x8b\x0c\x24")  # mov ecx, rc.left
    code.extend(b"\x81\xf9\x80\x0c\x00\x00")  # cmp ecx, 3200
    jcc32(b"\x0f\x8d", "GLAP_RetSelf")
    code.extend(b"\x81\xf9\x80\xf3\xff\xff")  # cmp ecx, -3200
    jcc32(b"\x0f\x8e", "GLAP_RetSelf")
    code.extend(b"\x39\x4c\x24\x08")  # cmp rc.right, ecx
    jcc32(b"\x0f\x8e", "GLAP_RetSelf")
    code.extend(b"\x8b\x4c\x24\x04")  # mov ecx, rc.top
    code.extend(b"\x81\xf9\x80\x0c\x00\x00")  # cmp ecx, 3200
    jcc32(b"\x0f\x8d", "GLAP_RetSelf")
    code.extend(b"\x81\xf9\x80\xf3\xff\xff")  # cmp ecx, -3200
    jcc32(b"\x0f\x8e", "GLAP_RetSelf")
    code.extend(b"\x39\x4c\x24\x0c")  # cmp rc.bottom, ecx
    jcc32(b"\x0f\x8e", "GLAP_RetSelf")
    jmp32("GLAP_RetEax")
    mark("GLAP_RetSelf")
    code.extend(b"\x8b\xc6")  # mov eax, esi (return hWnd)
    mark("GLAP_RetEax")
    code.extend(b"\x83\xc4\x10\x5e\x5b\xc2\x04\x00")

    # ------------------------------------------------------------------
    # 4. Hook_MoveWindow(hWnd, X, Y, nW, nH, bRepaint) -> +4=hWnd, +8=X, +12=Y
    # ------------------------------------------------------------------
    mark("Hook_MoveWindow")
    code.extend(b"\x53\x56")
    b = _emit_pic_base(code)
    code.extend(b"\x8d\x74\x24\x08")  # esi -> [ret][hWnd][X][Y]
    code.extend(b"\x6a\xf0\xff\x76\x04")  # push -16; push hWnd
    call_iat(b, iat["GetWindowLongA"])
    code.extend(b"\xa9\x00\x00\x00\x40")
    jcc32(b"\x0f\x85", "MW_Pass")
    code.extend(b"\xff\x76\x08")
    rel32_call("ClampCoord")
    code.extend(b"\x89\x46\x08")
    code.extend(b"\xff\x76\x0c")
    rel32_call("ClampCoord")
    code.extend(b"\x89\x46\x0c")
    mark("MW_Pass")
    lea_eax(b, strings["ev_move_window"])
    code.extend(b"\xff\x76\x0c")  # push Y (b)
    code.extend(b"\xff\x76\x08")  # push X (a)
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    mov_eax_slot(b, DATA_ORIG["MoveWindow"])
    code.extend(b"\x5e\x5b\xff\xe0")

    # ------------------------------------------------------------------
    # 5. Hook_SetWindowPos(hWnd, hAfter, X, Y, cx, cy, uFlags) -> +4=hWnd,+12=X,+16=Y,+28=uFlags
    # ------------------------------------------------------------------
    mark("Hook_SetWindowPos")
    code.extend(b"\x53\x56")
    b = _emit_pic_base(code)
    code.extend(b"\x8d\x74\x24\x08")  # esi -> [ret][hWnd][hAfter][X][Y][cx][cy][uFlags]
    # FixPopupZOrder: keep floating #32770 panels from stealing activation.
    mov_eax_slot(b, DATA_FLAG_POPUP)
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "SWP_ZDone")
    code.extend(b"\x6a\x40")
    lea_eax(b, DATA_CLASS_BUF)
    code.extend(b"\x50\xff\x76\x04")
    call_iat(b, iat["GetClassNameA"])
    mov_eax_slot(b, DATA_CLASS_BUF)
    code.extend(b"\x3d\x23\x33\x32\x37")  # cmp eax, '#327'
    jcc32(b"\x0f\x85", "SWP_ZDone")
    mov_eax_slot(b, DATA_CLASS_BUF + 4)
    code.extend(b"\x3d\x37\x30\x00\x00")  # cmp eax, '70'
    jcc32(b"\x0f\x85", "SWP_ZDone")
    code.extend(b"\x83\x4e\x1c\x10")  # or dword [esi+28], SWP_NOACTIVATE
    lea_eax(b, strings["ev_popup_zorder"])
    code.extend(b"\x6a\x00")  # push 0 (b)
    code.extend(b"\xff\x76\x04")  # push hWnd (a)
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    mark("SWP_ZDone")
    code.extend(b"\xf6\x46\x1c\x02")  # test byte ptr [esi+28], 2 (SWP_NOMOVE)
    jcc32(b"\x0f\x85", "SWP_Pass")
    code.extend(b"\x6a\xf0\xff\x76\x04")
    call_iat(b, iat["GetWindowLongA"])
    code.extend(b"\xa9\x00\x00\x00\x40")
    jcc32(b"\x0f\x85", "SWP_Pass")
    code.extend(b"\xff\x76\x0c")
    rel32_call("ClampCoord")
    code.extend(b"\x89\x46\x0c")
    code.extend(b"\xff\x76\x10")
    rel32_call("ClampCoord")
    code.extend(b"\x89\x46\x10")
    lea_eax(b, strings["ev_set_window_pos"])
    code.extend(b"\xff\x76\x10")  # push Y (b)
    code.extend(b"\xff\x76\x0c")  # push X (a)
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    mark("SWP_Pass")
    mov_eax_slot(b, DATA_ORIG["SetWindowPos"])
    code.extend(b"\x5e\x5b\xff\xe0")

    # ------------------------------------------------------------------
    # 6. Hook_IsDialogMessageA(HWND hDlg, LPMSG msg)
    #    FixModelessEsc: swallow Esc for modeless #32770 dialogs (owner enabled).
    # ------------------------------------------------------------------
    mark("Hook_IsDialogMessageA")
    code.extend(b"\x53\x56")  # push ebx; push esi
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x0c")  # mov esi, [esp+12] hDlg
    code.extend(b"\x8b\x44\x24\x10")  # mov eax, [esp+16] lpMsg
    code.extend(b"\x81\x78\x04\x00\x01\x00\x00")  # cmp dword [eax+4], WM_KEYDOWN
    jcc32(b"\x0f\x85", "IDM_Pass")
    code.extend(b"\x83\x78\x08\x1b")  # cmp dword [eax+8], VK_ESCAPE
    jcc32(b"\x0f\x85", "IDM_Pass")
    code.extend(b"\x6a\x40")
    lea_eax(b, DATA_CLASS_BUF)
    code.extend(b"\x50\x56")
    call_iat(b, iat["GetClassNameA"])
    mov_eax_slot(b, DATA_CLASS_BUF)
    code.extend(b"\x3d\x23\x33\x32\x37")
    jcc32(b"\x0f\x85", "IDM_Pass")
    mov_eax_slot(b, DATA_CLASS_BUF + 4)
    code.extend(b"\x3d\x37\x30\x00\x00")
    jcc32(b"\x0f\x85", "IDM_Pass")
    code.extend(b"\x56")
    call_iat(b, iat["GetParent"])
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "IDM_Pass")
    code.extend(b"\x50")
    call_iat(b, iat["IsWindowEnabled"])
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "IDM_Pass")
    # Modeless dialog with an enabled owner: swallow Esc and record the fix.
    lea_eax(b, strings["ev_modeless_esc"])
    code.extend(b"\x6a\x00")  # push 0 (b)
    code.extend(b"\x56")  # push hDlg (a)
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    code.extend(b"\xb8\x01\x00\x00\x00\x5e\x5b\xc2\x08\x00")  # TRUE; ret 8
    mark("IDM_Pass")
    code.extend(b"\x5e\x5b")
    mov_eax_slot(b, DATA_ORIG["IsDialogMessageA"])
    code.extend(b"\xff\xe0")

    # ------------------------------------------------------------------
    # 7. CheckEnvFlag(const char* name) -> eax (1 when set to anything but "0")
    #    Used to make the DPI/version hooks opt-in; default is off.
    # ------------------------------------------------------------------
    mark("CheckEnvFlag")
    code.extend(b"\x53")  # push ebx
    b = _emit_pic_base(code)
    # GetEnvironmentVariableA(name, buf, 64). After the pushes the name is at [esp+16].
    code.extend(b"\x6a\x40")  # push 64
    lea_eax(b, DATA_ENV_BUF)
    code.extend(b"\x50")  # push buf
    code.extend(b"\xff\x74\x24\x10")  # push dword ptr [esp+16] (name)
    call_iat(b, iat["GetEnvironmentVariableA"])
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "CEF_Absent")
    lea_ecx(b, DATA_ENV_BUF)
    code.extend(b"\x8a\x11")  # mov dl, [ecx]
    code.extend(b"\x80\xfa\x30")  # cmp dl, '0'
    jcc32(b"\x0f\x84", "CEF_Off")
    code.extend(b"\xb8\x01\x00\x00\x00")  # mov eax, 1
    jmp32("CEF_Done")
    mark("CEF_Absent")
    code.extend(b"\xb8\xff\xff\xff\xff")  # -1: variable not set, keep current flag
    jmp32("CEF_Done")
    mark("CEF_Off")
    code.extend(b"\x33\xc0")  # xor eax, eax
    mark("CEF_Done")
    code.extend(b"\x5b\xc2\x04\x00")  # pop ebx; ret 4

    # ------------------------------------------------------------------
    # 7. Hook_SetProcessDPIAware() -> TRUE without enabling DPI awareness.
    #    Keeps legacy apps on Windows' bitmap scaling so layouts don't blow up.
    # ------------------------------------------------------------------
    mark("Hook_SetProcessDPIAware")
    code.extend(b"\xb8\x01\x00\x00\x00")  # mov eax, 1
    code.extend(b"\xc2\x00\x00")  # ret 0

    # ------------------------------------------------------------------
    # 8. Hook_GetSystemMetrics(nIndex) -> call original, then report legacy metrics
    #    SM_CXSCREEN=1024, SM_CYSCREEN=768, SM_CXVSCROLL=16, SM_CYVSCROLL=32
    # ------------------------------------------------------------------
    mark("Hook_GetSystemMetrics")
    code.extend(b"\x53\x56")  # push ebx; push esi
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x0c")  # mov esi, [esp+12] (nIndex)
    code.extend(b"\x56")  # push nIndex
    mov_eax_slot(b, DATA_ORIG["GetSystemMetrics"])
    code.extend(b"\xff\xd0")  # call eax
    code.extend(b"\x83\xfe\x00")  # cmp esi, SM_CXSCREEN
    jcc32(b"\x0f\x84", "GSM_X")
    code.extend(b"\x83\xfe\x01")  # cmp esi, SM_CYSCREEN
    jcc32(b"\x0f\x84", "GSM_Y")
    code.extend(b"\x83\xfe\x02")  # cmp esi, SM_CXVSCROLL
    jcc32(b"\x0f\x84", "GSM_CXV")
    code.extend(b"\x83\xfe\x03")  # cmp esi, SM_CYVSCROLL
    jcc32(b"\x0f\x84", "GSM_CYV")
    jmp32("GSM_Done")
    mark("GSM_X")
    code.extend(b"\xb8\x00\x04\x00\x00")  # mov eax, 1024
    jmp32("GSM_Done")
    mark("GSM_Y")
    code.extend(b"\xb8\x00\x03\x00\x00")  # mov eax, 768
    jmp32("GSM_Done")
    mark("GSM_CXV")
    code.extend(b"\xb8\x10\x00\x00\x00")  # mov eax, 16
    jmp32("GSM_Done")
    mark("GSM_CYV")
    code.extend(b"\xb8\x20\x00\x00\x00")  # mov eax, 32
    mark("GSM_Done")
    code.extend(b"\x5e\x5b\xc2\x04\x00")  # pop esi; pop ebx; ret 4

    # ------------------------------------------------------------------
    # 9. Hook_GetVersionExA/	GetVersion -> report Windows 7 (6.1.7601)
    # ------------------------------------------------------------------
    mark("Hook_GetVersionExA")
    code.extend(b"\x53\x56\x57")  # push ebx; push esi; push edi
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x10")  # mov esi, [esp+16] (lpVersionInfo)
    code.extend(b"\x56")  # push lpVersionInfo
    mov_eax_slot(b, DATA_ORIG["GetVersionExA"])
    code.extend(b"\xff\xd0")  # call eax
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "GVE_Done")
    code.extend(b"\xc7\x46\x04\x06\x00\x00\x00")  # mov dword [esi+4], 6
    code.extend(b"\xc7\x46\x08\x01\x00\x00\x00")  # mov dword [esi+8], 1
    code.extend(b"\xc7\x46\x0c\xb1\x1d\x00\x00")  # mov dword [esi+12], 7601
    lea_eax(b, strings["ev_spoof_win7"])
    code.extend(b"\x68\xb1\x1d\x00\x00")  # push 7601 (b)
    code.extend(b"\x6a\x06")  # push 6 (a)
    code.extend(b"\x50")  # push name
    rel32_call("GtLog")
    code.extend(b"\xb8\x01\x00\x00\x00")  # mov eax, 1
    mark("GVE_Done")
    code.extend(b"\x5f\x5e\x5b\xc2\x04\x00")  # pop edi; pop esi; pop ebx; ret 4

    # ------------------------------------------------------------------
    # 10. Hook_GetVersion() -> MAKELONG(MAKEWORD(6,1), 7601) = 0x17710601
    # ------------------------------------------------------------------
    mark("Hook_GetVersion")
    code.extend(b"\xb8\x01\x06\x71\x17")  # mov eax, 0x17710601
    code.extend(b"\xc3")  # ret

    # ------------------------------------------------------------------
    # 11. ShouldRedirectHkcu(hKey, lpSubKey, wide) -> eax 1 when the key is
    #     HKLM\Software\\* (case-insensitive) and GENTOOL_SHIM_HKCU is enabled.
    # ------------------------------------------------------------------
    mark("ShouldRedirectHkcu")
    code.extend(b"\x53\x56")  # push ebx; push esi
    b = _emit_pic_base(code)
    # [esp+12]=hKey, [esp+16]=lpSubKey, [esp+20]=wide
    mov_eax_slot(b, DATA_FLAG_HKCU)
    code.extend(b"\x85\xc0")  # test eax, eax
    jcc32(b"\x0f\x84", "SR_No")
    code.extend(b"\x8b\x44\x24\x0c")  # mov eax, [esp+12]
    code.extend(b"\x3d\x02\x00\x00\x80")  # cmp eax, HKEY_LOCAL_MACHINE
    jcc32(b"\x0f\x85", "SR_No")
    code.extend(b"\x8b\x74\x24\x10")  # mov esi, [esp+16] (lpSubKey)
    code.extend(b"\x85\xf6")  # test esi, esi
    jcc32(b"\x0f\x84", "SR_No")
    code.extend(b"\x83\x7c\x24\x14\x00")  # cmp dword ptr [esp+20], 0
    jcc32(b"\x0f\x85", "SR_Wide")
    # ASCII: "Software\\" compared case-insensitively (letters only).
    code.extend(b"\x8b\x06")  # mov eax, [esi]
    code.extend(b"\x0d\x20\x20\x20\x20")  # or eax, 0x20202020
    code.extend(b"\x3d\x73\x6f\x66\x74")  # cmp eax, 'soft'
    jcc32(b"\x0f\x85", "SR_No")
    code.extend(b"\x8b\x46\x04")  # mov eax, [esi+4]
    code.extend(b"\x0d\x20\x20\x20\x20")
    code.extend(b"\x3d\x77\x61\x72\x65")  # cmp eax, 'ware'
    jcc32(b"\x0f\x85", "SR_No")
    code.extend(b"\x80\x7e\x08\x5c")  # cmp byte ptr [esi+8], '\\'
    jcc32(b"\x0f\x85", "SR_No")
    jmp32("SR_Yes")
    mark("SR_Wide")
    # UTF-16: "Software\\" with the letter case-folding same trick per 16-bit char.
    for disp, expected in ((0, 0x006F0073), (4, 0x00740066), (8, 0x00610077), (12, 0x00650072)):
        code.extend(b"\x8b\x46" + bytes([disp]))  # mov eax, [esi+disp]
        code.extend(b"\x0d\x20\x00\x20\x00")  # or eax, 0x00200020
        code.extend(b"\x3d" + struct.pack("<I", expected))
        jcc32(b"\x0f\x85", "SR_No")
    code.extend(b"\x66\x83\x7e\x10\x5c")  # cmp word ptr [esi+16], '\\'
    jcc32(b"\x0f\x85", "SR_No")
    mark("SR_Yes")
    code.extend(b"\xb8\x01\x00\x00\x00")  # mov eax, 1
    jmp32("SR_Done")
    mark("SR_No")
    code.extend(b"\x33\xc0")  # xor eax, eax
    mark("SR_Done")
    code.extend(b"\x5e\x5b\xc2\x0c\x00")  # pop esi; pop ebx; ret 12

    def emit_registry_redirect(hook_label: str, pass_label: str, data_rva: int, wide: bool) -> None:
        """Common body: rewrite the caller's hKey argument in place, then tail-jump."""
        mark(hook_label)
        code.extend(b"\x53")  # push ebx
        pic = _emit_pic_base(code)
        # [esp+8]=hKey, [esp+12]=lpSubKey
        code.extend(b"\x6a\x01" if wide else b"\x6a\x00")  # push wide
        code.extend(b"\xff\x74\x24\x10")  # push lpSubKey
        code.extend(b"\xff\x74\x24\x10")  # push hKey
        rel32_call("ShouldRedirectHkcu")
        code.extend(b"\x85\xc0")  # test eax, eax
        jcc32(b"\x0f\x84", pass_label)
        code.extend(b"\xc7\x44\x24\x08\x01\x00\x00\x80")  # mov dword [esp+8], HKEY_CURRENT_USER
        lea_eax(pic, strings["ev_reg_hkcu"])
        code.extend(b"\x6a\x00")  # push 0 (b)
        code.extend(b"\x6a\x01" if wide else b"\x6a\x00")  # push wide (a)
        code.extend(b"\x50")  # push name
        rel32_call("GtLog")
        mark(pass_label)
        mov_eax_slot(pic, data_rva)
        code.extend(b"\x5b\xff\xe0")  # pop ebx; jmp eax

    emit_registry_redirect("Hook_RegCreateKeyExA", "RCKA_Pass", DATA_ORIG["RegCreateKeyExA"], False)
    emit_registry_redirect("Hook_RegCreateKeyExW", "RCKW_Pass", DATA_ORIG["RegCreateKeyExW"], True)
    emit_registry_redirect("Hook_RegOpenKeyExA", "ROKA_Pass", DATA_ORIG["RegOpenKeyExA"], False)
    emit_registry_redirect("Hook_RegOpenKeyExW", "ROKW_Pass", DATA_ORIG["RegOpenKeyExW"], True)

    # stdcall 3 args: [esp+4]=hMod, [esp+8]=origPtr, [esp+12]=hookPtr
    # Scans PE Import Table of hMod and replaces any IAT slot == origPtr with hookPtr
    # ------------------------------------------------------------------
    mark("PatchModuleIat")
    code.extend(b"\x53\x56\x57\x55")  # +16 -> hMod=[esp+20], orig=[esp+24], hook=[esp+28]
    code.extend(b"\x83\xec\x04")  # oldProt at [esp] -> +20: hMod=[esp+24], orig=[esp+28], hook=[esp+32]
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x18")  # mov esi, hMod
    code.extend(b"\x85\xf6")
    jcc32(b"\x0f\x84", "PMI_Done")
    code.extend(b"\x8b\x46\x3c")  # mov eax, [esi+0x3c] (e_lfanew)
    code.extend(b"\x8b\xbc\x06\x80\x00\x00\x00")  # mov edi, [esi+eax+0x80] (DataDir[1].VirtualAddress)
    code.extend(b"\x85\xff")
    jcc32(b"\x0f\x84", "PMI_Done")
    code.extend(b"\x03\xfe")  # add edi, esi (IMAGE_IMPORT_DESCRIPTOR*)
    mark("PMI_DescLoop")
    code.extend(b"\x8b\x47\x10")  # mov eax, [edi+0x10] (FirstThunk RVA)
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "PMI_Done")
    code.extend(b"\x8d\x2c\x30")  # lea ebp, [eax+esi] (IAT slot pointer)
    mark("PMI_SlotLoop")
    code.extend(b"\x8b\x45\x00")  # mov eax, [ebp]
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "PMI_NextDesc")
    code.extend(b"\x3b\x44\x24\x1c")  # cmp eax, origPtr
    jcc32(b"\x0f\x85", "PMI_NextSlot")
    # VirtualProtect(ebp, 4, PAGE_READWRITE=4, &oldProt)
    code.extend(b"\x8d\x04\x24")  # lea eax, [esp]
    code.extend(b"\x50\x6a\x04\x6a\x04\x55")  # push &old; push 4; push 4; push ebp
    call_iat(b, iat["VirtualProtect"])
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "PMI_NextSlot")
    code.extend(b"\x8b\x44\x24\x20")  # mov eax, hookPtr
    code.extend(b"\x89\x45\x00")  # mov [ebp], eax
    code.extend(b"\x8d\x04\x24\x50\xff\x30\x6a\x04\x55")  # restore oldProt
    call_iat(b, iat["VirtualProtect"])
    mark("PMI_NextSlot")
    code.extend(b"\x83\xc5\x04")  # add ebp, 4
    jmp32("PMI_SlotLoop")
    mark("PMI_NextDesc")
    code.extend(b"\x83\xc7\x14")  # add edi, 20
    jmp32("PMI_DescLoop")
    mark("PMI_Done")
    code.extend(b"\x83\xc4\x04\x5d\x5f\x5e\x5b\xc2\x0c\x00")

    # ------------------------------------------------------------------
    # MatchName(entry, name, len, blob) -> eax 1/0, case-insensitive ASCII
    # stdcall 4 args
    # ------------------------------------------------------------------
    mark("MatchName")
    code.extend(b"\x53\x56\x57")  # push ebx, esi, edi
    code.extend(b"\x8b\x74\x24\x10")  # mov esi, [esp+16] entry
    code.extend(b"\x8b\x4c\x24\x14")  # mov ecx, [esp+20] name
    code.extend(b"\x8b\x54\x24\x18")  # mov edx, [esp+24] len
    code.extend(b"\x8b\x7c\x24\x1c")  # mov edi, [esp+28] blob
    code.extend(b"\x0f\xb6\x46\x02")  # movzx eax, byte [esi+2] entry len
    code.extend(b"\x3b\xc2")  # cmp eax, edx
    jcc32(b"\x0f\x85", "MN_No")
    code.extend(b"\x0f\xb7\x06")  # movzx eax, word [esi] name offset
    code.extend(b"\x03\xf8")  # add edi, eax
    code.extend(b"\x8b\xdf")  # mov ebx, edi (blob base, outside the loop)
    code.extend(b"\x33\xc0")  # xor eax, eax
    mark("MN_Loop")
    code.extend(b"\x3b\xc2")  # cmp eax, edx
    jcc32(b"\x0f\x83", "MN_Yes")
    code.extend(b"\x0f\xb6\x34\x01")  # movzx esi, byte [ecx+eax]
    code.extend(b"\x83\xce\x20")  # or esi, 0x20
    code.extend(b"\x0f\xb6\x3c\x03")  # movzx edi, byte [ebx+eax]
    code.extend(b"\x83\xcf\x20")  # or edi, 0x20
    code.extend(b"\x3b\xf7")  # cmp esi, edi
    jcc32(b"\x0f\x85", "MN_No")
    code.extend(b"\x40")  # inc eax
    jmp32("MN_Loop")
    mark("MN_Yes")
    code.extend(b"\xb8\x01\x00\x00\x00")
    jmp32("MN_Done")
    mark("MN_No")
    code.extend(b"\x33\xc0")
    mark("MN_Done")
    code.extend(b"\x5f\x5e\x5b\xc2\x10\x00")  # pop edi/esi/ebx; ret 16

    # ------------------------------------------------------------------
    # ConfigureFlags(char* text) -> parse Name=0/1 pairs from env text or INI.
    # Whitespace/comma separated; ';', '#' and '[' start a comment to EOL.
    # stdcall 1 arg
    # ------------------------------------------------------------------
    mark("ConfigureFlags")
    code.extend(b"\x53\x56\x57\x55")  # push ebx, esi, edi, ebp
    b = _emit_pic_base(code)
    code.extend(b"\x8b\x74\x24\x14")  # mov esi, [esp+20] text
    code.extend(b"\x8d\xab" + struct.pack("<i", strings["flag_table"] - b))  # lea ebp, table
    code.extend(b"\x8d\xbb" + struct.pack("<i", strings["flag_blob"] - b))  # lea edi, blob
    mark("CF_Loop")
    code.extend(b"\x0f\xb6\x06")  # movzx eax, byte [esi]
    code.extend(b"\x84\xc0")  # test al, al
    jcc32(b"\x0f\x84", "CF_Done")
    for ch in (0x20, 0x09, 0x0A, 0x0D, 0x2C):
        code.extend(b"\x3c" + bytes([ch]))
        jcc32(b"\x0f\x84", "CF_Adv")
    for ch in (0x3B, 0x23, 0x5B):  # ';', '#', '['
        code.extend(b"\x3c" + bytes([ch]))
        jcc32(b"\x0f\x84", "CF_SkipLine")
    code.extend(b"\x56")  # push esi (name start)
    code.extend(b"\x8b\xd6")  # mov edx, esi
    mark("CF_FindEq")
    code.extend(b"\x0f\xb6\x02")  # movzx eax, byte [edx]
    code.extend(b"\x84\xc0")
    jcc32(b"\x0f\x84", "CF_TokFail")
    for ch in (0x0A, 0x0D, 0x2C):
        code.extend(b"\x3c" + bytes([ch]))
        jcc32(b"\x0f\x84", "CF_TokFail")
    code.extend(b"\x3c\x3d")  # cmp al, '='
    jcc32(b"\x0f\x84", "CF_GotEq")
    code.extend(b"\x42")  # inc edx
    jmp32("CF_FindEq")
    mark("CF_TokFail")
    code.extend(b"\x83\xc4\x04")  # add esp, 4 (drop name start)
    mark("CF_TokSkip")
    code.extend(b"\x0f\xb6\x06")
    code.extend(b"\x84\xc0")
    jcc32(b"\x0f\x84", "CF_Done")
    code.extend(b"\x3c\x2c")  # cmp al, ','
    jcc32(b"\x0f\x84", "CF_Adv")
    code.extend(b"\x3c\x0a")  # cmp al, LF
    jcc32(b"\x0f\x84", "CF_Adv")
    code.extend(b"\x46")  # inc esi
    jmp32("CF_TokSkip")
    mark("CF_GotEq")
    code.extend(b"\x52")  # push edx (points at '=')
    mark("CF_Trim")
    code.extend(b"\x3b\x54\x24\x04")  # cmp edx, [esp+4] name start
    jcc32(b"\x0f\x86", "CF_TrimDone")
    code.extend(b"\x0f\xb6\x42\xff")  # movzx eax, byte [edx-1]
    code.extend(b"\x3c\x20")
    jcc32(b"\x0f\x84", "CF_TrimDec")
    code.extend(b"\x3c\x09")
    jcc32(b"\x0f\x85", "CF_TrimDone")
    mark("CF_TrimDec")
    code.extend(b"\x4a")  # dec edx
    jmp32("CF_Trim")
    mark("CF_TrimDone")
    code.extend(b"\x8b\xc2")  # mov eax, edx (trimmed end)
    code.extend(b"\x5a")  # pop edx ('=' pointer)
    code.extend(b"\x59")  # pop ecx (name start)
    code.extend(b"\x2b\xc1")  # sub eax, ecx (name length)
    code.extend(b"\x50")  # push eax (length)
    code.extend(b"\x8d\x72\x01")  # lea esi, [edx+1]
    mark("CF_ValWs")
    code.extend(b"\x0f\xb6\x16")  # movzx edx, byte [esi]
    code.extend(b"\x80\xfa\x20")  # cmp dl, ' '
    jcc32(b"\x0f\x84", "CF_ValAdv")
    code.extend(b"\x80\xfa\x09")
    jcc32(b"\x0f\x85", "CF_ValChar")
    mark("CF_ValAdv")
    code.extend(b"\x46")  # inc esi
    jmp32("CF_ValWs")
    mark("CF_ValChar")
    code.extend(b"\x33\xc0")  # xor eax, eax (default disabled; dl keeps the value char)
    for ch in (0x31, 0x74, 0x54, 0x79, 0x59):  # 1 t T y Y
        code.extend(b"\x80\xfa" + bytes([ch]))
        jcc32(b"\x0f\x84", "CF_ValOn")
    for ch in (0x30, 0x66, 0x46, 0x6E, 0x4E):  # 0 f F n N
        code.extend(b"\x80\xfa" + bytes([ch]))
        jcc32(b"\x0f\x84", "CF_Store")
    code.extend(b"\x83\xc4\x04")  # add esp, 4 (drop length)
    jmp32("CF_TokSkip")
    mark("CF_ValOn")
    code.extend(b"\xb8\x01\x00\x00\x00")  # mov eax, 1
    mark("CF_Store")
    code.extend(b"\x50")  # push eax (enabled)
    mark("CF_Match")
    code.extend(b"\x0f\xb6\x55\x02")  # movzx edx, byte [ebp+2] entry len
    code.extend(b"\x85\xd2")
    jcc32(b"\x0f\x84", "CF_NoMatch")
    code.extend(b"\x8b\x44\x24\x04")  # mov eax, [esp+4] length
    code.extend(b"\x57\x50\x51\x55")  # push blob, len, name, entry
    rel32_call("MatchName")
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x85", "CF_Found")
    code.extend(b"\x83\xc5\x04")  # add ebp, 4
    jmp32("CF_Match")
    mark("CF_Found")
    code.extend(b"\x58")  # pop eax (enabled)
    code.extend(b"\x0f\xb6\x55\x03")  # movzx edx, byte [ebp+3] data offset
    code.extend(b"\x8d\x8b" + struct.pack("<i", RVA_DATA - b))  # lea ecx, data base
    code.extend(b"\x88\x04\x11")  # mov [ecx+edx], al
    code.extend(b"\x83\xc4\x04")  # add esp, 4 (drop length)
    jmp32("CF_AfterVal")
    mark("CF_NoMatch")
    code.extend(b"\x83\xc4\x08")  # add esp, 8
    mark("CF_AfterVal")
    code.extend(b"\x0f\xb6\x06")
    code.extend(b"\x84\xc0")
    jcc32(b"\x0f\x84", "CF_Done")
    code.extend(b"\x3c\x2c")
    jcc32(b"\x0f\x84", "CF_Adv")
    code.extend(b"\x3c\x0a")
    jcc32(b"\x0f\x84", "CF_Adv")
    code.extend(b"\x3c\x0d")
    jcc32(b"\x0f\x84", "CF_Adv")
    code.extend(b"\x46")
    jmp32("CF_AfterVal")
    mark("CF_SkipLine")
    code.extend(b"\x0f\xb6\x06")
    code.extend(b"\x84\xc0")
    jcc32(b"\x0f\x84", "CF_Done")
    code.extend(b"\x3c\x0a")
    jcc32(b"\x0f\x84", "CF_Adv")
    code.extend(b"\x46")
    jmp32("CF_SkipLine")
    mark("CF_Adv")
    code.extend(b"\x46")  # inc esi
    jmp32("CF_Loop")
    mark("CF_Done")
    code.extend(b"\x5d\x5f\x5e\x5b\xc2\x04\x00")  # pop ebp/edi/esi/ebx; ret 4

    # ------------------------------------------------------------------
    # LoadShimConfig() -> core defaults, then GENTOOL_SHIM_FLAGS and wincompat.ini
    # ------------------------------------------------------------------
    mark("LoadShimConfig")
    code.extend(b"\x53\x56\x57")  # push ebx, esi, edi
    b = _emit_pic_base(code)
    for flag_rva in (DATA_FLAG_EW, DATA_FLAG_OFFSCREEN, DATA_FLAG_HIDDEN):
        code.extend(b"\xc6\x83" + struct.pack("<i", flag_rva - b) + b"\x01")  # mov byte [slot], 1
    # Environment text
    lea_eax(b, DATA_CONFIG_BUF)
    code.extend(b"\x68\xff\x03\x00\x00\x50")  # push 0x3FF; push buf
    lea_eax(b, strings["env_flags"])
    code.extend(b"\x50")
    call_iat(b, iat["GetEnvironmentVariableA"])
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "LSC_Ini")
    # Terminate the buffer even when GetEnvironmentVariableA reports truncation.
    lea_ecx(b, DATA_CONFIG_BUF)
    code.extend(b"\x3d\xff\x03\x00\x00")  # cmp eax, 0x3FF
    jcc32(b"\x0f\x82", "LSC_EnvLen")
    code.extend(b"\xb8\xff\x03\x00\x00")
    mark("LSC_EnvLen")
    code.extend(b"\xc6\x04\x01\x00")  # mov byte [ecx+eax], 0
    code.extend(b"\x51")
    rel32_call("ConfigureFlags")
    mark("LSC_Ini")
    # wincompat.ini beside the host executable
    lea_eax(b, DATA_PATH_BUF)
    code.extend(b"\x8b\xf8")  # mov edi, eax
    code.extend(b"\x68\xf0\x02\x00\x00\x57\x6a\x00")  # push 0x2F0; push path; push NULL
    call_iat(b, iat["GetModuleFileNameA"])
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "LSC_Done")
    code.extend(b"\x8d\x34\x07")  # lea esi, [edi+eax] (end)
    mark("LSC_Back")
    code.extend(b"\x3b\xf7")  # cmp esi, edi
    jcc32(b"\x0f\x86", "LSC_Done")
    code.extend(b"\x4e")  # dec esi
    code.extend(b"\x0f\xb6\x06")
    code.extend(b"\x3c\x5c")  # cmp al, '\\'
    jcc32(b"\x0f\x84", "LSC_Slash")
    code.extend(b"\x3c\x2f")  # cmp al, '/'
    jcc32(b"\x0f\x84", "LSC_Slash")
    jmp32("LSC_Back")
    mark("LSC_Slash")
    code.extend(b"\x46")  # inc esi
    lea_eax(b, strings["ini_name"])
    code.extend(b"\xb9\x0e\x00\x00\x00")  # mov ecx, 14 (13 chars + NUL)
    mark("LSC_Copy")
    code.extend(b"\x8a\x10")  # mov dl, [eax]
    code.extend(b"\x88\x16")  # mov [esi], dl
    code.extend(b"\x84\xd2")  # test dl, dl
    jcc32(b"\x0f\x84", "LSC_Open")
    code.extend(b"\x40\x46\x49")  # inc eax; inc esi; dec ecx
    jcc32(b"\x0f\x85", "LSC_Copy")
    mark("LSC_Open")
    code.extend(b"\x6a\x00\x68\x80\x00\x00\x00\x6a\x03\x6a\x00\x6a\x01")
    code.extend(b"\x68\x00\x00\x00\x80\x57")  # push GENERIC_READ; push path
    call_iat(b, iat["CreateFileA"])
    code.extend(b"\x83\xf8\xff")  # cmp eax, INVALID_HANDLE_VALUE
    jcc32(b"\x0f\x84", "LSC_Done")
    code.extend(b"\x8b\xf0")  # mov esi, eax
    # ReadFile(handle, buf, 0x3FF, &bytes, NULL)
    code.extend(b"\x6a\x00")
    lea_eax(b, DATA_BYTES_READ)
    code.extend(b"\x50\x68\xff\x03\x00\x00")
    lea_eax(b, DATA_CONFIG_BUF)
    code.extend(b"\x50\x56")
    call_iat(b, iat["ReadFile"])
    code.extend(b"\x56")
    call_iat(b, iat["CloseHandle"])
    lea_eax(b, DATA_BYTES_READ)
    code.extend(b"\x8b\x00")  # mov eax, [eax]
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x84", "LSC_Done")
    code.extend(b"\x3d\xff\x03\x00\x00")  # cmp eax, 0x3FF
    jcc32(b"\x0f\x86", "LSC_Term")
    code.extend(b"\xb8\xff\x03\x00\x00")
    mark("LSC_Term")
    lea_ecx(b, DATA_CONFIG_BUF)
    code.extend(b"\xc6\x04\x01\x00")  # mov byte [ecx+eax], 0
    code.extend(b"\x51")
    rel32_call("ConfigureFlags")
    mark("LSC_Done")
    code.extend(b"\x5f\x5e\x5b\xc3")  # pop edi/esi/ebx; ret

    # ------------------------------------------------------------------
    # InstallAllHooks() -> resolves real USER32 procs and patches EXE + MFC42 IATs
    # ------------------------------------------------------------------
    mark("InstallAllHooks")
    code.extend(b"\x53\x56\x57")  # push ebx, esi, edi
    b = _emit_pic_base(code)
    # Check init flag
    mov_eax_slot(b, DATA_INIT_FLAG)
    code.extend(b"\x85\xc0")
    jcc32(b"\x0f\x85", "IAH_Done")
    # Set init flag = 1, then apply core defaults + env/INI overrides
    code.extend(b"\xc7\x83" + struct.pack("<iI", DATA_INIT_FLAG - b, 1))
    rel32_call("LoadShimConfig")
    hook_defs = [
        # (name string, module string, orig slot, hook label, flag slot or None)
        ("fn_EnableWindow", "str_user32", DATA_ORIG["EnableWindow"], "Hook_EnableWindow", DATA_FLAG_EW),
        ("fn_CreateWindowExA", "str_user32", DATA_ORIG["CreateWindowExA"], "Hook_CreateWindowExA", DATA_FLAG_OFFSCREEN),
        ("fn_CreateWindowExW", "str_user32", DATA_ORIG["CreateWindowExW"], "Hook_CreateWindowExW", DATA_FLAG_OFFSCREEN),
        ("fn_GetLastActivePopup", "str_user32", DATA_ORIG["GetLastActivePopup"], "Hook_GetLastActivePopup", DATA_FLAG_HIDDEN),
        ("fn_MoveWindow", "str_user32", DATA_ORIG["MoveWindow"], "Hook_MoveWindow", DATA_FLAG_OFFSCREEN),
        ("fn_SetWindowPos", "str_user32", DATA_ORIG["SetWindowPos"], "Hook_SetWindowPos", DATA_FLAG_OFFSCREEN),
        ("fn_IsDialogMessageA", "str_user32", DATA_ORIG["IsDialogMessageA"], "Hook_IsDialogMessageA", DATA_FLAG_MODELESS),
        ("fn_SetProcessDPIAware", "str_user32", DATA_ORIG["SetProcessDPIAware"], "Hook_SetProcessDPIAware", DATA_FLAG_DPI),
        ("fn_GetSystemMetrics", "str_user32", DATA_ORIG["GetSystemMetrics"], "Hook_GetSystemMetrics", DATA_FLAG_METRICS),
        ("fn_GetVersionExA", "str_kernel32", DATA_ORIG["GetVersionExA"], "Hook_GetVersionExA", DATA_FLAG_WIN7),
        ("fn_GetVersion", "str_kernel32", DATA_ORIG["GetVersion"], "Hook_GetVersion", DATA_FLAG_WIN7),
        ("fn_RegCreateKeyExA", "str_advapi32", DATA_ORIG["RegCreateKeyExA"], "Hook_RegCreateKeyExA", DATA_FLAG_HKCU),
        ("fn_RegCreateKeyExW", "str_advapi32", DATA_ORIG["RegCreateKeyExW"], "Hook_RegCreateKeyExW", DATA_FLAG_HKCU),
        ("fn_RegOpenKeyExA", "str_advapi32", DATA_ORIG["RegOpenKeyExA"], "Hook_RegOpenKeyExA", DATA_FLAG_HKCU),
        ("fn_RegOpenKeyExW", "str_advapi32", DATA_ORIG["RegOpenKeyExW"], "Hook_RegOpenKeyExW", DATA_FLAG_HKCU),
    ]

    # Resolve every original entry point from its own module (GetVersion* lives in KERNEL32).
    for str_key, mod_key, data_rva, _, _ in hook_defs:
        lea_eax(b, strings[str_key])
        code.extend(b"\x50")  # push name (arg 2)
        lea_eax(b, strings[mod_key])
        code.extend(b"\x50")
        call_iat(b, iat["GetModuleHandleA"])  # hMod -> eax
        code.extend(b"\x50")  # push hMod (arg 1)
        call_iat(b, iat["GetProcAddress"])
        code.extend(b"\x89\x83" + struct.pack("<i", data_rva - b))

    # Telemetry flag from the per-hook environment variables (default off).
    for env_key, flag_rva in (
        ("env_dpi", DATA_FLAG_DPI),
        ("env_metrics", DATA_FLAG_METRICS),
        ("env_win7", DATA_FLAG_WIN7),
        ("env_hkcu", DATA_FLAG_HKCU),
        ("env_telemetry", DATA_FLAG_TELEMETRY),
    ):
        lea_eax(b, strings[env_key])
        code.extend(b"\x50")
        rel32_call("CheckEnvFlag")
        env_skip = f"IAH_EnvSkip_{env_key}"
        code.extend(b"\x83\xf8\xff")  # cmp eax, -1 (not set)
        jcc32(b"\x0f\x84", env_skip)
        code.extend(b"\x89\x83" + struct.pack("<i", flag_rva - b))
        mark(env_skip)

    # Patch EXE (GetModuleHandleA(0)), mfc42.dll, mfc42u.dll
    for mod_arg in ("NULL", "str_mfc42", "str_mfc42u"):
        if mod_arg == "NULL":
            code.extend(b"\x6a\x00")
        else:
            lea_eax(b, strings[mod_arg])
            code.extend(b"\x50")
        call_iat(b, iat["GetModuleHandleA"])
        code.extend(b"\x8b\xf0\x85\xf6")  # mov esi, eax; test esi, esi
        skip_lbl = f"IAH_Skip_{mod_arg}"
        jcc32(b"\x0f\x84", skip_lbl)
        for idx, (_, _, data_rva, hook_lbl, flag_rva) in enumerate(hook_defs):
            hook_skip = f"IAH_Skip_{mod_arg}_{idx}"
            if flag_rva is not None:
                hook_ok = f"{hook_skip}_ok"
                mov_eax_slot(b, flag_rva)
                code.extend(b"\x85\xc0")  # test eax, eax
                jcc32(b"\x0f\x85", hook_ok)
                # SetWindowPos is shared by the coordinate clamp and Z-order keeper.
                alt_rva = DATA_FLAG_POPUP if hook_lbl == "Hook_SetWindowPos" else None
                if alt_rva is not None:
                    mov_eax_slot(b, alt_rva)
                    code.extend(b"\x85\xc0")
                    jcc32(b"\x0f\x85", hook_ok)
                jmp32(hook_skip)
                mark(hook_ok)
            code.extend(b"\x8d\x83")
            fixups_rel32.append((len(code), (hook_lbl, b)))
            code.extend(b"\x00\x00\x00\x00")
            code.extend(b"\x50")  # push hookPtr
            mov_eax_slot(b, data_rva)
            code.extend(b"\x50\x56")  # push origPtr; push hMod
            rel32_call("PatchModuleIat")
            if flag_rva is not None:
                mark(hook_skip)
        mark(skip_lbl)

    # Once telemetry is on, record the attach so the log proves the hook set loaded.
    lea_eax(b, strings["ev_attach"])
    code.extend(b"\x6a\x00\x6a\x00\x50")  # push 0; push 0; push name
    rel32_call("GtLog")
    lea_eax(b, strings["dbg_attached"])
    code.extend(b"\x50")
    call_iat(b, iat["OutputDebugStringA"])

    mark("IAH_Done")
    code.extend(b"\x5f\x5e\x5b\xc3")

    # ------------------------------------------------------------------
    # Exported WinCompatInit() -> explicit entrypoint if called manually
    # ------------------------------------------------------------------
    mark("WinCompatInit")
    rel32_call("InstallAllHooks")
    code.extend(b"\xb8\x01\x00\x00\x00\xc3")

    # ------------------------------------------------------------------
    # DllMain(HINSTANCE hInst, DWORD reason, LPVOID res) -> [esp+8]=reason
    # ------------------------------------------------------------------
    mark("DllMain")
    code.extend(b"\x83\x7c\x24\x08\x01")  # cmp dword ptr [esp+8], 1 (DLL_PROCESS_ATTACH)
    jcc32(b"\x0f\x85", "DM_Ret")
    rel32_call("InstallAllHooks")
    mark("DM_Ret")
    code.extend(b"\xb8\x01\x00\x00\x00\xc2\x0c\x00")

    # Resolve all rel32 & ebx-disp fixups
    for patch_off, target in fixups_rel32:
        if isinstance(target, tuple):
            lbl_name, ebx_base = target
            struct.pack_into("<i", code, patch_off, labels[lbl_name] - ebx_base)
        else:
            next_rva = RVA_TEXT + patch_off + 4
            struct.pack_into("<i", code, patch_off, labels[target] - next_rva)

    return code, labels


def build_wincompat32_dll(out_path: pathlib.Path) -> pathlib.Path:
    """Assemble and write the pure 32-bit x86 wincompat32.dll to out_path."""
    # Pass 1: build .rdata with placeholder export RVAs to obtain exact IAT/string RVAs
    rdata0, iat, strings = _build_rdata({"WinCompatInit": 0x1000})
    code, labels = _build_text(iat, strings)
    # .text keeps its fixed RVA, so it must fit in one 4 KiB section; the file
    # offsets below are derived from the real code size instead of hardcoded.
    assert len(code) <= 0x2000, f".text exceeded its two-page reservation: {len(code)} bytes"

    # Pass 2: rebuild .rdata with actual WinCompatInit export RVA
    rdata, _, _ = _build_rdata({"WinCompatInit": labels["WinCompatInit"]})

    text_raw = max(0x200, (len(code) + 0x1FF) & ~0x1FF)
    rdata_raw = 0x800
    data_raw = 0x800
    text_ptr = 0x200
    rdata_ptr = text_ptr + text_raw
    data_ptr = rdata_ptr + rdata_raw

    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)

    pe_off = 0x80
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    # COFF: Machine=0x014c (i386), NumSections=3, OptHdrSize=0xE0, Characteristics=0x2102 (EXECUTABLE_IMAGE | 32BIT | DLL)
    struct.pack_into("<HHIIIHH", headers, pe_off + 4, 0x014C, 3, 0, 0, 0, 0xE0, 0x2102)

    opt = pe_off + 24
    # Optional Header Standard + Windows fields
    struct.pack_into("<HBBIIIIIIIII", headers, opt, 0x010B, 14, 0, text_raw, rdata_raw + data_raw, 0, labels["DllMain"], RVA_TEXT, RVA_RDATA, IMAGE_BASE, 0x1000, 0x200)
    # OS/Image/Subsystem versions, SizeOfImage=0x4000, SizeOfHeaders=0x200, Subsystem=2 (GUI), DllChars=0x0140 (DYNAMIC_BASE | NX_COMPAT)
    struct.pack_into("<HHHHHHIIIIHHIIIIII", headers, opt + 40, 6, 0, 1, 0, 6, 0, 0, 0x5000, 0x200, 0, 2, 0x0140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)

    dd = opt + 96
    struct.pack_into("<II", headers, dd + 0, RVA_RDATA + 0x0B0, 0x150)   # Export
    struct.pack_into("<II", headers, dd + 8, RVA_RDATA + 0x080, 0x28)    # Import (2 descriptors)
    struct.pack_into("<II", headers, dd + 96, RVA_RDATA + 0x000, 0x50)   # IAT

    sec = opt + 0xE0
    sections = [
        (b".text\x00\x00\x00", 0x2000, RVA_TEXT, text_raw, text_ptr, 0x60000020),
        (b".rdata\x00\x00", rdata_raw, RVA_RDATA, rdata_raw, rdata_ptr, 0x40000040),
        (b".data\x00\x00\x00", data_raw, RVA_DATA, data_raw, data_ptr, 0xC0000040),
    ]
    for idx, (nm, vsz, vrva, rsz, rptr, ch) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", headers, sec + idx * 40, nm, vsz, vrva, rsz, rptr, 0, 0, 0, 0, ch)

    text_sec = bytearray(text_raw)
    text_sec[: len(code)] = code
    data_sec = bytearray(data_raw)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(out_path, bytes(headers) + bytes(text_sec) + bytes(rdata) + bytes(data_sec))
    return out_path
