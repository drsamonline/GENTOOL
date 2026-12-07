"""Minimal pure-Python 32-bit native Win32 GUI executable builder for live shim verification."""

import pathlib
import struct


IMAGE_BASE = 0x00400000
RVA_TEXT = 0x1000
RVA_RDATA = 0x2000


def build_broken_win7_test_exe(out_path: pathlib.Path) -> pathlib.Path:
    """Emit a minimal 32-bit native PE32 GUI EXE reproducing Win7->Win10 UI failures.

    On startup, the emitted EXE:
      1. Registers window class "GentoolTestCls"
      2. Creates visible main window "BrokenWin7Main" at (80, 80, 320, 200)
      3. Creates visible popup "OffscreenPopup" at sentinel (10000, 10043, 240, 140)
      4. Calls EnableWindow(mainHwnd, FALSE) via static USER32.dll IAT
      5. Runs standard GetMessageA/TranslateMessage/DispatchMessageA loop
    """
    rdata = bytearray(0x0600)

    def put_r(off: int, data: bytes) -> int:
        rdata[off : off + len(data)] = data
        return IMAGE_BASE + RVA_RDATA + off

    def rva_r(off: int) -> int:
        return RVA_RDATA + off

    k32_funcs = [b"GetModuleHandleA", b"ExitProcess"]
    u32_funcs = [
        b"RegisterClassExA",
        b"CreateWindowExA",
        b"ShowWindow",
        b"EnableWindow",
        b"GetMessageA",
        b"TranslateMessage",
        b"DispatchMessageA",
        b"DefWindowProcA",
        b"PostQuitMessage",
    ]

    p_k32_name = rva_r(0x080)
    rdata[0x080 : 0x080 + 13] = b"KERNEL32.dll\x00"
    p_u32_name = rva_r(0x090)
    rdata[0x090 : 0x090 + 11] = b"USER32.dll\x00"

    va_cls_name = put_r(0x0A0, b"GentoolTestCls\x00")
    va_main_title = put_r(0x0B8, b"BrokenWin7Main\x00")
    va_popup_title = put_r(0x0D0, b"OffscreenPopup\x00")

    off = 0x100
    k32_hints = []
    for fn in k32_funcs:
        if off % 2:
            off += 1
        rdata[off : off + 2 + len(fn) + 1] = b"\x00\x00" + fn + b"\x00"
        k32_hints.append(RVA_RDATA + off)
        off += 2 + len(fn) + 1

    u32_hints = []
    for fn in u32_funcs:
        if off % 2:
            off += 1
        rdata[off : off + 2 + len(fn) + 1] = b"\x00\x00" + fn + b"\x00"
        u32_hints.append(RVA_RDATA + off)
        off += 2 + len(fn) + 1

    # K32 IAT at 0x000, ILT at 0x240; U32 IAT at 0x020, ILT at 0x280
    for i, h in enumerate(k32_hints):
        struct.pack_into("<I", rdata, 0x000 + i * 4, h)
        struct.pack_into("<I", rdata, 0x240 + i * 4, h)
    for i, h in enumerate(u32_hints):
        struct.pack_into("<I", rdata, 0x020 + i * 4, h)
        struct.pack_into("<I", rdata, 0x280 + i * 4, h)

    # Import descriptors at 0x300
    struct.pack_into("<IIIII", rdata, 0x300, RVA_RDATA + 0x240, 0, 0, p_k32_name, RVA_RDATA + 0x000)
    struct.pack_into("<IIIII", rdata, 0x314, RVA_RDATA + 0x280, 0, 0, p_u32_name, RVA_RDATA + 0x020)

    iat = {
        "GetModuleHandleA": IMAGE_BASE + RVA_RDATA + 0x000,
        "ExitProcess": IMAGE_BASE + RVA_RDATA + 0x004,
        "RegisterClassExA": IMAGE_BASE + RVA_RDATA + 0x020,
        "CreateWindowExA": IMAGE_BASE + RVA_RDATA + 0x024,
        "ShowWindow": IMAGE_BASE + RVA_RDATA + 0x028,
        "EnableWindow": IMAGE_BASE + RVA_RDATA + 0x02C,
        "GetMessageA": IMAGE_BASE + RVA_RDATA + 0x030,
        "TranslateMessage": IMAGE_BASE + RVA_RDATA + 0x034,
        "DispatchMessageA": IMAGE_BASE + RVA_RDATA + 0x038,
        "DefWindowProcA": IMAGE_BASE + RVA_RDATA + 0x03C,
        "PostQuitMessage": IMAGE_BASE + RVA_RDATA + 0x040,
    }

    code = bytearray()
    fixups_va = []

    def push_imm32(val: int) -> None:
        code.append(0x68)
        code.extend(struct.pack("<I", val & 0xFFFFFFFF))

    def call_iat(name: str) -> None:
        code.extend(b"\xFF\x15")
        code.extend(struct.pack("<I", iat[name]))

    # --- WndProc(HWND, UINT, WPARAM, LPARAM) @ text + 0x00 ---
    wndproc_va = IMAGE_BASE + RVA_TEXT
    code.extend(b"\x55\x89\xE5")  # push ebp; mov ebp, esp
    code.extend(b"\x83\x7D\x0C\x02")  # cmp dword [ebp+12], WM_DESTROY (2)
    j_def_pos = len(code)
    code.extend(b"\x75\x00")  # jne default
    code.extend(b"\x6A\x00")  # push 0
    call_iat("PostQuitMessage")
    code.extend(b"\x31\xC0\x5D\xC2\x10\x00")  # xor eax, eax; pop ebp; ret 16
    code[j_def_pos + 1] = len(code) - (j_def_pos + 2)
    code.extend(b"\xFF\x75\x14\xFF\x75\x10\xFF\x75\x0C\xFF\x75\x08")  # push lParam, wParam, msg, hwnd
    call_iat("DefWindowProcA")
    code.extend(b"\x5D\xC2\x10\x00")  # pop ebp; ret 16

    # --- EntryPoint @ text + len(code) ---
    entry_rva = RVA_TEXT + len(code)
    # Allocate stack frame: ebp-48..ebp-4 (WNDCLASSEXA = 48 bytes), ebp-76..ebp-49 (MSG = 28 bytes), ebp-80 (hInst), ebp-84 (hwndMain)
    code.extend(b"\x55\x89\xE5\x83\xEC\x60")  # push ebp; mov ebp, esp; sub esp, 0x60

    # GetModuleHandleA(NULL)
    code.extend(b"\x6A\x00")
    call_iat("GetModuleHandleA")
    code.extend(b"\x89\x45\xB0")  # mov [ebp-0x50], eax (hInst)

    # Zero WNDCLASSEXA [ebp-0x30 .. ebp) (12 dwords)
    for i in range(12):
        off_b = (-0x30 + i * 4) & 0xFF
        code.extend(b"\xC7\x45" + bytes([off_b]) + b"\x00\x00\x00\x00")

    # cbSize = 48 (0x30) at [ebp-0x30]
    code.extend(b"\xC7\x45\xD0" + struct.pack("<I", 48))
    # lpfnWndProc at [ebp-0x28]
    code.extend(b"\xC7\x45\xD8" + struct.pack("<I", wndproc_va))
    # hInstance at [ebp-0x1C]
    code.extend(b"\x8B\x45\xB0\x89\x45\xE4")  # mov eax, [ebp-0x50]; mov [ebp-0x1C], eax
    # hbrBackground = 6 (COLOR_WINDOW+1) at [ebp-0x10]
    code.extend(b"\xC7\x45\xF0" + struct.pack("<I", 6))
    # lpszClassName at [ebp-0x08]
    code.extend(b"\xC7\x45\xF8" + struct.pack("<I", va_cls_name))

    # lea eax, [ebp-0x30]; push eax; call RegisterClassExA
    code.extend(b"\x8D\x45\xD0\x50")
    call_iat("RegisterClassExA")

    # CreateWindowExA(0, cls, "BrokenWin7Main", WS_OVERLAPPEDWINDOW|WS_VISIBLE (0x10CF0000), 80, 80, 320, 200, 0, 0, hInst, 0)
    code.extend(b"\x6A\x00")  # lpParam=0
    code.extend(b"\xFF\x75\xB0")  # hInstance
    code.extend(b"\x6A\x00\x6A\x00")  # hMenu, hWndParent
    push_imm32(200)
    push_imm32(320)
    push_imm32(80)
    push_imm32(80)
    push_imm32(0x10CF0000)
    push_imm32(va_main_title)
    push_imm32(va_cls_name)
    code.extend(b"\x6A\x00")  # dwExStyle=0
    call_iat("CreateWindowExA")
    code.extend(b"\x89\x45\xAC")  # mov [ebp-0x54], eax (hwndMain)

    # ShowWindow(hwndMain, SW_SHOW=5)
    code.extend(b"\x6A\x05\xFF\x75\xAC")
    call_iat("ShowWindow")

    # CreateWindowExA(0, cls, "OffscreenPopup", WS_POPUP|WS_CAPTION|WS_VISIBLE (0x90C00000), 10000, 10043, 240, 140, hwndMain, 0, hInst, 0)
    code.extend(b"\x6A\x00")  # lpParam=0
    code.extend(b"\xFF\x75\xB0")  # hInstance
    code.extend(b"\x6A\x00")  # hMenu
    code.extend(b"\xFF\x75\xAC")  # hWndParent = hwndMain
    push_imm32(140)
    push_imm32(240)
    push_imm32(10043)
    push_imm32(10000)
    push_imm32(0x90C00000)
    push_imm32(va_popup_title)
    push_imm32(va_cls_name)
    code.extend(b"\x6A\x00")  # dwExStyle=0
    call_iat("CreateWindowExA")

    # EnableWindow(hwndMain, FALSE) -> classic Win7->Win10 modal disable deadlock
    code.extend(b"\x6A\x00\xFF\x75\xAC")
    call_iat("EnableWindow")

    # Message loop: while (GetMessageA(&msg, 0, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    msg_loop = len(code)
    code.extend(b"\x6A\x00\x6A\x00\x6A\x00\x8D\x45\xB4\x50")  # push 0;0;0; lea eax,[ebp-0x4C]; push eax
    call_iat("GetMessageA")
    code.extend(b"\x85\xC0")  # test eax, eax
    jle_pos = len(code)
    code.extend(b"\x7E\x00")  # jle exit
    code.extend(b"\x8D\x45\xB4\x50")
    call_iat("TranslateMessage")
    code.extend(b"\x8D\x45\xB4\x50")
    call_iat("DispatchMessageA")
    jmp_off = msg_loop - (len(code) + 2)
    code.extend(b"\xEB" + struct.pack("<b", jmp_off))
    code[jle_pos + 1] = len(code) - (jle_pos + 2)

    code.extend(b"\x6A\x00")
    call_iat("ExitProcess")

    assert len(code) <= 0x0600, f"Code section overflow: {len(code)}"
    text_sec = bytes(code).ljust(0x0600, b"\x00")
    rdata_sec = bytes(rdata)

    # PE32 Headers (0x200 bytes)
    hdr = bytearray(0x0200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    pe_off = 0x80
    hdr[pe_off : pe_off + 4] = b"PE\x00\x00"
    # Machine=0x014C (i386), NumberOfSections=2, SizeOfOptionalHeader=0x00E0, Characteristics=0x0102 (EXECUTABLE_IMAGE | 32BIT_MACHINE)
    struct.pack_into("<HHIIIHH", hdr, pe_off + 4, 0x014C, 2, 0, 0, 0, 0x00E0, 0x0102)

    opt_off = pe_off + 24
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", hdr, opt_off,
        0x010B,       # Magic PE32
        14, 0,        # Linker
        0x0600,       # SizeOfCode
        0x0600,       # SizeOfInitializedData
        0,            # SizeOfUninitializedData
        entry_rva,    # AddressOfEntryPoint
        RVA_TEXT,     # BaseOfCode
        RVA_RDATA,    # BaseOfData
        IMAGE_BASE,   # ImageBase
        0x1000,       # SectionAlignment
        0x0200,       # FileAlignment
        5, 1,         # OS Version 5.1 (XP / legacy)
        0, 0,         # ImageVersion
        5, 1,         # SubsystemVersion 5.1
        0,            # Win32VersionValue
        0x3000,       # SizeOfImage
        0x0200,       # SizeOfHeaders
        0,            # CheckSum
        2,            # Subsystem = WINDOWS_GUI
        0x0000,       # DllCharacteristics (legacy non-ASLR)
        0x100000, 0x1000, 0x100000, 0x1000,
        0,
        16,
    )
    # Import Directory at dd[1] = opt_off + 96 + 8
    struct.pack_into("<II", hdr, opt_off + 104, RVA_RDATA + 0x300, 40)

    # Section headers
    sec_off = opt_off + 0xE0
    # .text
    struct.pack_into("<8sIIIIIIHHI", hdr, sec_off,
        b".text\x00\x00\x00", 0x0600, RVA_TEXT, 0x0600, 0x0200, 0, 0, 0, 0, 0x60000020)
    # .rdata
    struct.pack_into("<8sIIIIIIHHI", hdr, sec_off + 40,
        b".rdata\x00\x00", 0x0600, RVA_RDATA, 0x0600, 0x0800, 0, 0, 0, 0, 0x40000040)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(hdr) + text_sec + rdata_sec)
    return out_path


def build_version_probe_exe(out_path: pathlib.Path) -> pathlib.Path:
    """Emit a 32-bit console-less PE32 that writes version/metrics facts to spoof_out.bin.

    The output is eight little-endian DWORDs written next to the EXE:
      [GetVersion, SetProcessDPIAware, SM_CXSCREEN, SM_CYSCREEN,
       GetVersionExA ok, major, minor, build]
    It imports statically from KERNEL32/USER32 so the shim's IAT patch reaches it.
    """
    image_base = 0x00400000
    rva_text = 0x1000
    rva_rdata = 0x2000
    rdata = bytearray(0x0600)

    def put(off: int, data: bytes) -> int:
        rdata[off : off + len(data)] = data
        return image_base + rva_rdata + off

    k32_funcs = [b"CreateFileA", b"WriteFile", b"CloseHandle", b"ExitProcess", b"GetVersion", b"GetVersionExA"]
    u32_funcs = [b"GetSystemMetrics", b"SetProcessDPIAware"]
    rdata[0x080 : 0x08D] = b"KERNEL32.dll\x00"
    rdata[0x090 : 0x09B] = b"USER32.dll\x00"
    va_filename = put(0x0A0, b"spoof_out.bin\x00")

    off = 0x100

    def add_hints(names):
        nonlocal off
        out = []
        for name in names:
            if off % 2:
                off += 1
            rdata[off : off + 2 + len(name) + 1] = b"\x00\x00" + name + b"\x00"
            out.append(rva_rdata + off)
            off += 2 + len(name) + 1
        return out

    k32_hints = add_hints(k32_funcs)
    u32_hints = add_hints(u32_funcs)
    for i, h in enumerate(k32_hints):
        struct.pack_into("<I", rdata, i * 4, h)
    for i, h in enumerate(u32_hints):
        struct.pack_into("<I", rdata, 0x20 + i * 4, h)
    struct.pack_into("<IIIII", rdata, 0x300, rva_rdata, 0, 0, rva_rdata + 0x80, rva_rdata)
    struct.pack_into("<IIIII", rdata, 0x314, rva_rdata + 0x20, 0, 0, rva_rdata + 0x90, rva_rdata + 0x20)

    iat = {
        "CreateFileA": image_base + rva_rdata + 0x00,
        "WriteFile": image_base + rva_rdata + 0x04,
        "CloseHandle": image_base + rva_rdata + 0x08,
        "ExitProcess": image_base + rva_rdata + 0x0C,
        "GetVersion": image_base + rva_rdata + 0x10,
        "GetVersionExA": image_base + rva_rdata + 0x14,
        "GetSystemMetrics": image_base + rva_rdata + 0x20,
        "SetProcessDPIAware": image_base + rva_rdata + 0x24,
    }
    code = bytearray()

    def call(name: str) -> None:
        code.extend(b"\xFF\x15" + struct.pack("<I", iat[name]))

    def pushi(val: int) -> None:
        code.extend(b"\x68" + struct.pack("<I", val & 0xFFFFFFFF))

    code.extend(b"\x55\x89\xE5\x81\xEC\x50\x01\x00\x00")  # push ebp; mov ebp, esp; sub esp, 0x150
    # Zero the 148-byte OSVERSIONINFOA at [ebp-0x140] and set dwOSVersionInfoSize.
    code.extend(b"\x8D\xBD\xC0\xFE\xFF\xFF")
    code.extend(b"\x31\xC0\xB9\x25\x00\x00\x00\xF3\xAB")
    code.extend(b"\xC7\x85\xC0\xFE\xFF\xFF\x94\x00\x00\x00")
    code.extend(b"\x8D\x85\xC0\xFE\xFF\xFF\x50")
    call("GetVersionExA")
    code.extend(b"\x89\x45\xD0")  # success -> [ebp-0x30]
    for src, dst in ((b"\xC4\xFE\xFF\xFF", b"\xD4"), (b"\xC8\xFE\xFF\xFF", b"\xD8"), (b"\xCC\xFE\xFF\xFF", b"\xDC")):
        code.extend(b"\x8B\x85" + src)  # major/minor/build
        code.extend(b"\x89\x45" + dst)
    call("GetVersion")
    code.extend(b"\x89\x45\xC0")
    call("SetProcessDPIAware")
    code.extend(b"\x89\x45\xC4")
    code.extend(b"\x6A\x00")
    call("GetSystemMetrics")
    code.extend(b"\x89\x45\xC8")
    code.extend(b"\x6A\x01")
    call("GetSystemMetrics")
    code.extend(b"\x89\x45\xCC")

    # CreateFileA("spoof_out.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0)
    code.extend(b"\x6A\x00\x68\x80\x00\x00\x00\x6A\x02\x6A\x00\x6A\x00")
    pushi(0x40000000)
    pushi(va_filename)
    call("CreateFileA")
    code.extend(b"\x89\x45\xE0")  # [ebp-0x20] = hFile
    # WriteFile(hFile, &out, 32, &written, 0)
    code.extend(b"\x6A\x00\x8D\x45\xE4\x50\x6A\x20\x8D\x45\xC0\x50\xFF\x75\xE0")
    call("WriteFile")
    code.extend(b"\xFF\x75\xE0")
    call("CloseHandle")
    code.extend(b"\x6A\x00")
    call("ExitProcess")

    assert len(code) <= 0x0600, f"Probe code overflow: {len(code)}"
    text_sec = bytes(code).ljust(0x0600, b"\x00")

    hdr = bytearray(0x0200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x014C, 2, 0, 0, 0, 0x00E0, 0x0102)
    opt = 0x98
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", hdr, opt,
        0x010B, 14, 0, 0x0600, 0x0600, 0, rva_text, rva_text, rva_rdata,
        image_base, 0x1000, 0x0200, 5, 1, 0, 0, 5, 1, 0, 0x3000, 0x0200, 0, 2,
        0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", hdr, opt + 96 + 8, rva_rdata + 0x300, 40)
    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".text\x00\x00\x00", 0x0600, rva_text, 0x0600, 0x0200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".rdata\x00\x00", 0x0600, rva_rdata, 0x0600, 0x0800, 0, 0, 0, 0, 0x40000040)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(hdr) + text_sec + bytes(rdata))
    return out_path


def build_registry_probe_exe(out_path: pathlib.Path) -> pathlib.Path:
    """Emit a 32-bit PE32 that creates HKLM\\Software\\GentoolShimProbe and a Flag DWORD.

    Writes three little-endian DWORDs to reg_out.bin next to the EXE:
      [RegCreateKeyExA result, opened key handle, RegSetValueExA result]
    """
    image_base = 0x00400000
    rva_text = 0x1000
    rva_rdata = 0x2000
    rdata = bytearray(0x0600)

    def put(off: int, data: bytes) -> int:
        rdata[off : off + len(data)] = data
        return image_base + rva_rdata + off

    k32_funcs = [b"CreateFileA", b"WriteFile", b"CloseHandle", b"ExitProcess"]
    adv_funcs = [b"RegCreateKeyExA", b"RegSetValueExA", b"RegCloseKey"]
    rdata[0x080 : 0x08D] = b"KERNEL32.dll\x00"
    rdata[0x090 : 0x09D] = b"advapi32.dll\x00"
    va_subkey = put(0x0A0, b"Software\\GentoolShimProbe\x00")
    va_value = put(0x0C0, b"Flag\x00")
    va_file = put(0x0C8, b"reg_out.bin\x00")

    off = 0x100

    def add_hints(names):
        nonlocal off
        out = []
        for name in names:
            if off % 2:
                off += 1
            rdata[off : off + 2 + len(name) + 1] = b"\x00\x00" + name + b"\x00"
            out.append(rva_rdata + off)
            off += 2 + len(name) + 1
        return out

    k32_hints = add_hints(k32_funcs)
    adv_hints = add_hints(adv_funcs)
    for i, h in enumerate(k32_hints):
        struct.pack_into("<I", rdata, i * 4, h)
    for i, h in enumerate(adv_hints):
        struct.pack_into("<I", rdata, 0x20 + i * 4, h)
    struct.pack_into("<IIIII", rdata, 0x300, rva_rdata, 0, 0, rva_rdata + 0x80, rva_rdata)
    struct.pack_into("<IIIII", rdata, 0x314, rva_rdata + 0x20, 0, 0, rva_rdata + 0x90, rva_rdata + 0x20)

    iat = {
        "CreateFileA": image_base + rva_rdata + 0x00,
        "WriteFile": image_base + rva_rdata + 0x04,
        "CloseHandle": image_base + rva_rdata + 0x08,
        "ExitProcess": image_base + rva_rdata + 0x0C,
        "RegCreateKeyExA": image_base + rva_rdata + 0x20,
        "RegSetValueExA": image_base + rva_rdata + 0x24,
        "RegCloseKey": image_base + rva_rdata + 0x28,
    }
    code = bytearray()

    def call(name: str) -> None:
        code.extend(b"\xFF\x15" + struct.pack("<I", iat[name]))

    def pushi(val: int) -> None:
        code.extend(b"\x68" + struct.pack("<I", val & 0xFFFFFFFF))

    code.extend(b"\x55\x89\xE5\x81\xEC\x00\x01\x00\x00")  # frame with 0x100 bytes
    code.extend(b"\xC7\x45\xF0\x00\x00\x00\x00")  # [ebp-0x10] hKey = 0
    code.extend(b"\xC7\x45\xEC\x00\x00\x00\x00")  # [ebp-0x14] disposition = 0
    code.extend(b"\xC7\x45\xE8\x34\x12\x00\x00")  # [ebp-0x18] value = 0x1234
    # RegCreateKeyExA(HKLM, "Software\\GentoolShimProbe", 0, 0, 0, KEY_WRITE, 0, &hKey, &disp)
    code.extend(b"\x8D\x45\xEC\x50")
    code.extend(b"\x8D\x45\xF0\x50")
    code.extend(b"\x6A\x00\x68\x06\x00\x02\x00\x6A\x00\x6A\x00\x6A\x00")
    pushi(va_subkey)
    pushi(0x80000002)
    call("RegCreateKeyExA")
    code.extend(b"\x89\x45\xC0")  # [ebp-0x40] = result
    code.extend(b"\x8B\x45\xF0\x89\x45\xC4")  # [ebp-0x3C] = handle
    code.extend(b"\x83\x7D\xC0\x00")  # cmp dword [ebp-0x40], 0
    code.extend(b"\x0F\x85\x31\x00\x00\x00")  # jne skip
    code.extend(b"\x8B\x45\xF0\x85\xC0")  # mov eax,[hKey]; test eax,eax
    code.extend(b"\x0F\x84\x26\x00\x00\x00")  # jz skip
    # RegSetValueExA(hKey, "Flag", 0, REG_DWORD, &value, 4)
    code.extend(b"\x6A\x04\x8D\x45\xE8\x50\x6A\x04\x6A\x00")
    pushi(va_value)
    code.extend(b"\xFF\x75\xF0")
    call("RegSetValueExA")
    code.extend(b"\x89\x45\xC8")  # [ebp-0x38] = result
    code.extend(b"\xFF\x75\xF0")
    call("RegCloseKey")
    code.extend(b"\xEB\x07")  # jmp write
    code.extend(b"\xC7\x45\xC8\xFF\xFF\xFF\xFF")  # skip: result = -1
    # CreateFileA / WriteFile / CloseHandle / ExitProcess
    code.extend(b"\x6A\x00\x68\x80\x00\x00\x00\x6A\x02\x6A\x00\x6A\x00")
    pushi(0x40000000)
    pushi(va_file)
    call("CreateFileA")
    code.extend(b"\x89\x45\xE0")
    code.extend(b"\x6A\x00\x8D\x45\xE4\x50\x6A\x0C\x8D\x45\xC0\x50\xFF\x75\xE0")
    call("WriteFile")
    code.extend(b"\xFF\x75\xE0")
    call("CloseHandle")
    code.extend(b"\x6A\x00")
    call("ExitProcess")

    assert len(code) <= 0x0600, f"Probe code overflow: {len(code)}"
    text_sec = bytes(code).ljust(0x0600, b"\x00")

    hdr = bytearray(0x0200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x014C, 2, 0, 0, 0, 0x00E0, 0x0102)
    opt = 0x98
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", hdr, opt,
        0x010B, 14, 0, 0x0600, 0x0600, 0, rva_text, rva_text, rva_rdata,
        image_base, 0x1000, 0x0200, 5, 1, 0, 0, 5, 1, 0, 0x3000, 0x0200, 0, 2,
        0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", hdr, opt + 96 + 8, rva_rdata + 0x300, 40)
    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".text\x00\x00\x00", 0x0600, rva_text, 0x0600, 0x0200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".rdata\x00\x00", 0x0600, rva_rdata, 0x0600, 0x0800, 0, 0, 0, 0, 0x40000040)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(hdr) + text_sec + bytes(rdata))
    return out_path
