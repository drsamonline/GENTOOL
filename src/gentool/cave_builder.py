"""PE code-cave discovery/injection and dialog-template (DLGTEMPLATE) style patching.

The cave injector only places caller-supplied position-independent bytes into
existing executable padding; it never invents absolute addresses or relocations.
Dialog patching rewrites the ``style`` DWORD of RT_DIALOG templates in place while
preserving ``DS_SETFONT`` (0x40) and every other style bit.
"""

from __future__ import annotations

import pathlib
import struct
from typing import Dict, List, Optional

import pefile
from .fsutil import atomic_write

from .pe_patcher import update_pe_checksum

IMAGE_SCN_MEM_EXECUTE = 0x20000000
WS_POPUP = 0x80000000
WS_CHILD = 0x40000000
DS_SETFONT = 0x00000040
RT_DIALOG = 5


def _load(data: bytes) -> pefile.PE:
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ]
    )
    return pe


def find_code_caves(
    path: pathlib.Path,
    min_size: int = 16,
    fillers: bytes = (b"\x00", b"\xcc"),
) -> List[Dict[str, object]]:
    """Return executable padding runs (zero/INT3) of at least ``min_size`` bytes."""
    if min_size <= 0:
        raise ValueError("min_size must be positive")
    raw = path.read_bytes()
    pe = _load(raw)
    caves: List[Dict[str, object]] = []
    for section in pe.sections:
        if not (section.Characteristics & IMAGE_SCN_MEM_EXECUTE):
            continue
        data = section.get_data()
        if not data:
            continue
        run_start = None
        run_byte = 0
        for idx, byte in enumerate(data + b"\xff"):
            is_filler = idx < len(data) and any(byte == f[0] for f in fillers)
            if is_filler:
                if run_start is None:
                    run_start, run_byte = idx, byte
                continue
            if run_start is not None:
                size = idx - run_start
                if size >= min_size:
                    caves.append(
                        {
                            "section": section.Name.rstrip(b"\x00").decode("ascii", "replace"),
                            "rva": section.VirtualAddress + run_start,
                            "va": pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress + run_start,
                            "file_offset": section.PointerToRawData + run_start,
                            "size": size,
                            "filler": f"0x{run_byte:02x}",
                        }
                    )
                run_start = None
    caves.sort(key=lambda c: int(c["size"]), reverse=True)
    return caves


def build_pic_stub(pop_register: str = "eax") -> bytes:
    """Return ``call $+5; pop <reg>`` — a relocation-free way to learn the RIP/EIP."""
    pops = {"eax": 0x58, "ecx": 0x59, "edx": 0x5A, "ebx": 0x5B, "ebp": 0x5D, "esi": 0x5E, "edi": 0x5F}
    reg = pop_register.lower()
    if reg not in pops:
        raise ValueError(f"Unsupported register: {pop_register}")
    return b"\xE8\x00\x00\x00\x00" + bytes([pops[reg]])


def inject_code_cave(
    path: pathlib.Path,
    code: bytes,
    out_path: Optional[pathlib.Path] = None,
    min_size: int = 16,
    cave: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    """Write ``code`` into an existing executable cave and fix the PE checksum."""
    if not code:
        raise ValueError("code must not be empty")
    raw = bytearray(path.read_bytes())
    # Parse once to validate the target before writing into it; the handle
    # itself is not needed here (cave search re-reads the file).
    _load(bytes(raw))
    chosen = cave
    if chosen is None:
        caves = find_code_caves(path, min_size=max(min_size, len(code)))
        if not caves:
            raise ValueError(f"No executable cave of at least {max(min_size, len(code))} bytes in {path}")
        chosen = caves[0]
    if len(code) > int(chosen["size"]):
        raise ValueError(f"Code ({len(code)} bytes) exceeds cave size ({chosen['size']})")
    off = int(chosen["file_offset"])
    raw[off : off + len(code)] = code
    checksum = update_pe_checksum(raw)
    dest = out_path or path
    atomic_write(dest, bytes(raw))
    return {
        "file": str(dest),
        "rva": hex(int(chosen["rva"])),
        "va": hex(int(chosen["va"])),
        "file_offset": hex(off),
        "size": len(code),
        "checksum": checksum,
    }


def _dialog_resources(pe: pefile.PE):
    resource_dir = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if resource_dir is None:
        return
    for type_entry in resource_dir.entries:
        if type_entry.id != RT_DIALOG or not getattr(type_entry, "directory", None):
            continue
        for name_entry in type_entry.directory.entries:
            if not getattr(name_entry, "directory", None):
                continue
            for lang_entry in name_entry.directory.entries:
                data = getattr(lang_entry, "data", None)
                if data is None:
                    continue
                yield name_entry, data.struct.OffsetToData, data.struct.Size


def iter_dialog_templates(path: pathlib.Path):
    """Yield dialog resource metadata, including the current and patched style."""
    raw = path.read_bytes()
    pe = _load(raw)
    for name_entry, rva, size in _dialog_resources(pe):
        off = pe.get_offset_from_rva(rva)
        if off < 0 or off + 8 > len(raw):
            continue
        style = struct.unpack_from("<I", raw, off)[0]
        yield {
            "resource": name_entry.name.string.decode("utf-8", "replace")
            if getattr(name_entry, "name", None)
            else str(name_entry.id),
            "rva": rva,
            "file_offset": off,
            "size": size,
            "style": style,
            "is_popup": bool(style & WS_POPUP),
            "is_child": bool(style & WS_CHILD),
            "setfont": bool(style & DS_SETFONT),
        }


def patch_dialog_style(
    path: pathlib.Path,
    resource: Optional[str] = None,
    out_path: Optional[pathlib.Path] = None,
) -> Dict[str, object]:
    """Convert RT_DIALOG templates from WS_POPUP to WS_CHILD, preserving DS_SETFONT."""
    raw = bytearray(path.read_bytes())
    pe = _load(bytes(raw))
    patched: List[Dict[str, object]] = []
    seen = 0
    for name_entry, rva, _size in _dialog_resources(pe):
        res_id = (
            name_entry.name.string.decode("utf-8", "replace")
            if getattr(name_entry, "name", None)
            else str(name_entry.id)
        )
        if resource is not None and resource not in (res_id, f"#{name_entry.id}"):
            continue
        seen += 1
        off = pe.get_offset_from_rva(rva)
        if off < 0 or off + 4 > len(raw):
            continue
        old = struct.unpack_from("<I", raw, off)[0]
        new = (old & ~WS_POPUP) | WS_CHILD
        if new == old:
            continue
        struct.pack_into("<I", raw, off, new)
        patched.append(
            {
                "resource": res_id,
                "file_offset": hex(off),
                "style_before": hex(old),
                "style_after": hex(new),
                "setfont_preserved": bool((old & DS_SETFONT) == (new & DS_SETFONT)),
            }
        )
    if resource is not None and seen == 0:
        raise ValueError(f"Dialog resource not found: {resource}")
    checksum = update_pe_checksum(raw)
    dest = out_path or path
    atomic_write(dest, bytes(raw))
    return {
        "file": str(dest),
        "patched": patched,
        "count": len(patched),
        "checksum": checksum,
    }
