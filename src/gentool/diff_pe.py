"""Static binary diff that emits a SHA-256-locked gentool PE patch spec."""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct
from typing import Dict, List, Optional

import pefile
from .fsutil import atomic_write


def _is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = struct.unpack_from("<I", data, 0x3C)[0]
    return off + 4 <= len(data) and data[off : off + 4] == b"PE\x00\x00"


def _reloc_rvas(pe: pefile.PE) -> List[int]:
    rvas: List[int] = []
    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
        for entry in getattr(block, "entries", []):
            if entry.type != 0:
                rvas.append(entry.rva)
    return rvas


def diff_files(
    old_path: pathlib.Path,
    new_path: pathlib.Path,
    rel_name: Optional[str] = None,
) -> Dict[str, object]:
    """Return a patch-spec mapping ready for :func:`pe_patcher.apply_patch_spec`."""
    old = old_path.read_bytes()
    new = new_path.read_bytes()
    if len(old) != len(new):
        raise ValueError(
            f"PE patch specs require equal sizes ({len(old)} != {len(new)}); "
            "rebuilding a binary cannot be expressed as an in-place patch"
        )

    regions: List[List[object]] = []
    start = None
    for idx in range(len(old)):
        if old[idx] != new[idx]:
            if start is None:
                start = idx
        elif start is not None:
            regions.append([start, old[start:idx].hex(), new[start:idx].hex()])
            start = None
    if start is not None:
        regions.append([start, old[start:].hex(), new[start:].hex()])

    is_pe = _is_pe(old)
    clear: List[str] = []
    if is_pe and regions:
        pe = pefile.PE(data=old, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        changed_offsets = set()
        for off, orig_hex, _ in regions:
            changed_offsets.update(range(off, off + len(orig_hex) // 2))
        for rva in _reloc_rvas(pe):
            try:
                off = pe.get_offset_from_rva(rva)
            except pefile.PEFormatError:
                continue
            if off in changed_offsets:
                clear.append(hex(rva))

    name = rel_name or new_path.name
    entry = {
        "size": len(old),
        "orig_sha256": hashlib.sha256(old).hexdigest(),
        "patched_sha256": hashlib.sha256(new).hexdigest(),
        "regions": regions,
        "clear_reloc_rvas": clear,
        "update_checksum": is_pe,
    }
    return {name: entry}


def write_patch_spec(
    old_path: pathlib.Path,
    new_path: pathlib.Path,
    out_path: pathlib.Path,
    rel_name: Optional[str] = None,
) -> Dict[str, object]:
    spec = diff_files(old_path, new_path, rel_name=rel_name)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(out_path, (json.dumps(spec, indent=2) + "\n").encode("utf-8"))
    entry = next(iter(spec.values()))
    return {
        "out": str(out_path),
        "file": next(iter(spec)),
        "regions": len(entry["regions"]),
        "cleared_relocs": entry["clear_reloc_rvas"],
        "patched_sha256": entry["patched_sha256"],
    }
