"""Generic PE32/PE32+ binary patch engine with .reloc clearing, ReadOnly safety, and rollback."""

import hashlib
import json
import os
import pathlib
import shutil
import struct
import time
from typing import Dict, Iterable, List, Set


def compute_pe_checksum(buf: bytes) -> int:
    """Compute standard Windows PE CheckSum (16-bit carry-folded sum + file length)."""
    if len(buf) < 0x100 or buf[:2] != b"MZ":
        return 0
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    checksum_off = e_lfanew + 24 + 64
    if checksum_off + 4 > len(buf):
        return 0
    total = 0
    limit = len(buf) - (len(buf) % 2)
    for off in range(0, limit, 2):
        if checksum_off <= off < checksum_off + 4:
            continue
        val = buf[off] | (buf[off + 1] << 8)
        total += val
        total = (total & 0xFFFF) + (total >> 16)
    if len(buf) % 2:
        total += buf[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(buf)) & 0xFFFFFFFF


def update_pe_checksum(buf: bytearray) -> int:
    """Write recalculated PE CheckSum into OptionalHeader.CheckSum and return it."""
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return 0
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    checksum_off = e_lfanew + 24 + 64
    if e_lfanew + 26 > len(buf) or buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return 0
    if checksum_off + 4 > len(buf):
        return 0
    csum = compute_pe_checksum(bytes(buf))
    struct.pack_into("<I", buf, checksum_off, csum)
    return csum


def clear_relocations(buf: bytearray, target_rvas: Iterable[int]) -> List[str]:
    """Zero relocation types in .reloc for patched instruction operand RVAs."""
    rva_set: Set[int] = set(target_rvas)
    if not rva_set or len(buf) < 0x40 or buf[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    coff_off = e_lfanew + 4
    if coff_off + 22 > len(buf) or buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return []
    _, num_sec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", buf, coff_off)
    opt_off = coff_off + 20
    opt_magic = struct.unpack_from("<H", buf, opt_off)[0]
    dd_off = opt_off + (112 if opt_magic == 0x20B else 96)
    if dd_off + 48 > len(buf):
        return []
    reloc_rva, reloc_sz = struct.unpack_from("<II", buf, dd_off + 40)
    if not reloc_rva or not reloc_sz:
        return []

    sec_off = opt_off + opt_sz
    reloc_raw = -1
    for i in range(num_sec):
        s_off = sec_off + i * 40
        vsz, srva, rsz, ptr = struct.unpack_from("<IIII", buf, s_off + 8)
        if srva <= reloc_rva < srva + max(vsz, rsz):
            reloc_raw = ptr + (reloc_rva - srva)
            break
    if reloc_raw < 0:
        return []

    pos = reloc_raw
    end = reloc_raw + reloc_sz
    cleared: List[str] = []
    while pos + 8 <= end:
        page_rva, blk_sz = struct.unpack_from("<II", buf, pos)
        if blk_sz == 0:
            break
        cnt = (blk_sz - 8) // 2
        for idx in range(cnt):
            w_off = pos + 8 + idx * 2
            w = struct.unpack_from("<H", buf, w_off)[0]
            rtype = w >> 12
            rva = page_rva + (w & 0x0FFF)
            if rtype != 0 and rva in rva_set:
                struct.pack_into("<H", buf, w_off, w & 0x0FFF)
                cleared.append(hex(rva))
        pos += blk_sz
    return cleared


def apply_patch_spec(
    target_dir: pathlib.Path,
    spec_path: pathlib.Path,
    backup: bool = True,
    dry_run: bool = False,
) -> Dict[str, object]:
    """Apply a JSON PE patch specification to binaries inside target_dir."""
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    target_root = target_dir.resolve()
    bak_dir = target_root / f"_gentool_backup_{time.strftime('%Y%m%d_%H%M%S')}"
    results = []

    for rel_file, info in spec.items():
        fp = (target_root / rel_file).resolve()
        if not fp.is_relative_to(target_root) or fp == target_root:
            raise ValueError(f"Unsafe target file path escapes target_dir: {rel_file}")
        if not fp.is_file():
            raise FileNotFoundError(f"Target file missing: {fp}")
        cur = fp.read_bytes()
        cur_sha = hashlib.sha256(cur).hexdigest()
        expected_patched = info.get("patched_sha256", "")
        if expected_patched and cur_sha == expected_patched:
            results.append({"file": rel_file, "status": "already_patched", "sha256": cur_sha[:16]})
            continue

        expected_size = info.get("size")
        if expected_size is not None and len(cur) != expected_size:
            raise RuntimeError(f"{rel_file} size {len(cur)} != expected {expected_size}")

        buf = bytearray(cur)
        for off, orig_hex, patch_hex in info["regions"]:
            ob = bytes.fromhex(orig_hex)
            pb = bytes.fromhex(patch_hex)
            if len(ob) != len(pb):
                raise ValueError(f"Patch length mismatch at 0x{off:x} in {rel_file}")
            if buf[off : off + len(ob)] != ob:
                raise RuntimeError(f"{rel_file} bytes at 0x{off:x} do not match expected original bytes")
            buf[off : off + len(pb)] = pb

        cleared = clear_relocations(buf, info.get("clear_reloc_rvas", []))
        if info.get("update_checksum", False):
            update_pe_checksum(buf)
        new_sha = hashlib.sha256(bytes(buf)).hexdigest()
        if expected_patched and cur_sha == info.get("orig_sha256") and new_sha != expected_patched:
            raise AssertionError(f"Post-patch SHA mismatch for {rel_file}: {new_sha}")

        if not dry_run:
            if backup:
                bp = bak_dir / rel_file
                bp.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fp, bp)
            try:
                os.chmod(fp, 0o666)
            except OSError:
                pass
            fp.write_bytes(bytes(buf))

        results.append(
            {
                "file": rel_file,
                "status": "dry_run" if dry_run else "patched",
                "regions": len(info["regions"]),
                "cleared_relocs": cleared,
                "sha256": new_sha[:16],
            }
        )

    return {"results": results, "backup_dir": str(bak_dir) if (backup and not dry_run and bak_dir.exists()) else None}


def restore_backup(target_dir: pathlib.Path) -> List[str]:
    """Restore files from the latest _gentool_backup_* directory."""
    baks = sorted(target_dir.glob("_gentool_backup_*"))
    if not baks:
        raise FileNotFoundError(f"No _gentool_backup_* directory in {target_dir}")
    latest = baks[-1]
    restored = []
    for src in latest.rglob("*"):
        if not src.is_file():
            continue
        rel = src.relative_to(latest)
        dst = target_dir / rel
        try:
            os.chmod(dst, 0o666)
        except OSError:
            pass
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        restored.append(rel.as_posix())
    return restored
