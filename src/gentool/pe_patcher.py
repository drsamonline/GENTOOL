"""Generic PE32/PE32+ binary patch engine with .reloc clearing, ReadOnly safety, and rollback."""

import array
import hashlib
import json
import os
import sys
import pathlib
import shutil
import struct
import time
from typing import Dict, Iterable, List, Set

from .fsutil import atomic_write, make_writable
from .journal import Journal


def _compute_pe_checksum_slow(buf: bytes) -> int:
    """Reference implementation: the literal algorithm, one word at a time.

    Kept as the correctness oracle for the fast path and used when the checksum
    field sits at an odd offset. Never call it in a hot path.
    """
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


def compute_pe_checksum(buf: bytes) -> int:
    """Compute the standard Windows PE CheckSum (16-bit carry-folded sum + file length).

    Summed with ``array('H')`` so the addition happens in C rather than in a
    Python loop. The literal implementation took ~34 s on a 100 MB binary, which
    made ``patch-pe`` over large files look hung; this is ~50x faster and is
    asserted equal to it on random data.
    """
    if len(buf) < 0x100 or buf[:2] != b"MZ":
        return 0
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    checksum_off = e_lfanew + 24 + 64
    if checksum_off + 4 > len(buf):
        return 0
    # A valid PE has a 4-aligned e_lfanew, so checksum_off is always even. If a
    # malformed file puts it at an odd offset the field straddles three words and
    # the fast path cannot express the exclusion, so fall back rather than guess.
    if checksum_off % 2:
        return _compute_pe_checksum_slow(buf)

    limit = len(buf) - (len(buf) % 2)

    # memoryview avoids copying the buffer; array('H') lets sum() run in C.
    words = array.array("H")
    words.frombytes(memoryview(buf)[:limit])
    if sys.byteorder != "little":  # pragma: no cover - PE files are little-endian
        words.byteswap()
    total = sum(words)

    # The checksum field never includes itself: drop the two words it occupies.
    index = checksum_off // 2
    total -= words[index] + words[index + 1]

    if len(buf) % 2:
        total += buf[-1]

    while total >> 16:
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


class PatchSpecError(ValueError):
    """The patch specification is malformed, or does not describe these files."""


class PatchApplyError(RuntimeError):
    """Applying a validated specification failed; changes were rolled back."""


_REQUIRED_HASH_KEYS = ("orig_sha256", "patched_sha256")


def _validate_entry(rel_file: str, info: object, target_root: pathlib.Path) -> Dict[str, object]:
    """Resolve one spec entry and check it against the file on disk.

    Returns a plan record. Raises before anything is written, so a specification
    that is wrong about any file leaves every file untouched.
    """
    if not isinstance(info, dict):
        raise PatchSpecError(f"{rel_file}: entry must be a JSON object")

    fp = (target_root / rel_file).resolve()
    if not fp.is_relative_to(target_root) or fp == target_root:
        raise PatchSpecError(f"{rel_file}: path escapes the target directory")
    if not fp.is_file():
        raise FileNotFoundError(f"Target file missing: {fp}")

    for key in _REQUIRED_HASH_KEYS:
        value = info.get(key)
        if not isinstance(value, str) or len(value) != 64:
            raise PatchSpecError(
                f"{rel_file}: '{key}' is required and must be a 64-character SHA-256. "
                "Generate the spec with 'gentool diff-pe', which locks both hashes."
            )

    regions = info.get("regions")
    if not isinstance(regions, list) or not regions:
        raise PatchSpecError(f"{rel_file}: 'regions' must be a non-empty list")

    original = fp.read_bytes()
    original_sha = hashlib.sha256(original).hexdigest()
    orig_expected = str(info["orig_sha256"]).lower()
    patched_expected = str(info["patched_sha256"]).lower()

    if original_sha == patched_expected:
        return {"rel": rel_file, "path": fp, "status": "already_patched",
                "original": original, "patched": original, "regions": 0, "cleared": []}

    if original_sha != orig_expected:
        raise PatchSpecError(
            f"{rel_file}: file is not the build this spec describes "
            f"(expected orig_sha256 {orig_expected[:16]}..., found {original_sha[:16]}...)"
        )

    expected_size = info.get("size")
    if expected_size is not None and len(original) != int(expected_size):
        raise PatchSpecError(
            f"{rel_file}: size {len(original)} != expected {expected_size}"
        )

    buf = bytearray(original)
    for region in regions:
        if not isinstance(region, (list, tuple)) or len(region) != 3:
            raise PatchSpecError(f"{rel_file}: each region must be [offset, original_hex, patch_hex]")
        off, orig_hex, patch_hex = region
        ob = bytes.fromhex(str(orig_hex))
        pb = bytes.fromhex(str(patch_hex))
        if len(ob) != len(pb):
            raise PatchSpecError(f"{rel_file}: patch length mismatch at 0x{int(off):x}")
        if off < 0 or off + len(ob) > len(buf):
            raise PatchSpecError(f"{rel_file}: region at 0x{int(off):x} runs past the end of the file")
        if buf[off : off + len(ob)] != ob:
            raise PatchSpecError(
                f"{rel_file}: bytes at 0x{int(off):x} do not match the expected original bytes"
            )
        buf[off : off + len(pb)] = pb

    cleared = clear_relocations(buf, info.get("clear_reloc_rvas", []))
    if info.get("update_checksum", False):
        update_pe_checksum(buf)

    patched = bytes(buf)
    new_sha = hashlib.sha256(patched).hexdigest()
    if new_sha != patched_expected:
        raise PatchApplyError(
            f"{rel_file}: applying this spec produced {new_sha[:16]}..., "
            f"but the spec promises {patched_expected[:16]}..."
        )

    return {"rel": rel_file, "path": fp, "status": "patched", "original": original,
            "patched": patched, "regions": len(regions), "cleared": cleared}


def apply_patch_spec(
    target_dir: pathlib.Path,
    spec_path: pathlib.Path,
    backup: bool = True,
    dry_run: bool = False,
    journal_path: pathlib.Path | None = None,
) -> Dict[str, object]:
    """Apply a JSON PE patch specification to binaries inside ``target_dir``.

    Two phases, so a bad spec can never leave a half-patched application:

    1. **Validate** every file and every region against the file on disk,
       checking both SHA-256 locks and the expected original bytes. Nothing is
       written in this phase.
    2. **Write**, atomically, only if phase 1 passed for every file. If a write
       still fails (a lock, a full disk), the files already written are restored
       from the copies held in memory before the error is re-raised.
    """
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PatchSpecError(f"{spec_path}: not valid JSON ({exc})") from None
    if not isinstance(spec, dict) or not spec:
        raise PatchSpecError(f"{spec_path}: spec must be a non-empty JSON object")

    journal = Journal(journal_path)
    target_root = pathlib.Path(target_dir).resolve()
    if not target_root.is_dir():
        raise NotADirectoryError(f"Target directory not found: {target_root}")

    # ---- phase 1: validate everything, write nothing ----
    plan = [_validate_entry(rel, info, target_root) for rel, info in spec.items()]
    pending = [item for item in plan if item["status"] == "patched"]

    def _summary(item: Dict[str, object], status: str) -> Dict[str, object]:
        record = {
            "file": item["rel"],
            "status": status,
            "regions": item["regions"],
            "cleared_relocs": item["cleared"],
            "sha256": hashlib.sha256(item["patched"]).hexdigest()[:16],
        }
        return record

    results = [_summary(item, "already_patched") for item in plan if item["status"] != "patched"]

    if dry_run:
        results.extend(_summary(item, "dry_run") for item in pending)
        return {"results": results, "backup_dir": None, "dry_run": True}

    # ---- phase 2: write, atomically, with rollback ----
    bak_dir = target_root / f"_gentool_backup_{time.strftime('%Y%m%d_%H%M%S')}"
    written: List[Dict[str, object]] = []
    try:
        for item in pending:
            fp = item["path"]
            backup_path = None
            if backup:
                bp = bak_dir / item["rel"]
                bp.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fp, bp)
                backup_path = bp
            make_writable(fp)
            atomic_write(fp, item["patched"])
            written.append(item)
            # Record the change so `gentool undo` can reverse it without the
            # user hunting for a backup directory by timestamp.
            journal.record(
                tool="patch-pe",
                target=fp,
                before_sha256=hashlib.sha256(item["original"]).hexdigest(),
                after_sha256=hashlib.sha256(item["patched"]).hexdigest(),
                backup=backup_path,
            )
    except BaseException as exc:
        for item in reversed(written):
            try:
                atomic_write(item["path"], item["original"])
            except OSError:
                pass
        if isinstance(exc, (PatchSpecError, PatchApplyError)):
            raise
        raise PatchApplyError(
            f"Writing {len(written)} file(s) failed; those writes were rolled back: {exc}"
        ) from exc

    results.extend(_summary(item, "patched") for item in pending)
    return {
        "results": results,
        "backup_dir": str(bak_dir) if (backup and bak_dir.exists()) else None,
    }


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
