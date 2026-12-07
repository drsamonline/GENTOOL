"""Generic InstallShield 6.x (ISc() CAB parser, MD5 verifier, and extractor."""

import hashlib
import os
import pathlib
import shutil
import struct
import time
import zlib
from dataclasses import dataclass
from typing import Dict, Iterator, List, Tuple
from .fsutil import atomic_write


@dataclass
class CabEntry:
    """Single file descriptor entry from an InstallShield 6 data1.hdr."""

    rel_path: str
    volume_id: int
    flags: int
    expanded_size: int
    compressed_size: int
    data_offset: int
    md5_hex: str


def _read_cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    return buf[off:end].decode("latin-1") if end != -1 else ""


def parse_is6_header(disk1_dir: pathlib.Path) -> List[CabEntry]:
    """Parse data1.hdr (or embedded ISc( header in data1.cab) and return all file descriptors."""
    hdr_path = disk1_dir / "data1.hdr"
    if not hdr_path.is_file():
        cab1 = disk1_dir / "data1.cab"
        if cab1.is_file() and cab1.open("rb").read(4) == b"ISc(":
            hdr_path = cab1
        else:
            raise FileNotFoundError(f"Missing data1.hdr in {disk1_dir}")

    hdr = hdr_path.read_bytes()
    if len(hdr) < 0x220 or hdr[:4] != b"ISc(":
        raise ValueError(f"Not a valid InstallShield ISc( header: {hdr_path}")

    cab_off = struct.unpack_from("<I", hdr, 0x0C)[0]
    vals = struct.unpack_from("<20I", hdr, cab_off)
    ft_off = cab_off + vals[3]
    dir_count, dir_size, file_count = vals[7], vals[9], vals[10]

    dirs = [
        _read_cstr(hdr, ft_off + struct.unpack_from("<I", hdr, ft_off + i * 4)[0])
        for i in range(dir_count)
    ]
    base = ft_off + dir_size

    entries: List[CabEntry] = []
    for i in range(file_count):
        off = base + i * 0x57
        flags, exp_sz, comp_sz, data_off = struct.unpack_from("<HQQQ", hdr, off)
        md5_hex = hdr[off + 0x1A : off + 0x2A].hex()
        name_off, dir_idx = struct.unpack_from("<IH", hdr, off + 0x3A)
        vol_id = hdr[off + 0x55]
        nm = _read_cstr(hdr, ft_off + name_off)
        dn = dirs[dir_idx] if dir_idx < len(dirs) else ""
        if not dn or dn.startswith("http://"):
            continue
        rel = dn.replace("\\", "/") + "/" + nm
        entries.append(
            CabEntry(
                rel_path=rel,
                volume_id=vol_id,
                flags=flags,
                expanded_size=exp_sz,
                compressed_size=comp_sz,
                data_offset=data_off,
                md5_hex=md5_hex,
            )
        )
    return entries


def iter_is6_files(disk1_dir: pathlib.Path) -> Iterator[Tuple[CabEntry, bytes]]:
    """Decompress and MD5-verify every entry from data*.cab in disk1_dir."""
    entries = parse_is6_header(disk1_dir)
    cab_handles: Dict[pathlib.Path, object] = {}
    try:
        for ent in entries:
            cab_path = disk1_dir / f"data{ent.volume_id}.cab"
            if cab_path not in cab_handles:
                cab_handles[cab_path] = cab_path.open("rb")
            cf = cab_handles[cab_path]
            cf.seek(ent.data_offset)
            raw = cf.read(ent.compressed_size)

            if ent.flags & 0x04:
                pos = 0
                out = bytearray()
                while pos + 2 <= len(raw):
                    clen = struct.unpack_from("<H", raw, pos)[0]
                    pos += 2
                    if clen == 0 or pos + clen > len(raw):
                        break
                    out += zlib.decompress(raw[pos : pos + clen], -15)
                    pos += clen
                data = bytes(out)
            else:
                data = raw

            if len(data) != ent.expanded_size:
                raise ValueError(
                    f"Size mismatch for {ent.rel_path}: {len(data)} != {ent.expanded_size}"
                )
            if hashlib.md5(data).hexdigest() != ent.md5_hex:
                raise ValueError(f"MD5 mismatch for {ent.rel_path}")
            yield ent, data
    finally:
        for fh in cab_handles.values():
            fh.close()


def extract_is6_cab(
    disk1_dir: pathlib.Path,
    out_dir: pathlib.Path,
    preserve_existing_prefixes: Tuple[str, ...] = (),
    backup_overwritten: bool = False,
) -> Dict[str, int]:
    """Extract all verified files from an InstallShield 6 CAB directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    bak_dir = out_dir / f"_is6_backup_{time.strftime('%Y%m%d_%H%M%S')}"
    written = 0
    skipped = 0
    backed_up = 0

    out_root = out_dir.resolve()
    for ent, data in iter_is6_files(disk1_dir):
        rel_norm = ent.rel_path.lstrip("/").replace("/", os.sep)
        dest = (out_root / rel_norm).resolve()
        if not dest.is_relative_to(out_root) or dest == out_root:
            continue
        low = ent.rel_path.lower()
        if dest.exists() and preserve_existing_prefixes and low.startswith(preserve_existing_prefixes):
            skipped += 1
            continue
        if dest.exists():
            if dest.stat().st_size == len(data) and hashlib.sha256(dest.read_bytes()).hexdigest() == hashlib.sha256(data).hexdigest():
                skipped += 1
                continue
            if backup_overwritten:
                bp = bak_dir / rel_norm
                bp.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dest, bp)
                backed_up += 1
            try:
                os.chmod(dest, 0o666)
            except OSError:
                pass
        dest.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(dest, data)
        written += 1

    return {"written": written, "skipped": skipped, "backed_up": backed_up}
