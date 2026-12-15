"""Generic InstallShield 6.x (ISc() CAB parser, MD5 verifier, and extractor."""

import hashlib
import os
import pathlib
import shutil
import struct
import time
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from .fsutil import atomic_write, make_writable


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


def _need(buf: bytes, off: int, size: int, what: str, path: pathlib.Path) -> None:
    """Bounds-check a read before struct.unpack_from sees it.

    A truncated or hostile data1.hdr used to surface as ``struct.error`` from
    inside the parse loop, which says nothing about which field was short.
    """
    if off < 0 or size < 0 or off + size > len(buf):
        raise ValueError(
            f"{path.name} is truncated or malformed: {what} needs bytes "
            f"[{off:#x}:{off + size:#x}] but the file is {len(buf):#x} bytes"
        )


def _read_cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    return buf[off:end].decode("latin-1") if end != -1 else ""


def parse_is6_header(disk1_dir: pathlib.Path) -> list[CabEntry]:
    """Parse data1.hdr (or embedded ISc( header in data1.cab) and return all file descriptors."""
    hdr_path = disk1_dir / "data1.hdr"
    if not hdr_path.is_file():
        cab1 = disk1_dir / "data1.cab"
        if cab1.is_file():
            with cab1.open("rb") as probe:
                is_embedded = probe.read(4) == b"ISc("
            if is_embedded:
                hdr_path = cab1
            else:
                raise FileNotFoundError(f"Missing data1.hdr in {disk1_dir}")
        else:
            raise FileNotFoundError(f"Missing data1.hdr in {disk1_dir}")

    hdr = hdr_path.read_bytes()
    if len(hdr) < 0x220 or hdr[:4] != b"ISc(":
        raise ValueError(f"Not a valid InstallShield ISc( header: {hdr_path}")

    cab_off = struct.unpack_from("<I", hdr, 0x0C)[0]
    _need(hdr, cab_off, 20 * 4, "the ISc( cabinet descriptor", hdr_path)
    vals = struct.unpack_from("<20I", hdr, cab_off)
    ft_off = cab_off + vals[3]
    dir_count, dir_size, file_count = vals[7], vals[9], vals[10]
    _need(hdr, ft_off, 0, "the file table", hdr_path)
    if dir_count > 4096 or file_count > 200_000:
        raise ValueError(
            f"{hdr_path.name} declares {dir_count} directories and {file_count} files; "
            "that is not a plausible InstallShield 6 header"
        )
    _need(hdr, ft_off, dir_count * 4, "the directory name table", hdr_path)

    dirs = [
        _read_cstr(hdr, ft_off + struct.unpack_from("<I", hdr, ft_off + i * 4)[0])
        for i in range(dir_count)
    ]
    base = ft_off + dir_size

    entries: list[CabEntry] = []
    _need(hdr, base, file_count * 0x57, "the file descriptor table", hdr_path)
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


def _inflate_block(raw: bytes, limit: int, rel_path: str) -> bytes:
    """Inflate one compressed block, and keep this module's error contract.

    Every other rejection in this file is a `ValueError` ("a malformed file must
    produce a defined failure", which `tests/test_properties.py` asserts without
    coverage guidance). `zlib.error` is neither a `ValueError` nor an `OSError`,
    so a corrupt deflate stream escaped the contract and everything that relies
    on it: the nightly fuzz run on 2026-12-14T19:23Z fed `iter_is6_files` a
    stream that answered "invalid stored block lengths", and the harness — whose
    except clause names `ValueError` and `OSError` — died with exit 77 instead of
    recording a defined failure. `limit` is the remaining declared size plus one,
    so the caller can still tell "expanded too far" from "corrupt".
    """
    try:
        return zlib.decompressobj(-15).decompress(raw, limit)
    except zlib.error as exc:
        raise ValueError(
            f"Corrupt compressed block for {rel_path}: {exc}"
        ) from exc


def iter_is6_files(disk1_dir: pathlib.Path) -> Iterator[tuple[CabEntry, bytes]]:
    """Decompress and MD5-verify every entry from data*.cab in disk1_dir."""
    entries = parse_is6_header(disk1_dir)
    cab_handles: dict[pathlib.Path, object] = {}
    try:
        for ent in entries:
            cab_path = disk1_dir / f"data{ent.volume_id}.cab"
            if cab_path not in cab_handles:
                cab_handles[cab_path] = cab_path.open("rb")
            cf = cab_handles[cab_path]
            cf.seek(ent.data_offset)
            # `compressed_size` comes out of the header, so it is attacker-controlled,
            # and `BufferedReader.read(n)` ALLOCATES n bytes before it reads any: a
            # 697-byte cabinet declaring 2**60 compressed bytes took the process down
            # with MemoryError before a single byte was parsed (fuzz artifact
            # crash-21b0f631, 2026-12-11, exit 77 on the nightly run). Read what the
            # cabinet actually holds and refuse the entry that lies about it.
            available = os.fstat(cf.fileno()).st_size - ent.data_offset
            if available < 0:
                raise ValueError(
                    f"{ent.rel_path} starts at offset {ent.data_offset} in "
                    f"{cab_path.name}, which is past the end of the file"
                )
            if ent.compressed_size > available:
                raise ValueError(
                    f"{ent.rel_path} declares {ent.compressed_size} compressed bytes "
                    f"but {cab_path.name} holds {available} from offset "
                    f"{ent.data_offset} — the cabinet is truncated or lying"
                )
            raw = cf.read(ent.compressed_size)

            if ent.flags & 0x04:
                pos = 0
                out = bytearray()
                # Cap every decompress at the size the header declares. Without
                # this, a hostile cabinet could ship a few KB of compressed data
                # that expands to gigabytes and takes the process down before the
                # size check below ever runs — the check happens after the
                # allocation, which is too late.
                limit = ent.expanded_size
                while pos + 2 <= len(raw):
                    clen = struct.unpack_from("<H", raw, pos)[0]
                    pos += 2
                    if clen == 0 or pos + clen > len(raw):
                        break
                    chunk = _inflate_block(
                        raw[pos : pos + clen], limit - len(out) + 1, ent.rel_path
                    )
                    out += chunk
                    if len(out) > limit:
                        raise ValueError(
                            f"Declared size exceeded for {ent.rel_path}: the cabinet "
                            f"expands past its stated {limit} bytes"
                        )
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
    preserve_existing_prefixes: tuple[str, ...] = (),
    backup_overwritten: bool = False,
    dry_run: bool = False,
) -> dict[str, int]:
    """Extract all verified files from an InstallShield 6 CAB directory.

    ``dry_run`` verifies every entry — decompressing and checking its MD5 — but
    writes nothing, so the plan can be reviewed before any file is touched.
    """
    if not dry_run:
        # A dry run must not create anything, not even the destination folder.
        out_dir.mkdir(parents=True, exist_ok=True)
    bak_dir = out_dir / f"_is6_backup_{time.strftime('%Y%m%d_%H%M%S')}"
    written = 0
    skipped = 0
    backed_up = 0
    would_write = 0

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
        if dry_run:
            would_write += 1
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            make_writable(dest)
        atomic_write(dest, data)
        written += 1

    result = {"written": written, "skipped": skipped, "backed_up": backed_up}
    if dry_run:
        result["would_write"] = would_write
        result["dry_run"] = 1
    return result
