"""Container detection and pure-Python extraction beyond InstallShield 6.

Supported:
  * InstallShield 5/6 ``ISc(`` CAB sets (the IS6 walker is reused; IS5 layouts that
    differ are reported cleanly instead of guessing).
  * PKZIP self-extracting archives (a ZIP payload after an EXE/script stub).
  * Windows Installer databases (administrative table inspection through ``msilib``).
  * Wise SFX detection (proprietary payload; reported, not extracted).
"""

from __future__ import annotations

import io
import pathlib
import zipfile
from typing import Dict, List, Optional

ZIP_LOCAL_HEADER = b"PK\x03\x04"
MSI_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
WISE_MARKERS = (b"wisesfx", b"wise installation", b"wise solutions")


class UnsupportedContainer(ValueError):
    """Raised when a recognized container has no safe extractor yet."""


def _zip_offset(data: bytes) -> Optional[int]:
    # The first PK local header is the archive start; PK\x05\x06 alone is an empty archive.
    off = data.find(ZIP_LOCAL_HEADER)
    if off >= 0:
        return off
    empty = data.find(b"PK\x05\x06")
    return empty if empty >= 0 else None


def detect_container(path: pathlib.Path) -> Dict[str, object]:
    """Identify the container type; ``offset`` is where the payload starts."""
    data = path.read_bytes()
    head = data[:0x10000]

    if data[:8] == MSI_MAGIC:
        return {"kind": "msi", "offset": 0, "detail": "Windows Installer compound file"}

    if data[:4] == b"ISc(":
        candidates = [
            int.from_bytes(data[off : off + 4], "little")
            for off in (4, 8)
            if len(data) >= off + 4
        ]
        version = next((v for v in candidates if 4 <= v <= 8), None)
        kind = f"is{version}" if version in (5, 6) else "isc"
        return {
            "kind": kind,
            "offset": 0,
            "detail": f"InstallShield ISc( header (version candidates {candidates})",
        }

    zip_off = _zip_offset(data)
    if zip_off is not None:
        kind = "zip" if zip_off == 0 else "zip-sfx"
        return {"kind": kind, "offset": zip_off, "detail": "ZIP payload"}

    low = head.lower()
    for marker in WISE_MARKERS:
        if marker in low:
            return {
                "kind": "wise-sfx",
                "offset": 0,
                "detail": "Wise Installer self-extractor (proprietary payload)",
            }

    if data[:2] == b"MZ":
        return {"kind": "pe-unknown", "offset": 0, "detail": "PE executable without a recognized payload"}
    return {"kind": "unknown", "offset": 0, "detail": "No supported container signature"}


def extract_pkzip_sfx(
    path: pathlib.Path,
    out_dir: pathlib.Path,
    offset: Optional[int] = None,
) -> Dict[str, object]:
    """Extract a ZIP or ZIP-SFX payload with path-traversal protection."""
    data = path.read_bytes()
    start = _zip_offset(data) if offset is None else offset
    if start is None:
        raise UnsupportedContainer(f"No ZIP payload in {path}")
    out_root = out_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    with zipfile.ZipFile(io.BytesIO(data[start:])) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = info.filename.replace("\\", "/")
            dest = (out_root / rel).resolve()
            if not dest.is_relative_to(out_root) or dest == out_root:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, dest.open("wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
            written.append(rel)
    return {"payload_offset": start, "written": len(written), "files": written}


def list_zip_sfx(path: pathlib.Path) -> List[Dict[str, object]]:
    data = path.read_bytes()
    start = _zip_offset(data)
    if start is None:
        raise UnsupportedContainer(f"No ZIP payload in {path}")
    with zipfile.ZipFile(io.BytesIO(data[start:])) as zf:
        return [
            {"name": i.filename, "size": i.file_size, "compressed": i.compress_size}
            for i in zf.infolist()
            if not i.is_dir()
        ]


def list_msi_tables(path: pathlib.Path) -> Dict[str, object]:
    """List MSI tables and the Property table using the stdlib ``msilib`` reader."""
    try:
        import msilib  # type: ignore
    except ImportError as exc:  # pragma: no cover - Windows-only stdlib
        raise UnsupportedContainer("msilib is unavailable on this platform") from exc

    db = msilib.OpenDatabase(str(path), msilib.MSIDBOPEN_READONLY)
    try:
        tables: List[str] = []
        view = db.OpenView("SELECT Name FROM _Tables")
        view.Execute(None)
        while True:
            rec = view.Fetch()
            if rec is None:
                break
            tables.append(rec.GetString(1))
        view.Close()

        props: Dict[str, str] = {}
        if "Property" in tables:
            view = db.OpenView("SELECT Property, Value FROM Property")
            view.Execute(None)
            while True:
                rec = view.Fetch()
                if rec is None:
                    break
                props[rec.GetString(1)] = rec.GetString(2)
            view.Close()
    finally:
        db.Close()
    return {"tables": sorted(tables), "properties": props}


def list_is_cab(disk1_dir: pathlib.Path) -> Dict[str, object]:
    """IS5/IS6 wrapper: reuse the verified IS6 walker and label the header version."""
    from .is6_cab import parse_is6_header

    info = detect_container(disk1_dir / "data1.hdr") if (disk1_dir / "data1.hdr").is_file() else None
    try:
        entries = parse_is6_header(disk1_dir)
    except (ValueError, FileNotFoundError) as exc:
        if info and info["kind"] == "is5":
            raise UnsupportedContainer(
                "InstallShield 5 header detected but its table layout differs from IS6"
            ) from exc
        raise
    return {
        "kind": (info or {}).get("kind", "is6"),
        "entries": [
            {"path": e.rel_path, "volume": e.volume_id, "size": e.expanded_size}
            for e in entries
        ],
    }
