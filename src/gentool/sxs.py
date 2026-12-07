"""Registration-free COM (side-by-side) manifest generator.

Legacy ActiveX servers (``.ocx``) and COM DLLs normally need ``regsvr32`` and
administrator rights, which is exactly what breaks on locked-down Windows 10/11
machines. Windows can instead activate an in-process COM server straight from the
application manifest: a ``<file>`` element naming the server, with one
``<comClass>`` child per class it implements.

This module generates that manifest. It reads the server PE for its machine type,
exports (``DllGetClassObject`` / ``DllRegisterServer``) and typelib LIBID, and it
validates the generated XML before writing it. CLSIDs that appear as text inside the
server are offered as *candidates* - they are a heuristic, so an explicit CLSID can
always be supplied instead.
"""

from __future__ import annotations

import hashlib
import pathlib
from .fsutil import atomic_write
import re
import struct
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List
from xml.sax.saxutils import escape, quoteattr

SXS_NS = "urn:schemas-microsoft-com:asm.v1"
RT_TYPELIB = 13

MACHINE_NAMES = {0x014C: "x86", 0x8664: "amd64", 0x01C4: "arm", 0xAA64: "arm64"}
THREADING_MODELS = ("Apartment", "Free", "Both", "Neutral")
COM_SERVER_EXPORTS = ("DllGetClassObject", "DllRegisterServer", "DllUnregisterServer")

_GUID_RE = re.compile(
    r"\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?"
)
_CLSID_RE = re.compile(
    r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$"
)
_NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
_MAX_SCAN_BYTES = 8 * 1024 * 1024


def normalize_guid(text: str) -> str:
    """Return a canonical ``{8-4-4-4-12}`` uppercase GUID, raising on malformed input."""
    candidate = text.strip().strip("{}")
    if not re.match(
        r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$",
        candidate,
    ):
        raise ValueError(f"not a GUID: {text!r}")
    return "{" + candidate.upper() + "}"


def guid_from_le_bytes(raw: bytes) -> str:
    """Decode a Windows GUID (mixed-endian) from its 16-byte on-disk form."""
    if len(raw) < 16:
        raise ValueError("GUID needs 16 bytes")
    data1, data2, data3 = struct.unpack_from("<IHH", raw, 0)
    tail = raw[8:16]
    return "{%08X-%04X-%04X-%02X%02X-%s}" % (
        data1,
        data2,
        data3,
        tail[0],
        tail[1],
        tail[2:].hex().upper(),
    )


def file_sha1(path: pathlib.Path) -> str:
    digest = hashlib.sha1()
    with pathlib.Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_machine(path: pathlib.Path) -> str | None:
    """Read the PE machine field without pefile, so the fallback path still works.

    The caller (``inspect_com_server``) already prints a warning when pefile is
    unavailable, so there is no reason to also hide the machine field.
    """
    try:
        with pathlib.Path(path).open("rb") as handle:
            header = handle.read(0x400)
            if len(header) < 0x40 or header[:2] != b"MZ":
                return None
            e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
            handle.seek(e_lfanew)
            coff = handle.read(6)
    except (OSError, struct.error):
        return None
    if len(coff) < 6 or coff[:4] != b"PE\x00\x00":
        return None
    machine = struct.unpack_from("<H", coff, 4)[0]
    if machine not in MACHINE_NAMES:
        # An unknown machine is still a machine; report it as hex so the caller does
        # not silently drop a field.
        return f"0x{machine:04x}"
    return MACHINE_NAMES[machine]


def _candidate_guids(path: pathlib.Path, utf16le: bool = False) -> List[str]:
    """GUIDs that appear as text inside the binary (a heuristic, not a registry read).

    ANSI is always scanned: it covers C/C++ string literals, resource tables and the
    ``#GUID`` metadata heap emitted by csc. ``utf16le`` additionally scans wide (UTF-16LE)
    text, which is where VB6/ATL string literals and some .NET builds keep their GUIDs;
    it is opt-in because the wide scan also matches byte pairs that are not real GUIDs.
    """
    try:
        with pathlib.Path(path).open("rb") as handle:
            blob = handle.read(_MAX_SCAN_BYTES)
    except OSError:
        return []

    encodings = ["latin-1"]
    if utf16le:
        encodings.append("utf-16-le")

    found: List[str] = []
    for encoding in encodings:
        for match in _GUID_RE.findall(blob.decode(encoding, "ignore")):
            try:
                guid = normalize_guid(match)
            except ValueError:
                continue
            if guid == "{00000000-0000-0000-0000-000000000000}":
                continue  # placeholder, never a usable class ID
            if guid not in found:
                found.append(guid)
    return found


def _typelib_libid(pe: Any) -> str | None:
    """First LIBID from the PE's RT_TYPELIB resources, if any."""
    resources = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if resources is None:
        return None
    for entry in getattr(resources, "entries", None) or []:
        if entry.id != RT_TYPELIB:
            continue
        for name_entry in entry.directory.entries:
            for lang_entry in name_entry.directory.entries:
                data = lang_entry.data.struct
                raw = pe.get_data(data.OffsetToData, data.Size)
                if len(raw) >= 16:
                    return guid_from_le_bytes(raw[:16])
    return None


def inspect_com_server(path: pathlib.Path, discover: bool = False) -> Dict[str, Any]:
    """Describe a COM server DLL/OCX: machine, exports, LIBID and candidate CLSIDs.

    ``discover`` adds the opt-in UTF-16LE scan; candidate CLSIDs are always canonical
    ``{8-4-4-4-12}`` uppercase GUIDs so they compare equal to ``normalize_guid()`` output.
    """
    path = pathlib.Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"COM server not found: {path}")

    info: Dict[str, Any] = {
        "file": path.name,
        "path": str(path),
        "sha1": file_sha1(path),
        "machine": _read_machine(path),
        "exports": [],
        "dll_get_class_object": False,
        "dll_register_server": False,
        "libid": None,
        "candidate_clsids": [],
        "warnings": [],
        "discover": bool(discover),
    }

    try:
        import pefile  # type: ignore
    except Exception:
        pefile = None

    if pefile is None:
        info["warnings"].append("pefile unavailable; exports/LIBID were not inspected")
        info["candidate_clsids"] = _candidate_guids(path, utf16le=bool(discover))
        return info

    pe = pefile.PE(str(path))
    try:
        machine = MACHINE_NAMES.get(pe.FILE_HEADER.Machine)
        if machine:
            info["machine"] = machine
        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        for symbol in getattr(exports, "symbols", None) or []:
            if symbol.name:
                name = symbol.name.decode("ascii", "replace")
                if name not in info["exports"]:
                    info["exports"].append(name)
        info["dll_get_class_object"] = "DllGetClassObject" in info["exports"]
        info["dll_register_server"] = "DllRegisterServer" in info["exports"]
        try:
            info["libid"] = _typelib_libid(pe)
        except Exception as exc:  # malformed resource tree
            info["warnings"].append(f"could not read RT_TYPELIB: {exc}")
    finally:
        pe.close()

    candidate = _candidate_guids(path, utf16le=bool(discover))
    if info["libid"] in candidate:
        candidate.remove(info["libid"])
    info["candidate_clsids"] = candidate
    if not info["dll_get_class_object"]:
        info["warnings"].append(
            "no DllGetClassObject export: this may be a plain DLL rather than an in-process COM server"
        )
    return info


def _identity_name(app_name: str) -> str:
    # See manifest._identity_name: the target is always a Windows path.
    stem = pathlib.PureWindowsPath(app_name).stem
    clean = "".join(c for c in stem if c in _NAME_OK) or "LegacyApp"
    return f"Gentool.SxS.{clean}"


def _render_class(com_class: Dict[str, Any]) -> str:
    clsid = normalize_guid(str(com_class["clsid"]))
    threading = str(com_class.get("threading_model", "Apartment"))
    if threading not in THREADING_MODELS:
        raise ValueError(f"threading_model must be one of {THREADING_MODELS}, got {threading!r}")

    attributes = [f"clsid={quoteattr(clsid)}", f"threadingModel={quoteattr(threading)}"]
    if com_class.get("progid"):
        attributes.append(f"progid={quoteattr(str(com_class['progid']))}")
    if com_class.get("description"):
        attributes.append(f"description={quoteattr(str(com_class['description']))}")

    typelib = com_class.get("typelib")
    if not typelib:
        return f"    <comClass {' '.join(attributes)}/>\n"

    if isinstance(typelib, str):
        typelib = {"guid": typelib}
    tlbid = normalize_guid(str(typelib["guid"]))
    version = str(typelib.get("version", "1.0"))
    ty_attributes = [
        f"tlbid={quoteattr(tlbid)}",
        f"version={quoteattr(version)}",
        'helpdir=""',
        f"resourceid={quoteattr(str(typelib.get('resource_id', 0)))}",
        "flags=\"HASDISKIMAGE\"",
    ]
    if typelib.get("lcid") is not None:
        ty_attributes.append(f"lcid={quoteattr(str(typelib['lcid']))}")
    inner = " ".join(attributes)
    return (
        f"    <comClass {inner}>\n"
        f"      <typelib {' '.join(ty_attributes)}/>\n"
        f"    </comClass>\n"
    )


def build_sxs_manifest(
    app_name: str,
    files: Iterable[Dict[str, Any]],
    *,
    version: str = "1.0.0.0",
    description: str | None = None,
) -> str:
    """Return an application manifest that activates the given in-process servers."""
    files = list(files)
    if not files:
        raise ValueError("at least one COM server file is required")

    body: List[str] = []
    for entry in files:
        name = str(entry.get("name", ""))
        if not name or entry.get("name") != pathlib.Path(name).name or ".." in name:
            raise ValueError(f"server file name must be a bare file name, got {name!r}")

        attributes = [f"name={quoteattr(name)}"]
        if entry.get("hash"):
            digest = str(entry["hash"])
            if not re.match(r"^[0-9a-fA-F]{40}$", digest):
                raise ValueError(f"hash for {name} must be a hex SHA-1 digest")
            attributes += ['hashalg="SHA1"', f"hash={quoteattr(digest.lower())}"]

        classes = list(entry.get("classes") or [])
        if not classes:
            body.append(f"  <file {' '.join(attributes)}/>\n")
            continue
        body.append(f"  <file {' '.join(attributes)}>\n")
        body.extend(_render_class(com_class) for com_class in classes)
        body.append("  </file>\n")

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        f'<assembly xmlns="{SXS_NS}" manifestVersion="1.0">\n'
        f'  <assemblyIdentity type="win32" name={quoteattr(_identity_name(app_name))} '
        f'version={quoteattr(version)} processorArchitecture="*"/>\n'
        f"  <description>{escape(description or 'Reg-free COM manifest generated by gentool')}</description>\n"
        + "".join(body)
        + "</assembly>\n"
    )


def validate_sxs_manifest(xml_text: str) -> List[str]:
    """Structural checks for a generated manifest; returns a list of problems."""
    errors: List[str] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return [f"XML does not parse: {exc}"]

    if root.tag != f"{{{SXS_NS}}}assembly":
        errors.append(f"root element must be assembly in {SXS_NS}, got {root.tag}")
    if root.get("manifestVersion") != "1.0":
        errors.append("assembly/@manifestVersion must be 1.0")

    identity = root.find(f"{{{SXS_NS}}}assemblyIdentity")
    if identity is None:
        errors.append("missing assemblyIdentity")
    else:
        if identity.get("type") != "win32":
            errors.append("assemblyIdentity/@type must be win32")
        if not identity.get("name"):
            errors.append("assemblyIdentity/@name is required")
        if not re.match(r"^\d+(\.\d+){1,3}$", identity.get("version", "")):
            errors.append("assemblyIdentity/@version must be dotted numeric")

    files = root.findall(f"{{{SXS_NS}}}file")
    if not files:
        errors.append("manifest declares no <file> entries")
    for file_element in files:
        name = file_element.get("name", "")
        if not name or pathlib.Path(name).name != name:
            errors.append(f"file/@name must be a bare file name, got {name!r}")
        for com_class in file_element.findall(f"{{{SXS_NS}}}comClass"):
            clsid = com_class.get("clsid", "")
            if not _CLSID_RE.match(clsid):
                errors.append(f"comClass/@clsid is not a canonical GUID: {clsid!r}")
            if com_class.get("threadingModel") not in THREADING_MODELS:
                errors.append(f"comClass/@threadingModel invalid: {com_class.get('threadingModel')!r}")
            typelib = com_class.find(f"{{{SXS_NS}}}typelib")
            if typelib is not None and not _CLSID_RE.match(typelib.get("tlbid", "")):
                errors.append(f"typelib/@tlbid is not a canonical GUID: {typelib.get('tlbid')!r}")
    return errors


def write_sxs_manifest(
    app_exe: pathlib.Path,
    servers: Iterable[pathlib.Path],
    *,
    out: pathlib.Path | None = None,
    force: bool = False,
    dry_run: bool = False,
    classes: Dict[str, List[Dict[str, Any]]] | None = None,
    description: str | None = None,
    discover: bool = False,
) -> Dict[str, Any]:
    """Inspect ``servers`` and write ``<app>.exe.manifest`` with their COM classes.

    Class IDs are taken from ``classes`` (``{server file name: [class, ...]}``).
    ``discover=True`` additionally treats GUIDs found in the binaries as classes;
    that scan cannot tell a coclass from an interface GUID, so it is opt-in and the
    default is to report the candidates as warnings instead.
    """
    app_exe = pathlib.Path(app_exe)
    if not app_exe.is_file():
        raise FileNotFoundError(f"application executable not found: {app_exe}")

    server_paths = [pathlib.Path(p) for p in servers]
    if not server_paths:
        raise ValueError("at least one COM server (.ocx/.dll) is required")
    overrides = {str(k).lower(): v for k, v in (classes or {}).items()}

    manifest_files: List[Dict[str, Any]] = []
    inspected: List[Dict[str, Any]] = []
    warnings: List[str] = []
    for server in server_paths:
        info = inspect_com_server(server, discover=discover)
        inspected.append(info)
        warnings.extend(f"{info['file']}: {w}" for w in info["warnings"])
        if server.suffix.lower() not in (".ocx", ".dll"):
            warnings.append(f"{info['file']}: unexpected COM server extension {server.suffix!r}")

        explicit = overrides.get(server.name.lower())
        if explicit:
            com_classes = [dict(c) for c in explicit]
        elif discover and info["candidate_clsids"]:
            com_classes = [
                {
                    "clsid": clsid,
                    "threading_model": "Apartment",
                    "description": f"{pathlib.Path(server.name).stem} class (discovered)",
                }
                for clsid in info["candidate_clsids"]
            ]
            warnings.append(
                f"{info['file']}: {len(com_classes)} class IDs were auto-discovered; the scan "
                "cannot distinguish coclass from interface GUIDs - verify them or pass explicit classes"
            )
        else:
            com_classes = []
            if info["candidate_clsids"]:
                warnings.append(
                    f"{info['file']}: candidate GUIDs {info['candidate_clsids']}; pass them as "
                    f"explicit classes (file={server.name}) or use discover to include them"
                )
            else:
                warnings.append(
                    f"{info['file']}: no CLSIDs discovered; pass an explicit class (file={server.name}) "
                    "if this server hosts COM classes"
                )

        manifest_files.append(
            {"name": server.name, "hash": info["sha1"], "classes": com_classes}
        )

    xml = build_sxs_manifest(app_exe.name, manifest_files, description=description)
    problems = validate_sxs_manifest(xml)
    if problems:
        raise ValueError("generated manifest failed validation: " + "; ".join(problems))

    # An embedded manifest wins over an external one, so the file would be ignored.
    try:
        from .manifest import has_embedded_manifest

        embedded = has_embedded_manifest(app_exe)
    except Exception:
        embedded = None
    if embedded:
        warnings.append(
            "the application EXE already carries an embedded manifest; Windows ignores the "
            "external SxS manifest until that resource is removed"
        )
    elif embedded is None:
        warnings.append("could not inspect the EXE for an embedded manifest")

    out = pathlib.Path(out) if out else app_exe.with_name(app_exe.name + ".manifest")
    if out.exists() and not force:
        raise FileExistsError(f"{out} already exists (use force to overwrite)")

    written = False
    if not dry_run:
        atomic_write(out, xml.replace("\n", "\r\n").encode("utf-8"))
        written = True

    return {
        "ok": True,
        "manifest": str(out),
        "written": written,
        "bytes": len(xml),
        "servers": inspected,
        "com_classes": sum(len(f["classes"]) for f in manifest_files),
        "warnings": warnings,
    }
