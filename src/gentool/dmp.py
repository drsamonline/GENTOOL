"""Minidump (``.dmp``) triage for crashing 32-bit legacy applications.

Windows Error Reporting and ``procdump`` hand out user-mode minidumps, but reading
one usually means WinDbg. This module parses the ``MDMP`` container with the standard
library, resolves the faulting address to a module + offset, and turns the exception
record into concrete remediation hints - the crash patterns legacy MFC/VB6/Borland
apps hit on Windows 10/11 (null ``this``/``CWnd*`` dereferences, DEP/NX faults on old
ATL thunks, stack overflows, C++ exceptions escaping a message loop).

Nothing here executes or trusts the dump: every read is bounds-checked against the
stream directory.
"""

from __future__ import annotations

import datetime as _dt
import pathlib
import struct
from typing import Any, Dict, List

MINIDUMP_SIGNATURE = 0x504D444D  # 'MDMP' as a little-endian DWORD

STREAM_THREAD_LIST = 3
STREAM_MODULE_LIST = 4
STREAM_MEMORY_LIST = 5
STREAM_EXCEPTION = 6
STREAM_SYSTEM_INFO = 7
STREAM_MEMORY64_LIST = 9
STREAM_MISC_INFO = 16

ARCHITECTURES = {0: "x86", 5: "arm", 6: "ia64", 9: "amd64", 12: "arm64"}

EXCEPTION_NAMES = {
    0x80000003: "breakpoint",
    0x80000004: "single step",
    0xC0000005: "access violation",
    0xC000001D: "illegal instruction",
    0xC0000025: "noncontinuable exception",
    0xC000008C: "array bounds exceeded",
    0xC0000094: "integer divide by zero",
    0xC0000096: "privileged instruction",
    0xC00000FD: "stack overflow",
    0xC0000135: "DLL not found",
    0xC0000139: "entry point not found",
    0xC0000409: "stack buffer overrun (/GS)",
    0xE06D7363: "C++ exception",
}

# MINIDUMP_MEMORY_DESCRIPTOR (16 bytes): start u64, DataSize u32, Rva u32
_MEMORY_DESCRIPTOR = struct.Struct("<QII")
# MINIDUMP_MODULE: BaseOfImage..ModuleNameRva then 108 bytes total
_MODULE = struct.Struct("<QIIII")


class MinidumpError(ValueError):
    """Raised when a file is not a usable minidump."""


def _read(blob: bytes, offset: int, size: int, fmt: str) -> int:
    """A bounds-checked fixed-width read.

    ``struct.unpack_from`` raises ``struct.error`` when the offset is past the
    end, which is not a failure this module documents and not one a caller can
    act on. Every read in a minidump is driven by a value read from the same
    file, so an out-of-range offset is a malformed dump, not a programming
    error — it becomes a ``MinidumpError``.

    Found by the fuzz harness: a mutated dump pointed a stream RVA 3 GB past the
    end of a 688-byte file and the ``struct.error`` escaped ``triage_dump``.
    """
    if offset < 0 or size < 0 or offset + size > len(blob):
        raise MinidumpError(
            f"truncated minidump: {size}-byte read at offset {offset:#x} is past the "
            f"{len(blob)}-byte file"
        )
    return struct.unpack_from(fmt, blob, offset)[0]


def _u16(blob: bytes, offset: int) -> int:
    return _read(blob, offset, 2, "<H")


def _u32(blob: bytes, offset: int) -> int:
    return _read(blob, offset, 4, "<I")


def _u64(blob: bytes, offset: int) -> int:
    return _read(blob, offset, 8, "<Q")


class Minidump:
    """A parsed ``MDMP`` file with lazy helpers for its streams."""

    def __init__(self, blob: bytes, path: str | None = None) -> None:
        if len(blob) < 32 or _u32(blob, 0) != MINIDUMP_SIGNATURE:
            raise MinidumpError("not a minidump (missing MDMP signature)")
        self.blob = blob
        self.path = path
        self.version = _u32(blob, 4)
        self.stream_count = _u32(blob, 8)
        self.directory_rva = _u32(blob, 12)
        self.checksum = _u32(blob, 16)
        self.timestamp = _u32(blob, 20)
        self.flags = _u64(blob, 24)
        self.streams: Dict[int, tuple[int, int]] = {}
        for index in range(self.stream_count):
            entry = self.directory_rva + index * 12
            if entry + 12 > len(blob):
                raise MinidumpError("truncated stream directory")
            stream_type, size, rva = struct.unpack_from("<III", blob, entry)
            if rva + size > len(blob):
                raise MinidumpError(f"stream {stream_type} points past end of file")
            self.streams[stream_type] = (rva, size)

    # -- primitive readers -------------------------------------------------
    def read(self, rva: int, size: int) -> bytes:
        if rva < 0 or size < 0 or rva + size > len(self.blob):
            raise MinidumpError(f"read out of bounds: rva={rva:#x} size={size}")
        return self.blob[rva : rva + size]

    def stream(self, stream_type: int) -> bytes | None:
        entry = self.streams.get(stream_type)
        return self.read(*entry) if entry else None

    def minidump_string(self, rva: int) -> str:
        length = _u32(self.blob, rva)
        if length == 0:
            return ""
        raw = self.read(rva + 4, length)
        return raw.decode("utf-16-le", "replace").rstrip("\x00")

    # -- streams -----------------------------------------------------------
    def system_info(self) -> Dict[str, Any] | None:
        data = self.stream(STREAM_SYSTEM_INFO)
        if not data or len(data) < 32:
            return None
        arch, level, revision, processors, product_type = struct.unpack_from("<HHHBB", data, 0)
        major, minor, build, platform = struct.unpack_from("<IIII", data, 8)
        return {
            "architecture": ARCHITECTURES.get(arch, f"0x{arch:04x}"),
            "processor_level": level,
            "processor_revision": revision,
            "processors": processors,
            "product_type": product_type,
            "os_version": f"{major}.{minor}.{build}",
            "platform_id": platform,
        }

    def misc_info(self) -> Dict[str, Any] | None:
        data = self.stream(STREAM_MISC_INFO)
        if not data or len(data) < 16:
            return None
        pid, created, user, kernel = struct.unpack_from("<IIII", data, 0)
        return {
            "process_id": pid,
            "process_create_time": created,
            "user_time_ms": user,
            "kernel_time_ms": kernel,
        }

    def modules(self) -> List[Dict[str, Any]]:
        data = self.stream(STREAM_MODULE_LIST)
        if not data or len(data) < 4:
            return []
        count = _u32(data, 0)
        modules = []
        offset = 4
        for _ in range(count):
            if offset + 108 > len(data):
                break
            base, size, checksum, stamp, name_rva = _MODULE.unpack_from(data, offset)
            try:
                name = self.minidump_string(name_rva)
            except MinidumpError:
                name = ""
            modules.append(
                {
                    "name": name.replace("\\", "/").rsplit("/", 1)[-1] or "(unnamed)",
                    "path": name,
                    "base": base,
                    "size": size,
                    "checksum": checksum,
                    "timestamp": stamp,
                }
            )
            offset += 108
        return modules

    def threads(self) -> List[Dict[str, Any]]:
        data = self.stream(STREAM_THREAD_LIST)
        if not data or len(data) < 4:
            return []
        count = _u32(data, 0)
        threads = []
        offset = 4
        for _ in range(count):
            if offset + 48 > len(data):
                break
            thread_id, suspend, priority_class, priority = struct.unpack_from("<IIII", data, offset)
            stack = _MEMORY_DESCRIPTOR.unpack_from(data, offset + 24)
            threads.append(
                {
                    "thread_id": thread_id,
                    "suspend_count": suspend,
                    "priority": priority,
                    "stack_start": stack[0],
                    "stack_size": stack[1],
                }
            )
            offset += 48
        return threads

    def memory_ranges(self) -> List[Dict[str, int]]:
        ranges = []
        data = self.stream(STREAM_MEMORY_LIST)
        if data and len(data) >= 4:
            for index in range(_u32(data, 0)):
                offset = 4 + index * 16
                if offset + 16 > len(data):
                    break
                start, size, rva = _MEMORY_DESCRIPTOR.unpack_from(data, offset)
                ranges.append({"start": start, "size": size, "rva": rva})
        data64 = self.stream(STREAM_MEMORY64_LIST)
        if data64 and len(data64) >= 16:
            count = _u64(data64, 0)
            base_rva = _u64(data64, 8)
            for index in range(count):
                offset = 16 + index * 16
                if offset + 16 > len(data64):
                    break
                start, size = struct.unpack_from("<QQ", data64, offset)
                ranges.append({"start": start, "size": size, "rva": base_rva})
                base_rva += size
        return ranges

    def read_virtual(self, address: int, size: int) -> bytes | None:
        for entry in self.memory_ranges():
            if entry["start"] <= address and address + size <= entry["start"] + entry["size"]:
                offset = entry["rva"] + (address - entry["start"])
                return self.read(offset, size)
        return None

    def exception(self) -> Dict[str, Any] | None:
        data = self.stream(STREAM_EXCEPTION)
        if not data or len(data) < 168:
            return None
        thread_id, _alignment = struct.unpack_from("<II", data, 0)
        code, flags, nested, address, param_count, _reserved = struct.unpack_from(
            "<IIQQII", data, 8
        )
        parameters = struct.unpack_from("<15Q", data, 40)
        return {
            "thread_id": thread_id,
            "code": code,
            "flags": flags,
            "nested_record": nested,
            "address": address,
            "parameter_count": param_count,
            "parameters": list(parameters),
        }


def _resolve_module(address: int, modules: List[Dict[str, Any]]) -> tuple[Dict[str, Any] | None, int | None]:
    for module in modules:
        if module["base"] <= address < module["base"] + module["size"]:
            return module, address - module["base"]
    return None, None


def _exception_hints(code: int, parameters: List[int]) -> List[str]:
    hints: List[str] = []
    if code == 0xC0000005:
        operation = parameters[0] if parameters else None
        target = parameters[1] if len(parameters) > 1 else None
        if operation == 8:
            hints.append(
                "DEP/NX execute fault: the CPU tried to run non-executable memory. Old ATL/MFC "
                "WndProc thunks and JIT stubs trigger this; prefer the wincompat32.dll shim over "
                "clearing the image's NX flag, or patch the thunk target with patch-pe."
            )
        elif target is not None and target < 0x10000:
            hints.append(
                "near-NULL pointer dereference: classic legacy MFC/CWnd or VB6 object bug. "
                "Check the object lifetime around the faulting member call before patching."
            )
        elif operation == 0:
            hints.append("read access violation outside mapped memory.")
        elif operation == 1:
            hints.append("write access violation: often a stale device context or buffer size from ini/profile data.")
        if target is not None:
            hints.append(f"faulting memory address was {target:#x}.")
    elif code == 0xC00000FD:
        hints.append(
            "stack overflow: usually unbounded recursion from a failed modal loop. The shim's "
            "EnableWindow guard (FixEnableWindow) stops the classic re-entrant dialog deadlock."
        )
    elif code == 0xC000001D:
        hints.append("illegal instruction: the binary may target a newer CPU than this machine supports.")
    elif code == 0xC0000096:
        hints.append("privileged instruction: legacy code calling ring-0 instructions on modern Windows.")
    elif code == 0xE06D7363:
        hints.append(
            "unhandled C++ exception: often a missing runtime (MSVCP60/MFC42) or a COM call "
            "returning E_FAIL; run audit-deps on the application folder."
        )
    elif code == 0xC0000135:
        hints.append("DLL not found: run audit-deps to list the missing VB6/VC6/MFC runtime.")
    return hints


def _probable_cause(code: int, parameters: List[int], module: str | None,
                    offset: int | None) -> str:
    """One short verdict, before the detailed suggestions.

    The suggestion list explains the mechanisms; this line answers "what
    happened" for someone reading a support ticket.
    """
    where = ""
    if module:
        where = f" in {module}" + (f"+0x{offset:x}" if offset is not None else "")

    # Load-time failures have no meaningful faulting address: the exception is
    # raised by the loader, not by an instruction, so quoting a module offset
    # would point the reader at code that never ran.
    if code in (0xC0000135, 0xC0000139, 0xC0000142):
        return {
            0xC0000135: "Required DLL missing at load time — run audit-deps to list it.",
            0xC0000139: "Entry point not found — a DLL of the wrong version is being loaded.",
            0xC0000142: "DLL initialisation failed — a dependency of that DLL is itself missing.",
        }[code]

    if code == 0xC0000005:
        operation = parameters[0] if parameters else None
        target = parameters[1] if len(parameters) > 1 else None
        if operation == 8:
            return f"Code executed from non-executable memory{where} (DEP/NX)."
        if target is not None and target < 0x10000:
            verb = "write" if operation == 1 else "dereference"
            return f"Null or near-null pointer {verb}{where}."
        if operation == 1:
            return f"Write to invalid memory{where} — usually a stale buffer or device context."
        return f"Read from unmapped memory{where}."
    if code == 0xC00000FD:
        return f"Stack overflow{where} — unbounded recursion, often a re-entrant modal loop."
    if code == 0xC000001D:
        return f"Illegal instruction{where} — the binary targets a newer CPU than this machine."
    if code == 0xC0000096:
        return f"Privileged instruction{where} — legacy ring-0 code on modern Windows."
    if code == 0xE06D7363:
        return f"Unhandled C++ exception{where} — usually a missing runtime or a COM call returning E_FAIL."
    if code == 0x80000003:
        return f"Breakpoint exception{where} — a debugger, or a hard-coded int 3 left in the binary."
    return f"Exception 0x{code:08X}{where}."


def triage_dump(path: pathlib.Path) -> Dict[str, Any]:
    """Parse a minidump and report the faulting module, exception and remediation hints."""
    path = pathlib.Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"minidump not found: {path}")
    dump = Minidump(path.read_bytes(), str(path))

    system = dump.system_info()
    modules = dump.modules()
    threads = dump.threads()
    exception = dump.exception()

    report: Dict[str, Any] = {
        "dump": str(path),
        "bytes": len(dump.blob),
        "version": f"{dump.version >> 16}.{dump.version & 0xFFFF}",
        "streams": sorted(dump.streams),
        "timestamp": (
            _dt.datetime.fromtimestamp(dump.timestamp, _dt.timezone.utc).isoformat()
            if dump.timestamp
            else None
        ),
        "system": system,
        "misc": dump.misc_info(),
        "modules": modules,
        "threads": threads,
        "exception": None,
        "fault": None,
        "suggestions": [],
    }

    if exception is None:
        report["suggestions"].append(
            "no exception stream in this dump; it may be a snapshot or a manual dump - "
            "re-capture with an unhandled-exception trigger."
        )
        return report

    module, module_offset = _resolve_module(exception["address"], modules)
    name = EXCEPTION_NAMES.get(exception["code"], f"0x{exception['code']:08X}")
    code_bytes = dump.read_virtual(exception["address"], 16)

    fault = {
        "exception": name,
        "code": f"0x{exception['code']:08X}",
        "address": exception["address"],
        "address_hex": f"0x{exception['address']:X}",
        "thread_id": exception["thread_id"],
        "parameters": exception["parameters"][: exception["parameter_count"]],
        "module": module["name"] if module else None,
        "module_path": module["path"] if module else None,
        "module_base": module["base"] if module else None,
        "module_offset": module_offset,
        "module_offset_hex": f"0x{module_offset:X}" if module_offset is not None else None,
        "code_bytes": code_bytes.hex() if code_bytes else None,
    }
    fault["probable_cause"] = _probable_cause(
        exception["code"],
        fault["parameters"],
        fault["module"],
        fault["module_offset"],
    )

    suggestions = _exception_hints(exception["code"], fault["parameters"])
    if module is None:
        suggestions.insert(
            0,
            f"faulting address {fault['address_hex']} is not inside any dump module; it may be a "
            "JIT/stack/heap address or a module unloaded before the dump was written.",
        )
    suggestions.append(
        "map the offset back to source with the matching PDB, or create a patch spec with "
        "diff-pe once the fixed binary exists."
    )
    report["exception"] = exception
    report["fault"] = fault
    report["suggestions"] = suggestions
    return report
