"""Deterministic synthetic minidump builder for dmp.py triage tests."""

import pathlib
import struct

SIGNATURE = 0x504D444D
STREAM_THREAD_LIST = 3
STREAM_MODULE_LIST = 4
STREAM_MEMORY_LIST = 5
STREAM_EXCEPTION = 6
STREAM_SYSTEM_INFO = 7
STREAM_MISC_INFO = 16


class _Writer:
    """Reserve the header + stream directory, then append streams with RVAs."""

    def __init__(self, stream_slots: int) -> None:
        self.header_size = 32
        self.buf = bytearray(self.header_size + stream_slots * 12)
        self.entries = []

    def add(self, stream_type: int, data: bytes) -> None:
        rva = len(self.buf)
        self.buf += data
        self.entries.append((stream_type, len(data), rva))

    def add_raw(self, data: bytes, align: int = 4) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        rva = len(self.buf)
        self.buf += data
        return rva

    def finish(self, timestamp: int) -> bytes:
        struct.pack_into("<IIIIIIQ", self.buf, 0,
                         SIGNATURE, 0x0000A793, len(self.entries),
                         self.header_size, 0, timestamp, 2)
        for index, entry in enumerate(self.entries):
            struct.pack_into("<III", self.buf, self.header_size + index * 12, *entry)
        return bytes(self.buf)


def build_minidump(
    out_path: pathlib.Path,
    *,
    exception_code: int = 0xC0000005,
    exception_address: int | None = None,
    parameters: tuple = (0, 0x00000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    module_name: str = "LegacyApp.exe",
    module_base: int = 0x00400000,
    module_size: int = 0x00010000,
    memory: tuple[int, bytes] | None = None,
) -> pathlib.Path:
    """Write a minimal but structurally valid MDMP with one module, thread and exception."""
    module_base = int(module_base)
    if exception_address is None:
        exception_address = module_base + 0x1234
    if memory is None:
        memory = (module_base + 0x1200, bytes(range(0x80)))

    writer = _Writer(stream_slots=6)

    name_utf16 = module_name.encode("utf-16-le") + b"\x00\x00"
    name_rva = writer.add_raw(struct.pack("<I", len(name_utf16)) + name_utf16)

    memory_start, memory_bytes = memory
    memory_rva = writer.add_raw(memory_bytes)

    system = struct.pack(
        "<HHHBBIIII IHH24s",
        0, 6, 0x5E00, 1, 1,      # arch x86, level, revision, 1 CPU, workstation
        10, 0, 19045, 2,         # Windows 10 22H2
        0, 0, 0, b"\x00" * 24,   # CSD rva, suite, reserved, CPU info
    )
    writer.add(STREAM_SYSTEM_INFO, system)

    writer.add(STREAM_MISC_INFO, struct.pack("<IIII", 4242, 1, 2, 3))

    thread = struct.pack(
        "<IIIIQ",
        77, 0, 0x20, 0,
        0,
    ) + struct.pack("<QII", module_base + 0x8000, 0x1000, 0) \
      + struct.pack("<II", 0x2CC, 0)
    writer.add(STREAM_THREAD_LIST, struct.pack("<I", 1) + thread)

    # MINIDUMP_MODULE: base, size, checksum, timestamp, name rva + 88 zero bytes
    module = struct.pack("<QIIII", module_base, module_size, 0, 0, name_rva) + bytes(84)
    writer.add(STREAM_MODULE_LIST, struct.pack("<I", 1) + module)

    writer.add(
        STREAM_MEMORY_LIST,
        struct.pack("<I", 1) + struct.pack("<QII", memory_start, len(memory_bytes), memory_rva),
    )

    exception_record = struct.pack(
        "<IIQQII",
        exception_code, 0, 0, exception_address, len(parameters), 0,
    ) + struct.pack("<15Q", *parameters)
    context = struct.pack("<II", 0x2CC, 0)
    writer.add(STREAM_EXCEPTION, struct.pack("<II", 77, 0) + exception_record + context)

    out_path = pathlib.Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(writer.finish(timestamp=1_700_000_000))
    return out_path
