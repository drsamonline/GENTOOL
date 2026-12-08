"""Coverage-guided fuzzing harness for the container parsers.

Run by ``.github/workflows/fuzz.yml`` nightly, and by hand:

    python tests/fuzz/fuzz_parsers.py -max_total_time=60

The corpus in ``corpus/`` is selected by filename prefix, so one harness drives
every parser: ``dmp_*`` to the minidump reader, ``is6_*`` to the cabinet reader,
``zip_*`` to the archive extractor, ``pe_*`` to the PE classifier.

The property is the same one ``tests/test_properties.py`` asserts without
coverage guidance: a malformed file must produce a *defined* failure. A crash, a
hang or a memory blow-up is a bug. Property-based tests explore a few hundred
examples; this explores millions.
"""

import os
import pathlib
import sys
import tempfile

import atheris

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "src"))

CORPUS = pathlib.Path(__file__).resolve().parent / "corpus"
SCRATCH = pathlib.Path(tempfile.mkdtemp(prefix="gentool-fuzz-"))

with atheris.instrument_imports():
    from gentool import dmp, scanner
    from gentool.is6_cab import iter_is6_files, parse_is6_header
    from gentool.unpackers import detect_container, extract_pkzip_sfx


def _write(data: bytes, name: str) -> pathlib.Path:
    path = SCRATCH / name
    path.write_bytes(data)
    return path


def _exercise_is6(data: bytes) -> None:
    root = SCRATCH / "is6"
    root.mkdir(exist_ok=True)
    (root / "data1.hdr").write_bytes(data)
    # A cab that is not there is a clean error; a cab that is there is parsed.
    (root / "data1.cab").write_bytes(data[:4096])
    try:
        parse_is6_header(root)
    except (ValueError, OSError):
        return
    try:
        for _entry, _payload in iter_is6_files(root):
            pass
    except (ValueError, OSError):
        pass


def _exercise_dmp(data: bytes) -> None:
    path = _write(data, "crash.dmp")
    try:
        dmp.triage_dump(path)
    except (dmp.MinidumpError, ValueError, OSError):
        pass


def _exercise_zip(data: bytes) -> None:
    path = _write(data, "archive.zip")
    out = SCRATCH / "out"
    out.mkdir(exist_ok=True)
    try:
        detect_container(path)
    except (ValueError, OSError):
        return
    try:
        extract_pkzip_sfx(path, out)
    except Exception:  # noqa: BLE001 - zipfile raises broadly on malformed input
        pass


def _exercise_pe(data: bytes) -> None:
    path = _write(data, "sample.bin")
    scanner.classify_executable(path)
    try:
        scanner.inspect_pe_metadata(path)
    except (ValueError, OSError):
        pass


def dispatch(data: bytes) -> None:
    """Route on the fuzz input's own first bytes, so one harness covers all."""
    if data[:4] == b"MDMP":
        _exercise_dmp(data)
    elif data[:4] == b"ISc(":
        _exercise_is6(data)
    elif data[:2] == b"PK":
        _exercise_zip(data)
    elif data[:2] == b"MZ":
        _exercise_pe(data)
    else:
        # Unrecognised prefixes still go somewhere useful rather than nowhere.
        _exercise_pe(data)


def main() -> None:
    atheris.Setup(sys.argv, dispatch)
    atheris.Fuzz()


if __name__ == "__main__":
    if os.environ.get("GENTOOL_FUZZ_SMOKE"):
        # A bounded smoke run, for verifying the harness without libFuzzer flags.
        import random

        rng = random.Random(1234)
        seeds = [p.read_bytes() for p in sorted(CORPUS.iterdir())]
        for seed in seeds:
            dispatch(seed)
            for _ in range(50):
                mutated = bytearray(seed)
                for _ in range(rng.randint(1, 8)):
                    if mutated:
                        mutated[rng.randrange(len(mutated))] = rng.randrange(256)
                dispatch(bytes(mutated))
        print(f"smoke ok: {len(seeds)} seeds, {len(seeds) * 51} cases, no crash")
    else:
        main()
