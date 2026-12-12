"""Property-based tests for the parsers.

gentool parses untrusted input by design: legacy binaries, installer cabinets,
minidumps. The security posture of such a tool is that a malformed file produces a
*defined* failure — never a traceback from deep inside ``struct``, an
``IndexError`` from a slice, or an unbounded allocation.

These tests assert exactly that. They are not checking that the parsers accept
good input (the example-based suite does that); they check that arbitrary input
cannot do anything except return a value or raise the documented exception.

One shared scratch directory is used for every example. Creating and destroying a
temporary directory per example cost more than the parsing did, and on Windows it
made the suite take minutes.
"""

import atexit
import json
import pathlib
import shutil
import struct
import tempfile

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from gentool import dmp, ini_sanitizer, manifest, pe_patcher, scanner
from gentool.is6_cab import parse_is6_header

_SCRATCH = pathlib.Path(tempfile.mkdtemp(prefix="gentool-props-"))
atexit.register(shutil.rmtree, _SCRATCH, True)


def scratch(name: str) -> pathlib.Path:
    """A reusable path inside the shared scratch directory."""
    path = _SCRATCH / name
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
    elif path.exists():
        path.unlink()
    return path


# Arbitrary bytes, biased towards things that look like a header start.
BLOBS = st.one_of(
    st.binary(max_size=4096),
    st.binary(max_size=64).map(lambda b: b"MZ" + b),
    st.binary(max_size=64).map(lambda b: b"ISc(" + b),
    st.binary(max_size=64).map(lambda b: b"MDMP" + b),
)

FAST = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


class TestScannerNeverCrashes:
    @FAST
    @given(blob=BLOBS)
    def test_classify_returns_a_known_label(self, blob):
        """Every byte string classifies as something, and never raises."""
        path = scratch("classify.bin")
        path.write_bytes(blob)
        result = scanner.classify_executable(path)
        assert isinstance(result, str) and result
        assert result in {
            "not_mz", "unreadable", "DOS_MZ", "NE16", "LE_VxD", "PE32", "PE64",
        } or result.startswith("PE(0x")


class TestChecksumNeverCrashes:
    @FAST
    @given(blob=BLOBS)
    def test_checksum_returns_a_uint32(self, blob):
        value = pe_patcher.compute_pe_checksum(blob)
        assert isinstance(value, int)
        assert 0 <= value <= 0xFFFFFFFF

    @FAST
    @given(blob=st.binary(min_size=256, max_size=2048))
    def test_checksum_never_raises_on_arbitrary_binary(self, blob):
        pe_patcher.compute_pe_checksum(blob)


class TestIs6HeaderFailsCleanly:
    @FAST
    @given(blob=BLOBS)
    def test_only_value_error_escapes(self, blob):
        """A malformed cabinet header must raise ValueError, never struct.error."""
        root = scratch("is6")
        root.mkdir(parents=True)
        (root / "data1.hdr").write_bytes(blob)
        try:
            entries = parse_is6_header(root)
        except ValueError:
            return
        except (struct.error, IndexError, KeyError, OverflowError) as exc:
            pytest.fail(f"raw {type(exc).__name__} escaped the IS6 parser: {exc}")
        assert isinstance(entries, list)

    def _header_with_counts(self, root, dir_count, file_count):
        blob = bytearray(0x220)
        blob[0:4] = b"ISc("
        struct.pack_into("<I", blob, 0x0C, 0x100)
        values = [0] * 20
        values[7] = dir_count      # directory count
        values[10] = file_count    # file count
        struct.pack_into("<20I", blob, 0x100, *values)
        (root / "data1.hdr").write_bytes(bytes(blob))

    @FAST
    @given(count=st.integers(min_value=5000, max_value=2**32 - 1))
    def test_absurd_counts_are_rejected_not_allocated(self, count):
        """A header claiming thousands of entries is not believed, and not walked."""
        root = scratch("is6-absurd")
        root.mkdir(parents=True)
        self._header_with_counts(root, count, count)
        with pytest.raises(ValueError):
            parse_is6_header(root)

    @FAST
    @given(count=st.integers(min_value=0, max_value=8))
    def test_plausible_counts_do_not_trip_the_plausibility_guard(self, count):
        """Small counts are walked, not rejected — the guard must not be a wall."""
        root = scratch("is6-plausible")
        root.mkdir(parents=True)
        self._header_with_counts(root, count, count)
        try:
            parse_is6_header(root)
        except ValueError as exc:
            # A truncated table is a legitimate ValueError; an implausible count
            # is not, at these sizes.
            assert "plausible" not in str(exc).lower(), exc


class TestMinidumpFailsCleanly:
    @FAST
    @given(blob=BLOBS)
    def test_only_minidump_error_escapes(self, blob):
        path = scratch("crash.dmp")
        path.write_bytes(blob)
        try:
            report = dmp.triage_dump(path)
        except dmp.MinidumpError:
            return
        except (struct.error, IndexError, KeyError, OverflowError) as exc:
            pytest.fail(f"raw {type(exc).__name__} escaped the minidump parser: {exc}")
        assert isinstance(report, dict)


class TestIniSanitizerIsTotal:
    @FAST
    @given(text=st.text(max_size=2000))
    def test_arbitrary_text_never_raises(self, text):
        """An INI file is arbitrary text; the editor must survive all of it."""
        path = scratch("app.ini")
        path.write_bytes(text.encode("latin-1", errors="replace"))
        result = ini_sanitizer.sanitize_ini_file(path, backup=False, dry_run=True)
        assert "change_count" in result
        assert result["change_count"] >= 0

    @FAST
    @given(text=st.text(max_size=500), threshold=st.integers(min_value=0, max_value=10**9))
    def test_threshold_never_crashes(self, text, threshold):
        path = scratch("app2.ini")
        path.write_bytes(text.encode("latin-1", errors="replace"))
        ini_sanitizer.sanitize_ini_file(path, threshold=threshold, backup=False, dry_run=True)


class TestManifestIsTotal:
    @FAST
    @given(name=st.text(max_size=200))
    def test_arbitrary_names_produce_valid_xml(self, name):
        """Whatever the executable is called, the identity must stay a legal XML name."""
        import xml.etree.ElementTree as ET

        xml = manifest.build_manifest(name or None)
        root = ET.fromstring(xml)          # raises if the XML is not well formed
        identity = root.find("{urn:schemas-microsoft-com:asm.v1}assemblyIdentity")
        assert identity is not None
        identity_name = identity.get("name")
        assert identity_name and identity_name.startswith("Gentool.Compat.")


class TestPatchSpecRejectsNonsense:
    @FAST
    @given(region=st.lists(st.integers(min_value=-10**6, max_value=10**9), max_size=3))
    def test_absurd_region_offsets_are_refused(self, region):
        """Offsets outside the file must be a spec error, not a slice accident."""
        root = scratch("patch")
        root.mkdir(parents=True)
        (root / "a.bin").write_bytes(bytes(64))
        (root / "spec.json").write_text(
            json.dumps({
                "a.bin": {
                    "orig_sha256": "0" * 64,
                    "patched_sha256": "1" * 64,
                    "regions": [[off, "00" * 4, "11" * 4] for off in region],
                }
            }),
            encoding="utf-8",
        )
        with pytest.raises((ValueError, RuntimeError)):
            pe_patcher.apply_patch_spec(root, root / "spec.json", dry_run=True)


class TestIs6ExtractionRefusesALyingSize:
    """A header that lies about a size must be a ValueError, not an allocation.

    The nightly fuzz run of 2026-12-11 died with exit 77 on the is6 target:
    ``MemoryError`` out of ``iter_is6_files``, raised by ``BufferedReader.read(n)``
    — which allocates ``n`` bytes before it reads any — for a header claiming
    2**60 compressed bytes in a 697-byte cabinet. The input below is that exact
    artifact, kept as a corpus seed so the fuzzer starts from the case that broke
    it and this test proves it stays a defined failure.
    """

    SEED = pathlib.Path(__file__).resolve().parent / "fuzz" / "corpus" / "is6_lying_compressed_size.hdr"

    def _root_with(self, tmp_path):
        root = tmp_path / "is6"
        root.mkdir(parents=True)
        blob = self.SEED.read_bytes()
        (root / "data1.hdr").write_bytes(blob)
        (root / "data1.cab").write_bytes(blob[:4096])
        return root

    def test_the_artifact_is_a_value_error_not_a_memory_error(self, tmp_path):
        from gentool.is6_cab import iter_is6_files

        root = self._root_with(tmp_path)
        try:
            parse_is6_header(root)
        except ValueError:
            return  # rejected at the header, which is also a defined failure
        with pytest.raises(ValueError) as raised:
            for _entry, _payload in iter_is6_files(root):
                pass
        assert "declares" in str(raised.value) and "holds" in str(raised.value), raised.value

    def test_the_message_names_both_numbers(self, tmp_path):
        """Whoever reads the error needs to see the claim and the truth."""
        from gentool.is6_cab import iter_is6_files

        root = self._root_with(tmp_path)
        try:
            parse_is6_header(root)
        except ValueError:
            pytest.skip("this artifact is rejected at the header")
        with pytest.raises(ValueError) as raised:
            for _entry, _payload in iter_is6_files(root):
                pass
        message = str(raised.value)
        assert "261993005074" in message, message
        assert "697" in message, message
