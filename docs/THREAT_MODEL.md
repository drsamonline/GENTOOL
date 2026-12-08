# Threat model

gentool reads files it did not create and then **writes to them**. That is the
whole job, and it is also the whole risk. This page states what is trusted, what
is not, what could go wrong, and what stops it.

Writing this document found a real vulnerability — an uncapped `zlib.decompress`
in the cabinet extractor. It is fixed, and the fix has a test that fails without
it. That is the point of writing it down.

---

## Assets

| Asset | Why it matters |
|---|---|
| The user's application files | Vendor binaries and installers. Often irreplaceable: the vendor is gone, the media is lost, the licence server is dead |
| The user's machine | The tool runs with the user's privileges, sometimes elevated |
| The user's data | INI files hold paths, server names, sometimes credentials |
| The build | A tampered release artifact is worse than no release |

## Trust boundaries

**Untrusted** — anything read from disk that the tool did not write:

| Input | Parsed by | Risk |
|---|---|---|
| PE binaries (`.exe`, `.dll`, `.ocx`) | `scanner`, `pe_patcher`, `cave_builder`, `diff_pe` | Malformed headers, absurd section counts |
| `data1.hdr` + `data1.cab` | `is6_cab` | Lying sizes, deflate bombs, path traversal |
| Minidumps | `dmp` | Truncated streams, addresses pointing anywhere |
| INI files | `ini_sanitizer` | Arbitrary text and bytes |
| Config, recipes, patch specs | `config`, `recipes`, `pe_patcher` | Paths outside the target, absurd offsets |
| ZIP / SFX archives | `unpackers` | Zip-slip |

**Trusted** — the source in this repository, and the Python interpreter.

**Partially trusted** — `pefile`. It is the only runtime dependency; it is
audited weekly by `pip-audit` and Dependabot, and it parses the same untrusted
input, so a `pefile` vulnerability is a `gentool` vulnerability.

---

## Threats and controls

### T1 — A malformed file crashes the parser

**Threat.** A truncated PE, a corrupt cabinet header or a nonsense minidump
raises `struct.error` or `IndexError` from deep inside a slice, producing a
traceback instead of an answer.

**Control.** Every parser is property-tested with arbitrary bytes
(`tests/test_properties.py`). The property is not "accepts good input" — it is
that malformed input produces a *defined* failure: a `ValueError`, a
`MinidumpError`, or a value. A raw `struct.error`, `IndexError` or
`UnboundLocalError` is a test failure.

**Residual.** Property tests explore, they do not prove. They raise the cost of a
crash without eliminating it.

**Coverage-guided fuzzing.** `tests/fuzz/fuzz_parsers.py` runs nightly under
`atheris` against a seed corpus, millions of examples rather than hundreds. It
found the minidump bounds bug on its first run — which is the argument for having
it.

**Where they run.** On Linux, across four Python versions. The Windows job skips
this file: it writes a small file per example, and Defender scanning every write
turns a 45-second suite into ten minutes. The parsers are platform-independent, so
that is a cost/benefit trade rather than a coverage decision.

---

### T2 — A decompression bomb exhausts memory

**Threat.** A cabinet entry declares a small expanded size but its deflate stream
expands to gigabytes. The size check runs *after* decompression, so the
allocation happens first and the process dies.

**Status — this was a real vulnerability, now fixed.** `zlib.decompress` was
called with no limit. It now decompresses through `decompressobj().decompress()`
with `max_length` bounded by the declared size, and raises
`Declared size exceeded` the moment the output passes it.

**Verification.** `test_03b_is6_decompression_bomb_is_refused` builds a cabinet
declaring 1 KB that expands to 4 MB. It **fails without the cap** and passes with
it — checked by removing the cap and watching the test go red.

---

### T3 — A crafted archive writes outside the target directory

**Threat.** An entry named `..\..\Windows\System32\evil.dll` escapes the
extraction folder.

**Control.** Every destination is resolved and checked with
`is_relative_to(out_root)` before writing, in `is6_cab`, `unpackers` (ZIP and
SFX) and `pe_patcher` (patch specs). The check runs on the *resolved* path, so a
pre-existing symlink inside the output folder is caught too — it resolves
outside and is refused.

**Residual.** None identified. This is the same guard on all four write paths.

---

### T4 — An interrupted write destroys a working binary

**Threat.** The process is killed, the disk fills, or power is lost mid-write.
The target is now truncated, and the original is gone.

**Control.** Every write goes through `fsutil.atomic_write()`: a temporary file in
the same directory, `fsync`, then `os.replace()`. A failure leaves the original
untouched.

**Residual.** `os.replace` is atomic on one filesystem. Writing across filesystems
is not attempted; the temp file is always created beside the target.

---

### T5 — A read-only target makes the write fail after the plan is printed

**Threat.** Legacy installers ship read-only files. `os.replace()` fails with
`WinError 5` on Windows, after the tool has said it is going to write.

**Status — this was a real bug, fixed.** `make_writable()` clears the read-only
bit before every overwrite. It was added in one place and missed in three; Windows
CI caught it.

---

### T6 — A patch spec patches the wrong build

**Threat.** A spec written for version 1.2 is applied to 1.3, corrupting it.

**Control.** Both `orig_sha256` and `patched_sha256` are mandatory. A file whose
hash matches neither is refused. The result is hashed and compared against
`patched_sha256` before anything is written, so a spec that does not actually
produce its claimed output is rejected.

**Residual.** A spec and a binary from the same build are indistinguishable from a
legitimate patch. The hash lock proves *which* build, not that patching it is wise.

---

### T7 — The shim is loaded into the wrong process

**Threat.** `wincompat32.dll` is injected into a process it was not meant for.

**Control.** Injection happens only through `WinCompatLaunch32.exe`, which takes
an explicit `--dll` and an explicit target, and only by the user launching it. The
shim modifies in-memory IAT slots in the child process only: no persistent hooks,
no kernel driver, no system-wide effect. Closing the app removes every change.

**Residual.** A user who launches the launcher against a process they do not own is
responsible for that. The tool does not enumerate or attach to running processes.

---

### T8 — A patched binary trips antivirus

**Threat.** Changing bytes invalidates the Authenticode signature. Heuristic
scanners flag the result.

**Control.** This is documented, not hidden — see
[FAQ.md](FAQ.md#why-does-my-antivirus-flag-a-patched-exe). The preferred
remediations (manifest, shim) leave the binary untouched; the packager can sign
what it builds.

**Residual.** Not a security control. A user who patches a binary and ships it
unsigned is exposed, and no tool can prevent that.

---

### T9 — The tool is turned against software the user has no right to modify

**Threat.** `patch-pe` is a general byte patcher. It could be pointed at a licence
check.

**Control.** None, and none is possible — a byte patcher patches bytes. What the
project can do, and does, is refuse to *be* that tool: there is no licence,
activation, DRM, serial or trial logic anywhere in the codebase, and the
documented workflows are compatibility fixes.

**Residual.** The user's legal position, not the tool's behaviour. Stated plainly
in [FAQ.md](FAQ.md#is-this-a-cracking-tool).

---

### T10 — A poisoned dependency

**Threat.** `pefile`, a dev tool, or a GitHub Action is compromised or has a known
advisory.

**Control.** One runtime dependency. `pip-audit` runs in CI on every push and
fails on an advisory. Dependabot watches pip, GitHub Actions and Cargo weekly.
The release manifest records a SHA-256 for every artifact, and the archive is
reproducible, so a tampered artifact is detectable.

**Residual.** A compromised *upstream release* of `pefile` before an advisory
exists would be installed. Pinning exact versions is the mitigation if that risk
matters to you.

---

## Out of scope

| Not defended against | Why |
|---|---|
| A malicious application doing harm **after** launch | `verify-ui` and `trace-ui` observe windows; they do not sandbox |
| A malicious kernel driver | The tool does not load drivers |
| An attacker who already has the user's privileges | They can do anything the tool can |
| Physical access, or a compromised OS | Outside any application's boundary |
| Social engineering of the user | Not a technical control |

---

## Reporting

Security issues go to the repository's **Security** tab as a private advisory, not
a public issue. See [SECURITY.md](../SECURITY.md).

A crash, a hang, a path escape or a non-atomic write on malformed input **is** a
security bug in this project, not a robustness nicety. Report it as one.

---

## Change log for this document

| Date | Change |
|---|---|
| 2026-12-08 | Written. T2 (decompression bomb) found while writing it, fixed in the same change |
