# gentool 1.4.0 — Audit

**Audited:** 2026-12-07 · **Scope:** the full `gentool-1.4.0` tree as shipped
(9,233 lines of Python, 1,990 lines of Rust, 1,289 lines of C#, 31 CLI
subcommands, 35 tests).

Every finding below was reproduced, not inferred. Where a hypothesis did not
survive testing, it is listed under [Claims I tested and dropped](#claims-i-tested-and-dropped)
rather than quietly removed — an audit that only reports what it expected to
find is not an audit.

---

## Severity key

| Level | Meaning |
|---|---|
| **S1 — Blocking** | The product does not work, or destroys user data without a way back |
| **S2 — Major** | Wrong results, silent failure, or a promise in the docs the code does not keep |
| **S3 — Moderate** | Real defect with a workaround, or a performance/robustness problem users will hit |
| **S4 — Minor** | Hygiene, style, maintainability |

---

## Summary

| Severity | Count |
|---|---|
| S1 — Blocking | 3 |
| S2 — Major | 7 |
| S3 — Moderate | 16 |
| S4 — Minor | 10 |
| **Total** | **36** |

The headline: **the toolkit works on the machine it was built on and nowhere
else, and its most destructive verb (patch-pe) is not atomic.** Both are fixable
in a single focused batch.

---

## S1 — Blocking

### A1. The CLI cannot start on any non-Windows platform — **FIXED in Batch 1.1**

`src/gentool/shortcut.py` and `src/gentool/ui_verifier.py` call
`ctypes.WinDLL(...)` / `ctypes.windll.user32` **at module import time**. There is
not one `sys.platform` or `os.name` guard in the entire package:

```console
$ grep -rn "sys.platform\|os.name" src/gentool/*.py src/gentool_cli.py
(no matches)
```

Because `gentool_cli.py` imports both modules at the top, the failure is total:

```console
$ PYTHONPATH=src python3 -m gentool_cli --help
  File ".../src/gentool/shortcut.py", line 12, in <module>
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
AttributeError: module 'ctypes' has no attribute 'WinDLL'
$ echo $?
1
```

**Impact.** `gentool --version` fails. `pip install gentool` then `gentool` fails.
Linux CI, Docker, and WSL users get a traceback instead of a CLI. Eight of the
8 subcommands are pure-Python PE/cabinet work with no Win32 dependency at all —
`scan`, `inspect-pe`, `is6-list`, `is6-extract`, `diff-pe`, `detect-archive`,
`msi-list`, `triage-dmp` — and they are unreachable off Windows for no reason.

**Fix (applied).** New `src/gentool/_win32.py` provides `IS_WINDOWS`,
`require_windows(what)` and `LazyDLL`, which resolves a DLL on first attribute
access instead of at import. `shortcut.py` and `ui_verifier.py` now bind through
it; `WNDENUMPROC` is a deferred `LazyFuncType`; the ole32 prototype block moved
into `_configure_prototypes()`; and `GUID` parses its own text in pure Python
instead of calling `CLSIDFromString` at import.

Verified on Linux: `gentool --version` → `gentool 1.4.0`, rc=0; all 29
subcommands answer `--help`; a real `scan` of a PE32 fixture returns imports,
risk APIs and INI keys. `tests/test_pure.py` now guards the whole surface.

### A2. `patch-pe` is not atomic and leaves a half-patched application — **FIXED in Batch 1.2**

`apply_patch_spec()` walks the spec file-by-file and writes each target as it
goes. A mismatch on the *n*-th file aborts the run with files 1..*n*-1 already
rewritten on disk. There is no rollback in the failure path; `restore_backup()`
is a separate, manual command.

Reproduced with a two-file spec where the second file's expected bytes are wrong:

```console
$ python -c "...apply_patch_spec(dir, spec)..."
aborted: RuntimeError
a.bin after abort -> ffffffffffffffff   (patched, no rollback)
b.bin after abort -> 0000000000000000   (untouched)
```

The module docstring claims *"Generic PE32/PE32+ binary patch engine with
.reloc clearing, ReadOnly safety, and rollback."* There is no rollback.

**Impact.** A partially patched legacy binary can be worse than an unpatched
one — it may still load and misbehave rather than fail cleanly, which is the
hardest class of bug to diagnose.

**Fix (applied).** Two-phase commit in `apply_patch_spec()`: `_validate_entry()`
checks every file and every region — both hashes, size, and the expected original
bytes — and returns a plan; nothing is written until the whole plan validates.
The write phase uses `fsutil.atomic_write()` and restores already-written files
from memory if a write fails. Guarded by `AtomicPatchTests` in
`tests/test_pure.py`, which runs on every platform.

### A3. The SHA-256 guard on patching is dead code — **FIXED in Batch 1.2**

```python
if expected_patched and cur_sha == info.get("orig_sha256") and new_sha != expected_patched:
    raise AssertionError(...)
```

When a spec omits `orig_sha256` — which every spec generated without
`diff-pe --name` may — `cur_sha == None` is `False`, so the guard never fires.
`orig_sha256` is also never checked *against the file before patching*, so the
"is this the build I think it is?" question is never asked.

Reproduced: a spec carrying only `patched_sha256` patched a file whose content
had nothing to do with the expected build, with no error.

**Impact.** The SHA-256 lock that the README advertises ("SHA-256-locked patch
spec") is optional in a way that is invisible to the user.

**Fix (applied).** `orig_sha256` and `patched_sha256` are required for every
entry (`PatchSpecError` otherwise); `orig_sha256` is verified against the file
before patching; `patched_sha256` is verified against the result
(`PatchApplyError`). `diff-pe` already emitted both, so generated specs are
unaffected — only hand-written unlocked specs are now refused.

---

## S2 — Major

### B1. `sanitize-ini` rewrites unrelated INI keys — **FIXED in Batch 1.3**

The coordinate regex accepts **any key ending in `x` or `y`**:

```python
^([A-Za-z0-9_.\-]*(?:Hor|Vert|Left|Top|PosX|PosY|X|Y))\s*=\s*(-?\d+)\s*$
```

Reproduced against a candidate list:

| Key | Matches? | Consequence of a value ≥ threshold |
|---|---|---|
| `WindowX` | yes | correct target |
| `Left`, `Top` | yes | correct target |
| `Key` | **yes** | `Key=5000` → `Key=80` |
| `Box` | **yes** | `Box=5000` → `Box=80` |
| `SizeX` | **yes** | `SizeX=5000` → `SizeX=40` |
| `MaxY` | **yes** | `MaxY=5000` → `MaxY=80` |
| `Index` | **yes** | `Index=5000` → `Index=80` |
| `Delay` | **yes** | `Delay=5000` → `Delay=80` |

Any legacy app with `Delay=5000` (milliseconds) in its INI gets its timing
silently rewritten to 80. The same regex is **duplicated** in `scanner.py` and
`ini_sanitizer.py`, so the fix has to be made twice or it drifts.

**Fix (applied).** New `src/gentool/ini_keys.py` holds a closed list of whole key
names with an axis for each, and one compiled pattern shared by the scanner and
the sanitiser — so the two can no longer drift. `--key NAME=x|y` extends the list
per project. Guarded by `IniKeyAllowListTests`, which asserts that all eight
lookalikes above are left untouched.

### B2. `sanitize-ini` strips every blank line by default — **FIXED in Batch 1.3**

`strip_blank_lines: bool = True` is the default and it runs before any other
logic, so a file with nothing wrong with it still reports as changed:

```console
$ sanitize_ini_file(p, dry_run=True)["changes"]
['Removed blank line', 'Clamped Left=64000 -> 40']
```

**Impact.** `changed: true` on almost every INI makes the dry-run report
useless as a signal, and reflowing a third party's INI for no reason is a
change the user did not ask for.

**Fix (applied).** `strip_blank_lines` defaults to `False`; a file with nothing
to fix now reports `changed: false`, asserted by `test_clean_file_reports_no_change`.

### B3. `packager` hardcodes one `csc.exe` path — **FIXED in Batch 1.4**

```python
CSC_X64 = pathlib.Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
```

No fallback. The build fails outright on ARM64 Windows, on machines with only
the .NET SDK installed (no Framework), on systems with only the 32-bit
Framework, and on any machine where the framework is under `%WINDIR%` elsewhere.

**Fix (applied).** `packager.find_csc()` returns a runnable command prefix,
searching `GENTOOL_CSC`, `PATH`, the Framework x64 and x86 compilers, Roslyn
inside Visual Studio / Build Tools, and finally the SDK's managed
`csc.dll` run through `dotnet exec` — so a machine with only the .NET SDK builds.
When nothing is found the error lists every location searched and names the
remedies. `GENTOOL_CSC` is the documented override.

### B4. `packager` swallows compiler output — **FIXED in Batch 1.4**

`compile_x64_stub()` uses `subprocess.call(cmd)`. On failure the user gets
`RuntimeError: csc.exe failed with exit code 1` and **none of the compiler's
diagnostics** — the one thing they need.

**Fix (applied).** `capture_output=True`; the last 20 non-blank lines of
stdout+stderr go into the `RuntimeError`, along with the compiler command that
was used. A compiler that reports success without producing a file is also an
error now.

### B5. No config validation before a build — **FIXED in Batch 1.4**

`build_installer` / `build_patcher` read `cfg["source_dir"]`, `cfg["layers"]`,
`layer["source_dir"]` with no schema check. A missing key produces a raw
`KeyError: 'source_dir'` traceback from inside a library, which reads like a
crash rather than "your config is wrong".

**Fix (applied).** New `src/gentool/config.py` with `ConfigError` and
`load_setup_config()` / `load_patch_config()`, which check required keys, types,
`split_size`, `layers`, the layer policy enum and the `signing` object, naming
the file and the key. `build-installer` and `build-patcher` catch it and exit 2
with `error: ...` instead of a traceback:

```text
error: setup config setup.json is missing required key(s): default_dir,
main_exe, source_dir, version. Expected at least: app_name, default_dir,
main_exe, source_dir, version.
```

### B6. `scanner` parses every PE32 binary twice — **FIXED in Batch 1.5**

In `scan_directory()`, a PE32 file is passed to `inspect_pe_metadata()` once for
the MFC check and again for the `pe_binaries` record. Each call re-reads the
whole file and re-walks sections, imports and the resource tree.

**Impact.** Roughly double the scan time on MFC-heavy legacy apps, which are
exactly the target case.

**Fix (applied).** One `inspect_pe_metadata()` call per binary, reused for the
MFC check and the `pe_binaries` record.

### B7. Silent `except Exception: pass` hides corrupt binaries — **FIXED in Batch 1.5**

Ten broad handlers, nine of them silent. In `scanner.py` a PE that fails to
parse simply vanishes from the report:

```python
try:
    meta = inspect_pe_metadata(p)
except Exception:
    pass
```

**Impact.** The scan reports "0 risks" for a directory containing a binary it
could not read. Absence of evidence is presented as evidence of absence — the
worst failure mode for a diagnostic tool.

**Fix (applied).** Failures go into `report["unparsed"]` with the file and the
exception, the text and Markdown outputs print the count (with a warning that a
clean result does not cover them), and `--strict` exits 1 when anything was
found or could not be read. The scan also parses each PE once instead of twice.

---

## S3 — Moderate

### C1. `compute_pe_checksum` is a pure-Python byte loop — **FIXED in Phase 2.1**

Measured on this machine: **6.73 s for a 20 MB buffer → ~34 s for a 100 MB
binary**, per file. `patch-pe` over a directory of large binaries will appear to
hang.

**Fix (applied).** Summed with `array('H')` over a `memoryview` so the addition
runs in C, with the checksum field's two words subtracted rather than skipped.
An odd `checksum_off` (impossible in a valid PE) falls back to the literal
implementation instead of guessing.

**Measured:** 20 MB in **645 ms** against **8,407 ms** for the literal loop —
13×, so a 100 MB binary drops from ~42 s to ~3.2 s. `PeChecksumTests` asserts
the two implementations agree on eight buffer shapes including odd offsets, and
that 2 MB finishes well under 2 s.

### C2. `classify_executable` only reads 4,096 bytes — **FIXED in Phase 2.1**

`e_lfanew` is read from `0x3C` and then the PE signature is looked for at
`hdr[e_lfanew:...]` inside the same 4,096-byte buffer. A legitimate binary whose
DOS stub is larger than 4 KB is classified `DOS_MZ`, i.e. reported as a 16-bit
program.

**Fix (applied).** 64-byte pre-read for `e_lfanew`, then `seek` and read 26 bytes
at that offset. Verified with stubs at `0x40`, `0x80`, `0x1000` and `0x2000`; the
last two were previously reported as 16-bit DOS programs.

### C3. Leaked file handles — **FIXED in Batch 1.5**

`scanner.py` and `is6_cab.py` both do `p.open("rb").read(4)` and drop the handle
(`ResourceWarning: unclosed file`). On Windows an open handle blocks deletion
and directory rename, which matters because these tools operate inside the
directory being remediated.

**Fix (applied).** `with ... as` in both places; the `data1.cab` probe is closed
before the embedded-header path is taken.

### C4. `packager` leaves stale volume files — **FIXED in Batch 1.4**

`_write_volumes()` writes `<stem>.gtpak.001…NNN` next to the EXE and never
removes parts from a previous build. Rebuilding a 4-part installer as a 2-part
one leaves `.gtpak.003` and `.gtpak.004` behind, and the stub can pick them up.

**Fix (applied).** `_clean_volumes()` removes the previous `<stem>.gtpak.*` set
before new spans are written, and the removed paths are reported in
`removed_stale_volumes`. Only this installer's own spans are touched —
`test_other_installers_are_untouched` guards that.

### C5. Writes to user binaries are not atomic

`pe_patcher` and `is6_cab` write with `fp.write_bytes(...)` / `dest.write_bytes(...)`
directly over the target. A crash, power loss, or full disk mid-write leaves a
truncated binary.

**Fix.** Write to `path.with_suffix(path.suffix + ".gtmp")`, `fsync`, then
`os.replace()`.

### C6. `is6_cab` trusts the header's counts — **FIXED in Batch 1.5**

`parse_is6_header()` reads `dir_count` / `file_count` from the file and loops on
them without bounds-checking against the buffer length. A truncated or hostile
`data1.hdr` raises `struct.error` from deep inside the loop instead of a clear
`ValueError("data1.hdr is truncated at …")`.

**Fix (applied).** `_need()` bounds-checks the cabinet descriptor, the directory
name table and the file descriptor table before any read, and an implausible
`dir_count`/`file_count` is rejected. A malformed header now raises
`ValueError: data1.hdr is truncated or malformed: the file descriptor table
needs bytes [0x100:0xd4770] but the file is 0x220 bytes`. The leaked probe
handle for `data1.cab` is closed too.

### C7. `signing` passes the certificate password on the command line

`signtool sign /p <password>` puts the password in the process table, readable
by any other user on the machine for the duration of the run. The code redacts
it from logs (`redacted()`), which is good, but the exposure is the command line
itself.

**Fix.** Document the risk, and prefer `/sha1 <thumbprint>` from the certificate
store or a `cert:` provider that does not take `/p`. Offer `password_env:` to
read it from an environment variable and warn when `/p` is used.

### C8. The Rust GUI has no DPI awareness — **FIXED in Phase 3.1**

No `SetProcessDpiAwarenessContext`, no `GetDpiForWindow`, and every font is
created at a fixed height:

```rust
let font_regular = CreateFontW(-13, 0, 0, 0, 400, ...);
```

At 125% or 150% display scaling — the default on most modern laptops — the
window is bitmap-stretched and text is blurry.

**Fix (applied, deliberately narrower than proposed).** `SetProcessDPIAware()`
is called before any window exists, and `dpi_scale_factor()` /
`dpi_scale()` scale the six font heights and the initial window size from the
session DPI.

**Why not per-monitor-v2.** Declaring per-monitor awareness obliges the app to
handle `WM_DPICHANGED` — rebuilding every font and repositioning every control.
Declaring it *without* that handler renders worse when the window is dragged to a
different-DPI monitor, which is a regression on the common two-monitor setup.
System awareness is sharp on the primary display and never worse than the
unaware behaviour it replaces. Per-monitor-v2 is E26b, deferred until the layout
can be resized dynamically and tested on a real display.

### C9. The Rust GUI leaks GDI objects — **FIXED in Phase 2.3**

`Win10Theme::for_theme()` creates six fonts and five brushes per call and
nothing calls `DeleteObject` on them. Switching themes repeatedly leaks until the
process hits the 10,000-handle GDI limit and stops drawing.

**Fix (applied).** `Drop for Win10Theme` deletes all six fonts and five brushes,
and `cached_theme(id)` builds each theme at most once.

**Severity corrected:** the audit called this an active leak. It is latent —
`main.rs` holds the theme in a `OnceLock`, so exactly one is ever built. The
defect is that `for_theme()` is public and had no owner responsible for freeing
what it allocates, so the first theme switch would have leaked.

**Verified by a new `gui-check` CI job**, which type-checks the crate with
`rustc --emit=metadata`. The GUI previously had no CI coverage at all, which is
why a Rust error could not fail until a release build.

### C10. 692 lint findings, no lint gate

```console
$ ruff check src/ tools/ tests/ --select E,F,W,B,UP,SIM --statistics
430  E501  line-too-long
192  UP006 non-pep585-annotation
 43  UP035 deprecated-import
  8  UP045 non-pep604-annotation-optional
  7  SIM105 suppressible-exception
  3  F401  unused-import
  3  F841  unused-variable
  ...
Found 692 errors. (209 fixable with --fix)
```

Three unused imports and three unused variables are dead code today. There is no
`[tool.ruff]` config and no lint step in CI.

**Fix.** Add `[tool.ruff]` with a sane line length (100), run `--fix` for the
209 safe fixes, and add a lint job to CI.

### C11. CI is Windows-only, so nothing else is ever tested

`ci.yml` runs on `windows-latest` only, with no lint job, no coverage job, no
dependency audit, and no Python version matrix (3.11 pinned, though
`requires-python` is `>=3.10`).

**Impact.** Finding A1 was invisible to CI by construction. A Linux job would
have caught it on the first push.

**Fix.** Add a `lint` job (ubuntu) and a `test-pure` job (ubuntu, 3.10–3.13)
that runs only the platform-independent tests, keeping the Windows job for the
shim/launcher/live-UI tests.

### C12. `test_15_create_shim_shortcut` compares a resolved path to a raw one

`create_shim_shortcut()` calls `out_lnk.resolve()`, and on Windows `resolve()`
can canonicalise a temporary path to its 8.3 short form. The test then compared
that value against the raw path:

```python
self.assertEqual(info["shortcut"], str(lnk))
```

On a GitHub Actions runner this fails:

```text
AssertionError: 'C:\Users\runneradmin\...\Launch Shortcut.lnk'
             != 'C:\Users\RUNNER~1\...\Launch Shortcut.lnk'
```

**Impact.** CI is red on every push. It was never visible before, because the
repository had never been pushed and CI had never run.

**Fix applied in Batch 0.** `exe` and `lnk` are now resolved once at the top of
the test, so every comparison below uses the same form. Patching the comparison
per-assertion was tried first and failed on the very next line
(`assertIn(str(exe), info["arguments"])`) — the short/long mismatch was the root
cause, not one assertion. The underlying wart, that a reported path can come back
in 8.3 form, is left as a UI-polish item.

### C13. `test_25_shim_toggle_flags_env_and_ini` assumes the runner screen is not 1024×768

```python
self.assertNotEqual((baseline[2], baseline[3]), (1024, 768))
```

The test wanted to prove that the `ScreenMetrics=1` shim *changes* the reported
resolution. But a GitHub Actions Windows runner's display **is** 1024×768, so the
baseline already equals the clamp target:

```text
AssertionError: (1024, 768) == (1024, 768)
```

**Impact.** Same as C12 — a permanently red CI, invisible until the repo was
pushed.

**Fix applied in Batch 0.** Drop the unprovable negative assertion and rely on
the positive one that follows it (`metrics == (1024, 768)` after
`ScreenMetrics=1`), with a comment explaining why. The shim's behaviour is still
covered; only an assertion that cannot hold on a 1024×768 host is gone.

### C14. Assembly identities derived with POSIX path semantics

`manifest._identity_name()` and `sxs._identity_name()` both called
`pathlib.Path(executable).stem`. Off Windows, `Path` does not treat `\` as a
separator, so a Windows path is one long filename:

```console
$ manifest.build_manifest("C:\\Legacy App\\setup.exe")
identity name -> Gentool.Compat.CLegacyAppsetup    # expected Gentool.Compat.setup
```

**Impact.** On any POSIX host the synthesised manifest and SxS manifest carry a
garbage assembly identity. Since the target of both functions is always a
Windows PE, Windows path rules are the correct ones regardless of host OS.

**Fix (applied).** `pathlib.PureWindowsPath`. Guarded by
`WindowsPathSemanticsTests`.

### C15. `GUID` and `HRESULT` used platform-dependent widths

The struct declared `("Data1", wt.DWORD)`, and `ctypes.wintypes.DWORD` is
`c_ulong` — **8 bytes on LP64 Linux**, 4 on Windows. `HRESULT = ctypes.c_long`
had the same problem. Off Windows the structure was therefore 24 bytes instead
of the 16 the ABI requires, and every field was misaligned.

This was invisible while the module could not import off Windows at all; it
surfaced the moment A1 was fixed and the layout was compared against a
reference.

**Fix (applied).** Fixed-width fields (`c_uint32` / `c_uint16`) and
`HRESULT = ctypes.c_int32`. `bytes(GUID(x))` is now asserted equal to
`uuid.UUID(x).bytes_le` for six vectors, and `sizeof(GUID) == 16` is a test.

### C16. The UI "settle" fingerprint ignores the state it diagnoses

`_window_fingerprint()` — used by `verify_live_launch()` to decide when the
window tree has stopped changing — hashed only `title` and `rect`. A legacy app
creates its main window *enabled*, then calls `EnableWindow(hwnd, FALSE)` a
moment later. That transition leaves title and rect untouched, so the settle
timer never restarted and the function could return a snapshot taken **before**
the window was disabled:

```text
FAIL: test_06_live_win32_shim_fixes_broken_win7_exe
AssertionError: 'WS_DISABLED' not found in ''
```

The window count assertion passed (both windows existed); only the diagnostic
state was missing. On a loaded CI runner this fails intermittently.

**Impact.** `verify-ui` and `trace-ui` can report "no anomalies" for an
application whose window is disabled — a false negative from the tool whose job
is to find exactly that.

**Fix (applied).** `enabled`, `visible` and `hung` are part of the fingerprint,
so the timer restarts when the state actually changes. `test_06` also now waits
for both windows (`min_windows=2`) with a longer deadline, because the fixture
creates exactly two.

---

## S4 — Minor

| # | Finding |
|---|---|
| D1 | `pyproject.toml` has no `[project.urls]` — the PyPI page carries no repository, issue tracker or changelog link. `SESSION_STATE.md` admits this. |
| D2 | `README.md` shows a *static* `platform-Windows` shields badge where the CI status badge belongs, so a red build is invisible on the front page. |
| D3 | `tools/check_repo.py` lists `PolyForm Noncommercial` in `FORBIDDEN_PATTERNS`, so the licence change to PolyForm NC makes the repo's own hygiene check fail until it is updated. |
| D4 | `__version__` fallback in `__init__.py` catches bare `Exception`; a corrupted `VERSION` file silently yields a metadata version instead of failing loudly. |
| D5 | `docs/` is five files totalling 292 lines for 31 subcommands — there is no per-command reference, no installation page, no user guide, no troubleshooting page. |
| D6 | No screenshot of the GUI exists anywhere in the repository or its docs. |
| D7 | `bin/*.exe` and `bin/*.dll` are gitignored (correct) but shipped inside the release zip, so the repo and the zip diverge — worth stating explicitly in the README. |
| D8 | No `[project.optional-dependencies]` entry for `ruff`, so the lint toolchain is not reproducible from `pyproject.toml`. |
| D9 | `SESSION_STATE.md` is an internal work log at the repository root; sibling repos keep such notes under `docs/`. |
| D10 | The SARIF log declared `informationUri: https://github.com/gentool/gentool`, a repository that does not exist, and built `originalUriBaseIds.SRCROOT` from a raw filesystem path rather than a `file://` URI. Both fixed in Phase 2.2. |

---

## Claims I tested and dropped

Honesty matters more than a longer list, so these were checked and are **not**
bugs:

- **"Latin-1 write will raise `UnicodeEncodeError` after `errors='replace'`."**
  Tested: false. The file is read *as* latin-1, so every byte maps to a
  representable character and the write round-trips byte-exactly. No bug.
- **"`clear_relocations()` mis-computes the COFF header offset."** Traced the
  offsets by hand: `coff_off = e_lfanew + 4`, `opt_off = coff_off + 20`, data
  directory at `+112` for PE32+ / `+96` for PE32. Correct.
- **"`_scan_dialog_resources()` uses the wrong tree depth."** Traced the resource
  walk: type at depth 1, name at depth 2, language entry at depth 3, and the
  `depth != 2` guard fires exactly where a data entry is expected. Correct.
- **"`is6_cab` uses MD5 where SHA-256 is needed."** MD5 here verifies the
  InstallShield installer's own recorded digest; it is an integrity check
  against the vendor's header, not a security boundary. Acceptable, and
  `extract_is6_cab` additionally compares SHA-256 for the skip-existing path.

---

## What is actually good

Worth saying, because it shapes what not to touch:

- **`signing.py`** is the best-written module in the tree: explicit error
  messages, a redaction helper, a dry-run that returns the planned command, an
  optional `verify` step, and a documented reason for signing the stub before
  the overlay is appended. It is the quality bar for the rest.
- **The shim/telemetry design** is genuinely careful — telemetry off by default,
  a hand-assembled JSONL writer with no allocation in the hook path, and a
  reader that is a separate module.
- **Version single-sourcing** (`src/gentool/VERSION` as the only literal,
  enforced by `check_repo.py`) is better than most projects manage.
- **`check_repo.py`** as a concept — link checking, version parity, CLI-claim
  verification, JSON example validation — is exactly the right idea. It only
  needs to also run somewhere other than Windows.
- **Zero third-party runtime dependencies** beyond `pefile`, with the PE, CAB
  and DIALOG parsing done by hand. That is a deliberate and defensible choice.

---

## Verification log

Commands run for this audit, and what they returned:

| Check | Result |
|---|---|
| `python -m gentool_cli --help` (Linux) | `AttributeError: ctypes has no attribute 'WinDLL'`, rc=1 |
| `python -m pytest tests/` (Linux) | collection error at `shortcut.py:12` |
| `python -m compileall src/ tools/` | clean — no syntax errors anywhere |
| `ruff check --select E,F,W,B,UP,SIM` | 692 findings, 209 auto-fixable |
| `grep sys.platform\|os.name` in `src/` | zero matches |
| `grep shell=True\|os.system\|eval(\|exec(` in `src/` | zero matches — no injection surface |
| `grep TODO\|FIXME\|XXX\|HACK` in `src/ docs/` | zero matches |
| INI regex false-positive probe | `Key`, `Box`, `SizeX`, `MaxY`, `Index`, `Delay` all match |
| Two-file patch atomicity probe | first file patched, abort on second, no rollback |
| SHA-guard probe (no `orig_sha256`) | patched with no verification |
| PE checksum throughput | 6.73 s / 20 MB ≈ 34 s / 100 MB |
| `tools/check_repo.py` | fails on Linux for the same import reason (A1) |
| GitHub repository state | **empty** — zero commits, no branches, `isEmpty: true` |

The last row is its own finding: version 1.4.0 was never pushed. See
[PLAN.md](PLAN.md) Phase 0.
