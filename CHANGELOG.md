# Changelog

All notable changes to **gentool** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **`patch-pe` and `is6-extract` plan before they write (E23).** Both overwrite
  files in a user directory, and both applied on sight. Without `--apply` they
  now validate, print the plan and exit `1`; `--dry-run` remains for an explicit
  plan that exits `0`. `is6-extract` also gained `--dry-run`, which it did not
  have, and its dry run no longer creates the destination folder.
- **The signing password exposure is stated (E24).** `signtool /p <password>`
  is readable from the process table by other local users. The result now carries
  a warning naming the alternative, and `signing.password_env` reads the password
  from the environment so it need not be written into the config file.
- **The GUI theme frees its GDI objects (C9).** `Drop for Win10Theme` deletes all
  six fonts and five brushes and `cached_theme(id)` builds each theme once. The
  leak was latent rather than active — `main.rs` holds a single theme in a
  `OnceLock` — but `for_theme()` is public and had no owner for what it allocates.
- **SARIF declared a repository that does not exist (D10).** `informationUri`
  was `https://github.com/gentool/gentool`; it now points at this repository.
  `originalUriBaseIds.SRCROOT` was built from a raw filesystem path, which is
  not a URI; it is now a `file://` URI.
- **PE checksum is 13x faster (C1).** The 16-bit carry-folded sum ran one Python
  loop iteration per two bytes: 8.4 s for 20 MB, so ~42 s for a 100 MB binary and
  `patch-pe` looked hung. It is now summed with `array('H')` over a `memoryview`,
  with the checksum field's own two words subtracted. Measured 20 MB in 645 ms;
  100 MB drops from ~42 s to ~3.2 s. A test asserts the fast path is identical
  to the literal one, including the odd-offset case where it falls back.
- **`classify_executable` follows `e_lfanew` (C2).** It read 4 KiB once and looked
  for the PE signature inside that window, so a legal large DOS stub made a
  PE32 binary report as a 16-bit DOS program. It now seeks to the real header;
  verified at offsets 0x40, 0x80, 0x1000 and 0x2000.
- **Files the scanner cannot read are reported, not swallowed (B7).** Ten broad
  handlers, nine silent, meant a PE that failed to parse simply vanished: the
  scan reported zero risks for a directory containing a binary it could not
  read. Failures now land in `report["unparsed"]` with the exception, the text
  and Markdown outputs show the count, and `--strict` exits 1.
- **A malformed `data1.hdr` raises ValueError, not struct.error (C6).** The
  header's own directory and file counts were trusted, so a truncated or hostile
  cabinet raised `struct.error` from inside the parse loop. Every table read is
  now bounds-checked and implausible counts are rejected by name.
- **Leaked file handles closed (C3).** The `data1.cab` probe in `is6_cab` and the
  `data1.hdr` probe in `scanner` both dropped their handle.
- **The scanner parses each PE once (B6).** It called `inspect_pe_metadata()`
  twice per PE32 file, reading and walking the whole binary each time.
- **Packaging no longer hardcodes one compiler (B3).** `CSC_X64` was a single
  path; `packager.find_csc()` now searches `GENTOOL_CSC`, `PATH`, the .NET
  Framework x64 and x86 compilers, Roslyn inside Visual Studio / Build Tools,
  and the SDK's `csc.dll` via `dotnet exec`. ARM64, SDK-only and non-`C:`
  installs can build.
- **Compiler diagnostics are no longer discarded (B4).** A failed build reported
  only `exit code 1`; it now reports the last 20 lines of compiler output and
  the command used.
- **Configs are validated before a build (B5).** A missing key raised
  `KeyError: 'source_dir'` from inside the library. New `src/gentool/config.py`
  raises `ConfigError` naming the file and the key, and the CLI prints
  `error: ...` and exits 2.
- **Stale installer spans are cleaned up (C4).** Rebuilding a 4-part installer as
  a 2-part one left `.gtpak.003` and `.gtpak.004` behind for the stub to find.
  `_clean_volumes()` removes the previous set and reports what it removed.
- **`sanitize-ini` no longer rewrites unrelated keys (B1).** The coordinate rule
  matched any key ending in x or y, so `Delay=5000` (milliseconds) became
  `Delay=80`, and `Key`, `Box`, `SizeX`, `MaxY` and `Index` were all exposed. New
  `src/gentool/ini_keys.py` is a closed list of whole key names with an axis for
  each, shared by the scanner and the sanitiser so the two cannot drift.
  `--key NAME=x|y` extends the list for project-specific names.
- **`sanitize-ini` no longer strips blank lines by default (B2).** A file with
  nothing wrong reported `changed: true` for every blank line it removed, which
  made the dry-run report useless as a signal.
- **`patch-pe` is now atomic (A2).** It walked the spec file-by-file and wrote
  each target as it went, so a mismatch on the *n*-th file left files 1..*n*-1
  rewritten with no rollback — a half-patched application, the worst state for a
  legacy binary because it can still load and misbehave. `apply_patch_spec()`
  now validates every file and region first, writes nothing unless the whole
  spec checks out, and restores already-written files from memory if a write
  fails.
- **The SHA-256 patch guard works (A3).** The verification branch was dead: with
  no `orig_sha256` in the spec, `cur_sha == None` was always false, so the check
  never ran, and `orig_sha256` was never compared against the file before
  patching. Both hashes are now mandatory and both are enforced.
- **Every mutating write is atomic (E8).** New `fsutil.atomic_write()` writes to
  a temporary file in the same directory, fsyncs, then renames over the target,
  so an interrupted run cannot truncate a vendor binary. Routed through it:
  `pe_patcher`, `is6_cab`, `ini_sanitizer`, `manifest`, `sxs`, `recipes`,
  `cave_builder`, `shim_builder`, `diff_pe` and `packager`.
- **The CLI now starts on every platform (audit A1, the worst defect in 1.4.0).**
  `shortcut.py` and `ui_verifier.py` called `ctypes.WinDLL` / `ctypes.windll` at
  import time, so `import gentool` and `gentool --version` raised
  `AttributeError: module 'ctypes' has no attribute 'WinDLL'` on Linux, macOS,
  Docker and Linux-side WSL. New `src/gentool/_win32.py` provides `IS_WINDOWS`,
  `require_windows()` and a `LazyDLL` that resolves on first use; `WNDENUMPROC`
  is a deferred `LazyFuncType`; the ole32 prototypes moved into
  `_configure_prototypes()`; and `GUID` parses its own text instead of calling
  `CLSIDFromString` during import. A Windows-only command now fails with
  `RuntimeError: ... requires Windows` naming the commands that do work.
- **`GUID` and `HRESULT` were platform-dependent (C15).** `wintypes.DWORD` is
  `c_ulong`, 8 bytes on LP64 Linux, so the structure was 24 bytes off Windows
  instead of 16. Fields are now fixed-width and `bytes(GUID(x))` is asserted
  equal to `uuid.UUID(x).bytes_le`.
- **Assembly identities used POSIX path rules (C14).** `manifest._identity_name`
  and `sxs._identity_name` used `pathlib.Path`, so on a POSIX host
  `C:\Legacy App\setup.exe` produced the identity `Gentool.Compat.CLegacyAppsetup`.
  Both now use `PureWindowsPath`, which is correct because the target is always
  a Windows PE.
- **Dead code cleared.** An unused `pe` binding in `inject_code_cave`, an unused
  `fixups_va` list in the PE fixture, an unused `uuid` import, and an unused
  loop variable in `manifest` (B007, replaced with an existence test).

- **`verify-ui` / `trace-ui` could report "no anomalies" for a disabled window
  (C16).** The settle fingerprint used by `verify_live_launch()` hashed only
  window title and rect, so the `EnableWindow(hwnd, FALSE)` transition that
  legacy apps perform a moment after creating the window was invisible to it,
  and the snapshot could predate the very state being diagnosed. The
  fingerprint now includes `enabled`, `visible` and `hung`.

### Added
- **A `gui-check` CI job.** The native Win32 GUI had no CI coverage whatsoever;
  it is now type-checked with `rustc --emit=metadata` on every push.
- **SARIF that Code Scanning can act on (E19).** Every rule now carries
  `helpUri`, `properties.tags` and `properties.remediation`; every result
  carries `ruleIndex` and `partialFingerprints` (so an alert survives a push
  instead of closing and reopening), and unreadable files are emitted as
  `GENTOOL008` rather than being absent from the log.
- **Baseline suppression (E20).** `scan --baseline existing.sarif` marks
  findings already in the baseline as `unchanged`, so a pull request reports
  only what it introduced.
- **`scan-diff` (E21).** Compares two scan JSON reports and reports what was
  fixed, what remains and what is new — the question the tool exists to answer.
- **Self-contained HTML report (E22).** `scan --format html` writes one file with
  severity pills, a findings table, an inventory and no external request of any
  kind, so it opens on the offline machine where the legacy software lives.
- **Exit-code contract (E17).** `scan` accepts `--strict`: exit `0` for a clean
  scan, `1` when anything was found or could not be read, `2` for a usage or IO
  error. Default behaviour is unchanged, so existing scripts keep working.
- **`schemas/scan_report.json` (E18).** The JSON report shape is published and
  carries `schema_version`; a test validates real output against the schema with
  `jsonschema`.
- **`--key NAME=x|y`** on `sanitize-ini`, so a project can add its own
  coordinate keys without editing the package.
- **`IniKeyAllowListTests`** in `tests/test_pure.py`: eight suffix lookalikes
  must not match, ten real keys must, and a clean file must report no change.
- **Portable patcher tests.** `AtomicPatchTests` and `AtomicWriteTests` in
  `tests/test_pure.py` pin all-or-nothing multi-file patching, the mandatory
  hashes, path-escape rejection, `already_patched` skipping, dry-run behaviour
  and the no-temp-file guarantee — on every platform.
- **`tests/test_pure.py`** — 39 platform-independent tests covering the import
  surface, the lazy DLL bindings, GUID byte layout against `uuid`, Windows path
  semantics for assembly identities, and the `--help` response of all 29
  subcommands. The suite previously could not even be collected off Windows.
- **Two CI jobs that would have caught A1 on the first push**: `lint` (ruff on
  Ubuntu) and `test-pure` (Ubuntu, Python 3.10/3.11/3.12/3.13, running the whole
  suite).
- **`[tool.ruff]`** in `pyproject.toml` with ruff's error set (`E4,E7,E9,F,B`)
  plus per-file ignores. The repository is lint-clean under it.
- **Documentation foundation**: [docs/AUDIT.md](docs/AUDIT.md) (30 findings with
  reproductions), [docs/ENHANCEMENTS.md](docs/ENHANCEMENTS.md) (68 prioritised
  improvements), [docs/PLAN.md](docs/PLAN.md) (phases, batches, acceptance
  criteria), [docs/UI-DESIGN.md](docs/UI-DESIGN.md) (design system for the
  desktop studio) and [docs/CLI.md](docs/CLI.md) (all 29 subcommands generated
  from the argparse tree).
- **Landing page**: a self-contained `docs/index.html` and `docs/404.html`,
  served by GitHub Pages from `main` / `/docs`. No external CSS, JS, font or
  image requests.
- **README hero card**: `assets/readme/card.svg`, plus a rewritten README with
  the real CI badge, a landing-page link and a support block.
- **`docs/assets/ui-mockup.svg`**: a vector mockup of the restyled desktop
  window, referenced from the README and the design specification.
- **`.github/FUNDING.yml`**, so the Sponsor button appears on the repository.

### Changed
- **Licence: MIT to PolyForm Noncommercial 1.0.0.** Commercial use now requires
  a licence. `LICENSE`, the README badge, the landing page and `pyproject.toml`
  are consistent, and the OSI classifier was removed because PolyForm is not an
  OSI-approved licence.
- **`pyproject.toml`** gained `[project.urls]` (homepage, documentation,
  repository, issues, changelog, audit, sponsor) and a `lint` extra. The PyPI
  page is no longer a dead end.
- **`tools/check_repo.py`** no longer forbids the string "PolyForm
  Noncommercial", which it had been using to catch a licence that has now been
  adopted deliberately.

### Fixed
- **`test_15_create_shim_shortcut`**: compared the resolved path returned by
  `create_shim_shortcut()` against a raw path, so it failed whenever Windows
  canonicalised the temp directory to its 8.3 short form (`RUNNER~1`). Both
  sides are now resolved before comparison (audit finding C12).
- **`test_25_shim_toggle_flags_env_and_ini`**: asserted that the baseline screen
  metrics differ from 1024x768, which cannot hold on a GitHub Actions Windows
  runner whose display *is* 1024x768. The unprovable negative assertion is gone;
  the positive clamp assertion that follows it still covers the shim (C13).

Both were found by the first Windows CI run, which had never executed because
the repository had never been pushed. The three blocking defects remain and are
scheduled for Batches 1.1 and 1.2.

## [1.4.0] - 2026-11-30

### Added
- **JSONL Shim Telemetry (`shim-log`)**: `wincompat32.dll` can now append one JSON object per interception (`{"t":<tick>,"p":<pid>,"e":"clamp_create","a":100,"b":100}`) to `GENTOOL_SHIM_LOG`, or to `wincompat32.jsonl` beside the host EXE. The writer is off by default and enabled with `Telemetry=1` in `wincompat.ini`/`GENTOOL_SHIM_FLAGS` or `GENTOOL_SHIM_TELEMETRY=1`; it opens a single `FILE_APPEND_DATA` handle on first use and silently disables itself when the file cannot be opened. An `attach` record is written once so a log proves the hook set loaded. New [shim_telemetry.py](src/gentool/shim_telemetry.py) parses truncated logs tolerantly and reports event counts, PIDs, tick span and clamped coordinates; CLI: `shim-log`. Documented in [RUNTIME_SHIM.md](docs/RUNTIME_SHIM.md); covered by `test_35_shim_telemetry_jsonl` against the live launcher.

### Changed
- **Version is single-sourced**: `src/gentool/VERSION` is now the only place the release number is written. `gentool.__version__` reads it, `pyproject.toml` uses `dynamic = ["version"]` with `version = { file = "src/gentool/VERSION" }`, and `tools/build_all.ps1` passes it to the GUI build as `GENTOOL_VERSION`, which `main.rs` picks up through `option_env!`. `tools/check_repo.py` now rejects a hardcoded version in any of those three places.
- **Packaging metadata**: `pyproject.toml` gained `keywords` and classifiers (Windows 10/11, Python 3.10–3.13, Rust, build-tool/systems-administration topics), and `VERSION` ships as package data so a non-editable install can still report its version.

### Fixed
- **Flaky `test_06_live_win32_shim_fixes_broken_win7_exe`**: `verify_live_launch()` slept for a fixed duration and inspected the window tree exactly once, so a loaded machine could snapshot a host that had not created its windows yet. It now polls to a deadline until at least one top-level window exists and the snapshot has been stable for `settle_seconds`, and waits for terminated children to exit before returning (which also stops Windows from refusing to delete a still-mapped test executable).

## [1.3.0] - 2026-11-30

### Added
- **Compatibility Recipe Hub (`list-recipes`, `match-recipe`, `apply-recipe`)**: New [recipes.py](src/gentool/recipes.py) plus a [profiles/](profiles/README.md) hub that stores metadata-only recipes - PE SHA-256 fingerprints, `wincompat32.dll` toggle values and INI clamp settings - never binaries or absolute paths. The validator rejects absolute paths, `..` traversal, embedded `MZ`/base64 payloads and unknown shim flags, so a shared hub cannot smuggle code. `apply-recipe` refuses to run unless the executable's SHA-256 matches the recipe (`--force` overrides), then writes `wincompat.ini` and optionally clamps INI coordinates. Schema in [profiles/schema.json](profiles/schema.json); template in [examples/sample_recipe.json](examples/sample_recipe.json).
- **Registration-Free COM / SxS Bundler (`sxs-manifest`)**: New [sxs.py](src/gentool/sxs.py) inspects `.ocx`/`.dll` COM servers (PE machine, `DllGetClassObject`/`DllRegisterServer` exports, `RT_TYPELIB` LIBID, candidate CLSIDs) and writes an application manifest with `<file>`/`<comClass>` entries so legacy ActiveX controls load without `regsvr32` or administrator rights. The generated XML is structurally validated before it is written, refuses to clobber an existing manifest without `--force`, uses SHA-1 file hashes, and warns when the EXE carries an embedded manifest that would win.
- **Minidump Crash Triage (`triage-dmp`)**: New [dmp.py](src/gentool/dmp.py) parses `MINIDUMP_HEADER`, the module list, `ExceptionStream` and `SystemInfo` in pure Python - no `dbghelp`, no `cdb`, no debugger install. It resolves the faulting module and RVA, decodes the exception record and classifies the common legacy faults (NULL `CWnd*` dereference, DEP/NX execution of a data address, stack overflow) with the matching shim or DEP opt-out remedy. Synthetic dumps in [helper_minidump.py](tests/helper_minidump.py) cover the parser; `test_32_minidump_triage_resolves_faults` asserts the faulting module, RVA and advise text.
- **Authenticode Signing Hook in the Packager**: New [signing.py](src/gentool/signing.py) finds `signtool.exe` (PATH, the Windows Kits folders, or an explicit `--signtool`) and signs the compiled `GTSK2026`/`GTPK2026` stub *before* the ZIP overlay is appended, so the signature still covers the real PE headers. The setup JSON `signing` block configures the certificate (`/f`+`/p` or `/sha1`), `/fd`, and an RFC 3161 `/tr` timestamp; a failing signer aborts the build instead of shipping an unsigned installer. Covered by `test_33_packager_signs_stub_before_overlay`.
- **.NET-Aware SxS CLSID Discovery**: [sxs.py](src/gentool/sxs.py) now scans the server for GUID text in ANSI *and* (opt-in, `discover=True` / `--discover`) UTF-16LE, and reports every candidate as a canonical `{8-4-4-4-12}` uppercase GUID so callers can compare it to `normalize_guid()` output directly. `_read_machine()` also reports an unknown PE machine as hex instead of dropping the field. Covered by `test_34_sxs_discovers_dotnet_guid_metadata`.

## [1.2.0] - 2026-11-29

### Added
- **Configurable Shim Hook Toggles**: `wincompat32.dll` now reads `GENTOOL_SHIM_FLAGS` and an optional `wincompat.ini` beside the host EXE during `DLL_PROCESS_ATTACH`, so `FixEnableWindow`, `FixOffscreenCoords`, `FixHiddenOwner`, `SpoofWin7`, `DpiAware`, `ScreenMetrics` and `RegistryHKCU` can each be enabled or disabled without rebuilding the DLL. The core three default on; the rest default off. The INI overrides the env string and individual `GENTOOL_SHIM_*` variables override both; `FixPopupZOrder`/`FixModelessEsc` are reserved. See [RUNTIME_SHIM.md](docs/RUNTIME_SHIM.md).
- **PIC Code-Cave & `DLGTEMPLATE` Patcher (`cave_builder`)**: New [cave_builder.py](src/gentool/cave_builder.py) locates executable zero/`INT3` runs, injects caller-supplied position-independent code, and rewrites `RT_DIALOG` styles from `WS_POPUP` to `WS_CHILD` while preserving every other bit including `DS_SETFONT`, recomputing the PE checksum. CLI: `find-caves`, `inject-cave`, `patch-dialog`.
- **Additional Installer Unpackers (`unpackers`)**: New [unpackers.py](src/gentool/unpackers.py) detects IS5/IS6 `ISc(`, PKZIP/ZIP-SFX, MSI and Wise containers; extracts ZIP-SFX archives with Zip-Slip protection; lists MSI tables and `Property` rows through `msilib`; and reuses the verified IS6 CAB walker for IS5 layouts that match, raising a clean error otherwise. CLI: `detect-archive`, `extract-sfx`, `msi-list`, `is5-list`.
- **Split `.gtpak` Volume Packaging**: `build_installer(..., split_size=N)` (or `split_size` in the setup JSON) writes `<Setup>.gtpak.001...` sidecar spans past the 4 GiB single-overlay limit, keeping only `__gentool_setup__.json` embedded for uninstall. [GenericSetupStub.cs](src/packager_stubs/GenericSetupStub.cs) adds a seekable `MultiPartStream` with span auto-detection and clean missing-volume errors.
- **Static Binary Diff → Patch Spec (`diff-pe`)**: New [diff_pe.py](src/gentool/diff_pe.py) compares an original and repaired PE, emits contiguous changed regions with original/patched SHA-256 locks, clears base relocations whose operands changed, and updates the PE checksum; `diff-pe` writes the spec consumed by `apply_patch_spec`.

## [1.1.0] - 2026-11-29

### Added
- **Opt-in HKLM→HKCU Registry Redirect**: `wincompat32.dll` now resolves and hooks `RegCreateKeyExA/W` and `RegOpenKeyExA/W`; with `GENTOOL_SHIM_HKCU` set, `HKLM\Software\...` keys are rewritten to `HKCU\Software\...` while every other registry access passes through unchanged. The hooks are off by default and are documented in [RUNTIME_SHIM.md](docs/RUNTIME_SHIM.md).
- **Tag-Driven Release Pipeline**: New [release.yml](.github/workflows/release.yml) builds the shim, launcher, x64 stubs and Rust GUI, runs the tests and self-checks, produces reproducible wheel/sdist artifacts, creates the portable `gentool-<tag>-windows-x64.zip` via [build_portable_zip.py](tools/build_portable_zip.py), publishes to PyPI with trusted publishing, and attaches everything to a GitHub Release. [build_all.ps1](tools/build_all.ps1) now retries the GUI build with the host Rust toolchain when `x86_64-pc-windows-gnu` linking is unavailable.
- **Opt-in DPI & Windows 7 Runtime Hooks**: [shim_builder.py](src/gentool/shim_builder.py) now installs four additional IAT hooks that stay disabled unless opted in via environment variables read at `DLL_PROCESS_ATTACH`: `GENTOOL_SHIM_SPOOF_WIN7` makes `GetVersion`/`GetVersionExA` report Windows 7 `6.1.7601`, `GENTOOL_SHIM_DPI` keeps `SetProcessDPIAware` from registering awareness, and `GENTOOL_SHIM_METRICS` reports legacy 1024x768 screen metrics. The `.rdata` allocator was rewritten so import/export/string tables can no longer overlap, and `.text` would fail the build instead of silently overrunning if it outgrew its section.
- **External Manifest Synthesizer (`synthesize-manifest`)**: New [manifest.py](src/gentool/manifest.py) builds a `<app>.exe.manifest` (`asInvoker`/`highestAvailable`/`requireAdministrator`, `supportedOS` GUIDs for Windows 7/8/8.1/10–11, `PerMonitorV2` DPI awareness, `longPathAware`) and writes it beside the executable without patching or re-signing it. `--spoof-win7` advertises only the 6.1 GUID so legacy `GetVersionEx` checks see Windows 7, and the command warns when the target already carries an embedded manifest (which Windows prefers over the external file).
- **Missing-Runtime Dependency Audit (`audit-deps`)**: New [dep_resolver.py](src/gentool/dep_resolver.py) resolves every PE import against the app folder, `SysWOW64` (PE32) / `System32` (PE64) and any `--extra-path` directories, then reports missing VB6/VC6/MFC/ActiveX/Crystal components with the package that supplies each one, a remediation hint, and an install link. Ignores API-set and always-present core imports; never installs or modifies anything.
- **Timed Window Trace (`trace-ui`)**: [ui_verifier.py](src/gentool/ui_verifier.py) now samples the window tree every `--interval` for `--duration` seconds and reports `not_responding` (`IsHungAppWindow`), `modal_deadlock` (visible-but-disabled window), `flashing` (repeated visibility toggles) and `z_order_inversion` (owned dialog below its owner). Detection lives in the pure `analyze_timeline()` function, so it is unit-tested without a GUI.
- **Non-Blocking GUI Execution**: [gentool_gui/main.rs](src/gentool_gui/main.rs) now runs every operation on a worker thread and streams stdout/stderr line-by-line into the log via `WM_APP_LOG`/`WM_APP_DONE` messages, so the window keeps repainting during long CAB extractions or multi-GB packager builds. The Run button is disabled while a job is active and re-enabled on completion; a headless `GENTOOL_ASYNC_SELFTEST` mode asserts the streaming path end-to-end. A new **Cancel** button terminates the running child process via `OpenProcess`/`TerminateProcess`, re-enables the UI through the normal `WM_APP_DONE` path, and is verified by `GENTOOL_CANCEL_SELFTEST`; closing the window while work is active also cancels it.

## [1.0.1] - 2026-11-28

### Added
- **SARIF v2.1.0 & Markdown Scan Reports (`--format`)**: `gentool scan <dir> --format {text,json,sarif,md}` now emits GitHub Code Scanning-ready SARIF (rules `GENTOOL001`–`GENTOOL007`) or a Markdown risk report. `--json` remains as an alias for `--format json`.
- **`DLGTEMPLATE` Scanner**: [scanner.py](src/gentool/scanner.py) walks `RT_DIALOG` resources (`DIALOG` and `DIALOGEX`) and flags `WS_POPUP` sentinel coordinates (`10000`/`10043`), missing `DS_SETFONT (0x40)`, and disabled dialog templates. Scan reports now include per-binary `pe_binaries` findings with risk imports and parsed dialogs.
- **`gentool apply-profile <profile.json> <target_dir>`**: New [profile_runner.py](src/gentool/profile_runner.py) executes a declarative JSON recipe (scan → INI clamp → JSON PE patch → shim shortcut) with `--dry-run` preview, per-step status, and `--json` output. Example recipe in [examples/sample_profile.json](examples/sample_profile.json).
- **`gentool create-shim-shortcut <app.exe>`**: New [shortcut.py](src/gentool/shortcut.py) writes a real `.lnk` (IShellLinkW/IPersistFile through `ctypes`, no pywin32 dependency) that launches the app via `WinCompatLaunch32.exe --dll wincompat32.dll --no-wait`, reusing the original `.exe` icon.
- **GUI Action Hints**: [gentool_gui/main.rs](src/gentool_gui/main.rs) now updates the secondary-path label and greyed-out placeholder text whenever the Operations dropdown changes, showing whether the field expects a JSON patch spec, a launcher path, or nothing.

## [1.0.0] - 2026-11-28

### Added
- **Diagnostic PE & INI Scanner (`scanner.py`)**: Detects missing x86 VC++/MFC/VB6/Borland/Crystal flags, InstallShield 6 CAB sets, `.reloc`/ASLR/NX flags, Win7-to-Win10 API risk imports (`EnableWindow`, `GetLastActivePopup`, `CreateWindowExA/W`, `MoveWindow`, `SetWindowPos`, `GetVersion*`), and corrupted off-screen INI coordinates.
- **32-bit Native Runtime Shim (`wincompat32.dll` + `WinCompatLaunch32.exe`)**: Zero-toolchain-dependency PE32 DLL emitted cleanly in Python (`shim_builder.py`) and injected at process creation (`CREATE_SUSPENDED` + remote `LoadLibraryW` with pre-launch x86 PE check) to hook `USER32.dll` IAT slots across the host EXE, `mfc42.dll`, and `mfc42u.dll`.
- **INI Window-Coordinate Sanitizer (`ini_sanitizer.py`)**: Clamps off-screen window coordinates (e.g., `10000`..`65535`) back onto visible primary display coordinates and applies configurable path/key replacements while preserving formatting and ReadOnly cleanup.
- **InstallShield 6 `ISc(` CAB Extractor (`is6_cab.py`)**: Pure-Python parser and `zlib` multi-volume extractor for legacy InstallShield 6 `data1.hdr`/`data1.cab`/`data2.cab` sets (including embedded `data1.cab` header fallback) with strict `is_relative_to` Zip-Slip protection.
- **JSON-Driven PE Patcher (`pe_patcher.py`)**: Applies declarative hex/offset byte patches, clears corrupted relocation directories (`OptionalHeader.DataDirectory[5]`), optionally recalculates PE `OptionalHeader.CheckSum`, guards target paths against directory escape, and supports full `_gentool_backup_*` restore.
- **64-bit Self-Extracting Installer & Patcher Builders (`packager.py`, `GenericSetupStub.cs`, `GenericPatchStub.cs`)**: Appends ZIP payloads onto native x64 `.NET 4` stubs (`GTSK2026` / `GTPK2026` magic footers) to handle archives exceeding 2 GB without WoW64 loader limits, supporting silent `/S`, `/D=`, `--target=`, `/NOSHORTCUTS`, `writable_dirs`, hardened `Uninstall.exe /S` ownership/metacharacter validation, and Add/Remove Programs registration.
- **Live Win32 UI Verifier (`ui_verifier.py`)**: Enumerates live process and child windows via `EnumWindows`, checks enabled/disabled state and off-screen coordinates, and validates shim recovery.
- **Native Win32 Desktop Studio (`gentool-gui.exe`)**: Standalone x64 Rust Win32 GUI wrapping diagnostics, INI sanitization, CAB inspection, PE patching, shim launch, and UI verification with drag-and-drop support.
- **Project Roadmap (`ROADMAP.md`) & CI Self-Checks (`tools/check_repo.py`)**: Exhaustive 4-phase enhancement roadmap (Quick Wins first) plus executable verification of documented CLI commands and example JSON configs.
