# gentool Enhancements Roadmap & Implementation Plan

This roadmap organizes enhancements across **four priority-ordered phases**, putting **Quick Wins first** and progressing through deeper runtime shimming, binary remediation, installer extraction, desktop GUI workflow upgrades, and ecosystem automation.

Each phase includes concrete targets, acceptance criteria, validation commands, and rollback notes.

---

## Phase Overview

| Phase | Horizon | Focus | Primary Target Files |
|---|---|---|---|
| **Phase 1: Quick Wins** | Immediate (shipped in audit + next minor) | Security boundaries, Unicode safety, PE CheckSum updates, risk-API scanning, GUI/CLI ergonomics | `is6_cab.py`, `pe_patcher.py`, `scanner.py`, `WinCompatLaunch32.cs`, `GenericSetupStub.cs`, `gentool_gui/main.rs`, `tools/check_repo.py` |
| **Phase 2: High-Value Short-Term** | 1–2 weeks | Expanded Win32/DWM/DPI shims, CLI SARIF/HTML diagnostic export, asynchronous non-blocking GUI worker thread | `shim_builder.py`, `scanner.py`, `gentool_gui/main.rs`, `gentool_cli.py` |
| **Phase 3: Medium-Term Engine Expansion** | 1–2 months | Modeless MFC/XVT dialog guard, child `#32770` Z-order keeper, inline PE code-cave generator, Inno/NSIS/MSI fallback unpackers | `shim_builder.py`, `pe_patcher.py`, new `src/gentool/cave_builder.py`, `is6_cab.py` |
| **Phase 4: Long-Term Platform & Ecosystem** | Quarterly+ | Community compatibility-profile registry, WinSxS manifest/reg-free COM synthesizer, automated crash/dump triage, signed release pipeline | `src/gentool/profile_runner.py`, `.github/workflows/release.yml`, `docs/` |

---

## Exhaustive Enhancement Backlog (Prioritized Quick-Wins First)

### A. Phase 1 — Quick Wins (Delivered During Audit & Immediate Minor `1.0.x`)

#### Delivered & Verified in `1.0.0` Audit Pass
1. **Path-Traversal (`CWE-22`) & Sibling-Prefix Hardening**:
   - Replaced `str.startswith()` prefix check with `pathlib.Path.is_relative_to()` in [is6_cab.py](src/gentool/is6_cab.py) and added strict root containment in [pe_patcher.py](src/gentool/pe_patcher.py).
2. **Uninstaller Command-Injection (`CWE-78`) & Derived-Path Guard**:
   - Hardened `RunUninstall` in [GenericSetupStub.cs](src/packager_stubs/GenericSetupStub.cs) to reject shell metacharacters, reject drive roots, and verify ownership markers (`Uninstall.exe` or `main_exe`) before spawning cleanup.
3. **Unicode Injection (`LoadLibraryW`) & x86 Architecture Gate**:
   - Upgraded [WinCompatLaunch32.cs](src/wincompat_launcher/WinCompatLaunch32.cs) from ANSI `LoadLibraryA` to `LoadLibraryW` (UTF-16LE) and added pre-launch PE machine validation (`0x014C`) so 64-bit executables fail fast with a clear error.
4. **PE CheckSum Recalculation**:
   - Implemented standard Windows `compute_pe_checksum` / `update_pe_checksum` in [pe_patcher.py](src/gentool/pe_patcher.py) (triggered when `"update_checksum": true`).
5. **Risk-API Function Import Scanning**:
   - Extended [scanner.py](src/gentool/scanner.py) to walk PE32/PE64 IAT/ILT thunks cleanly and surface risk Win32 APIs (`EnableWindow`, `GetLastActivePopup`, `CreateWindowExA/W`, `MoveWindow`, `SetWindowPos`, `GetVersionEx*`).
6. **`writable_dirs` Wiring & Escaped-JSON Parsing**:
   - Wired `writable_dirs` creation in [GenericSetupStub.cs](src/packager_stubs/GenericSetupStub.cs) and fixed escaped JSON string decoding across both packager stubs.
7. **Embedded `data1.cab` IS6 Fallback**:
   - Added automatic `data1.cab` header fallback in [is6_cab.py](src/gentool/is6_cab.py) when `data1.hdr` is omitted.
8. **Executable Claim Verification in CI**:
   - Upgraded [check_repo.py](tools/check_repo.py) to parse every documented CLI subcommand from Markdown docs and execute `<subcommand> --help`, plus validate example JSON configs.

#### Delivered in `1.0.1`
9. **SARIF v2.1.0 & Markdown Report Output for `scan`**:
   - `--format {text,json,sarif,md}` on `gentool scan`; SARIF carries rules `GENTOOL001`–`GENTOOL007` so CI workflows can upload scan results directly to GitHub Code Scanning. `--json` remains as an alias.
10. **`gentool apply-profile <profile.json> <target_dir>` Command**:
    - Declarative orchestrator in [profile_runner.py](src/gentool/profile_runner.py) combining `scan` + `sanitize-ini` + `patch-pe` + shim shortcut, with `--dry-run` preview, `--json` output, and per-step status. Example recipe in [examples/sample_profile.json](examples/sample_profile.json).
11. **`DLGTEMPLATE` Flag Scanner (`WS_POPUP` / `DS_SETFONT`)**:
    - [scanner.py](src/gentool/scanner.py) walks `RT_DIALOG` resources (`DIALOG` and `DIALOGEX`), flagging sentinel `WS_POPUP` coordinates, missing `DS_SETFONT` (`0x40`), and disabled templates; results surface in `pe_binaries`, Markdown, and SARIF.
12. **Native Shortcut Wrapper Generator (`create-shim-shortcut`)**:
    - [shortcut.py](src/gentool/shortcut.py) creates a real `.lnk` via `IShellLinkW`/`IPersistFile` (ctypes, no pywin32) that runs `WinCompatLaunch32.exe --dll wincompat32.dll --no-wait "<App.exe>"` with the original `.exe` icon.
13. **GUI Help & Action Hints Bar**:
    - [main.rs](src/gentool_gui/main.rs) relabels the secondary-path row and sets greyed-out cue banners on both path fields whenever the Operations dropdown changes.

---

### B. Phase 2 — High-Value Short-Term Enhancements (`1.1.0`)

14. **Non-Blocking Background Worker Thread in `gentool-gui.exe`**:
    - Replace synchronous `Command::output()` inside `wnd_proc` ([main.rs](src/gentool_gui/main.rs)) with `std::thread::spawn` + `PostMessageW(WM_APP + ...)` streaming CLI stdout/stderr live into the log control so long CAB extractions or multi-GB packager builds keep the window responsive.
    - **Delivered in `1.1.0`**: every action runs on a worker thread that posts `WM_APP_LOG` lines (stdout and stderr separately) and a final `WM_APP_DONE` with the exit code; the Run button is disabled for the duration and re-enabled on completion. `GENTOOL_ASYNC_SELFTEST` gives a headless assertion that lines arrive before completion. A Cancel button terminates the running child with `OpenProcess`/`TerminateProcess`, is enabled only while a job runs, and is covered by `GENTOOL_CANCEL_SELFTEST`. Closing the window while a job is active also cancels it.
15. **Per-Monitor DPI & DWM Shim Additions in `wincompat32.dll`**:
    - Add toggleable IAT hooks in [shim_builder.py](src/gentool/shim_builder.py) for `SetProcessDPIAware` / `GetSystemMetrics` spoofing and legacy `GetVersionExA`/`GetVersion` Windows 7 (`6.1.7601`) version spoofing for apps that refuse startup on Windows 10/11 (`10.0`).
    - **Delivered in `1.1.0`**: the four hooks are installed by the same IAT walker but read `GENTOOL_SHIM_SPOOF_WIN7`, `GENTOOL_SHIM_DPI` and `GENTOOL_SHIM_METRICS` during `DLL_PROCESS_ATTACH` and stay off unless set, preserving default behaviour. `GetVersion` returns `0x17710601`; `GetVersionExA` rewrites `dwMajorVersion`/`dwMinorVersion`/`dwBuildNumber` to 6/1/7601 after a successful original call; `GetSystemMetrics` reports 1024x768 and legacy scroll sizes; `SetProcessDPIAware` returns `TRUE` without opting in. [RUNTIME_SHIM.md](docs/RUNTIME_SHIM.md) documents the flags and [test_gentool_core.py](tests/test_gentool_core.py) verifies off/on behaviour live.
16. **Registry Virtualization & HKLM-to-HKCU Shim / Manifest Fixer**:
    - Detect legacy installers/apps writing directly to `HKLM\Software` or non-existent registry hives; synthesize external `.exe.manifest` (`asInvoker` + `supportedOS` Windows 7/8/10/11 GUIDs + `dpiAware`) cleanly without mutating signed EXEs.
    - **Manifest half delivered in `1.1.0`**: [manifest.py](src/gentool/manifest.py) + `gentool synthesize-manifest` write the external manifest (execution level, supportedOS GUIDs, `PerMonitorV2`/`dpiAware`, `longPathAware`, `--spoof-win7` for `GetVersionEx`), warn when an embedded manifest would win, and never touch the EXE bytes. **Registry shim delivered in `1.1.0`**: `wincompat32.dll` additionally hooks `RegCreateKeyExA/W` and `RegOpenKeyExA/W` from `advapi32.dll`; when `GENTOOL_SHIM_HKCU` is set, keys whose subkey begins with `Software\` (case-insensitive) are redirected from `HKLM` to `HKCU`, leaving all other registry access untouched. Default remains off.
17. **Rich Dependency Resolver & Missing Runtime Inspector**:
    - Check `SysWOW64` / app folder for imported 32-bit DLLs/OCXs (`MFC42.DLL`, `MSVCP60.DLL`, `MSVBVM60.DLL`, `COMCTL32.OCX`, `RICHTX32.OCX`, `CRPE32.DLL`) and report missing runtime libraries with exact remediation links.
    - **Delivered in `1.1.0`**: [dep_resolver.py](src/gentool/dep_resolver.py) + `gentool audit-deps` resolve imports per binary against the app folder, `SysWOW64`/`System32` by bitness, and repeatable `--extra-path` directories, then map missing names to a runtime catalog (package, hint, install URL) with `--json` output and a non-zero exit when anything is unresolved.
18. **Live File-System & Window Event Tracer (`trace-ui`)**:
    - Extend [ui_verifier.py](src/gentool/ui_verifier.py) to poll window tree diffs over time (`--duration 5.0`), flagging flashing modal deadlocks, Z-order inversions, and `Not Responding` (`IsHungAppWindow`) states automatically.
    - **Delivered in `1.1.0`**: `gentool trace-ui` samples at `--interval` for `--duration`, prints a per-sample timeline, and emits `not_responding`, `modal_deadlock`, `flashing` and `z_order_inversion` events with severity; exit code is non-zero when anything is flagged. Detection is a pure `analyze_timeline()` function, unit-tested without launching a GUI.
19. **PyPI Packaging & Release Wheel Automation**:
    - Build reproducible wheel/sdist artifacts plus portable release `.zip` (`bin/` + `src/` + docs) in GitHub Actions on git tag push.
    - **Delivered in `1.1.0`**: [release.yml](.github/workflows/release.yml) builds the native helpers and GUI, runs the full test/self-check suite, emits wheel + sdist with `SOURCE_DATE_EPOCH`, builds the portable archive with [build_portable_zip.py](tools/build_portable_zip.py) (sorted entries, fixed timestamps), uploads artifacts, publishes to PyPI via trusted publishing and creates a GitHub Release. `build_all.ps1` now falls back to the host Rust toolchain when the GNU target is unavailable.

---

### C. Phase 3 — Medium-Term Engine Expansion (`1.2.0`)

20. **Modular Toggle Flags in `wincompat32.dll` (INI / Environment Configured)**:
    - Read an optional `wincompat.ini` (or `GENTOOL_SHIM_FLAGS` env var) inside `DllMain` so users can selectively enable/disable individual hooks:
      - `FixEnableWindow=1` (top-level modal disable guard)
      - `FixOffscreenCoords=1` (`CreateWindowEx`/`MoveWindow`/`SetWindowPos` clamp)
      - `FixHiddenOwner=1` (re-parent invisible-owner dialogs)
      - `FixPopupZOrder=1` (keep floating `#32770` child tool panels above sibling MDI/document frames via `SWP_NOACTIVATE`)
      - `FixModelessEsc=1` (prevent `WM_COMMAND` `IDOK`/`IDCANCEL` destruction of modeless tool dialogs)
      - `SpoofWin7=0` (`GetVersion` / `GetVersionExA` Windows 7 compatibility)
    - **Delivered in `1.2.0`**: `wincompat32.dll` now parses `GENTOOL_SHIM_FLAGS` and a `wincompat.ini` beside the host EXE during `DLL_PROCESS_ATTACH`, with every hook reading the resulting flags. `DpiAware`, `ScreenMetrics` and `RegistryHKCU` join the requested names. `FixPopupZOrder` adds `SWP_NOACTIVATE` to `SetWindowPos` for `#32770` panels, and `FixModelessEsc` hooks `IsDialogMessageA` to swallow Esc for modeless dialogs whose owner is still enabled. The INI overrides the env string, and the individual legacy `GENTOOL_SHIM_*` variables override both. Parsing is case-insensitive, ignores comments/sections, and is covered by `test_25_shim_toggle_flags_env_and_ini`.
21. **Declarative PIC Code-Cave & `DLGTEMPLATE` Patch Generator**:
    - Add a clean `cave_builder.py` helper inside [src/gentool/](src/gentool) that automatically locates `0xCC` / `.text` trailing padding, validates cave size, generates relocation-free PIC stubs (`call $+5; pop <reg>`), patches call sites, updates `.reloc`, and preserves `DS_SETFONT` (`0x40`) when rewriting `WS_POPUP -> WS_CHILD` inside binary `.rsrc` dialog templates.
    - **Delivered in `1.2.0`**: [cave_builder.py](src/gentool/cave_builder.py) finds executable zero/INT3 runs, injects caller-supplied PIC code, rewrites `RT_DIALOG` styles to `WS_CHILD` while preserving every other bit including `DS_SETFONT`, and recomputes the PE checksum. CLI: `find-caves`, `inject-cave`, `patch-dialog`; covered by `test_26_cave_builder_and_dialog_patch`.
22. **Pure-Python Unpackers Beyond InstallShield 6**:
    - Add read/extract support (or clean wrappers) for InstallShield 5 (`ISc(` v5), older Wise / PKZIP SFX headers, and legacy `.msi` administrative table inspection (`msilib` / `olefile`).
    - **Delivered in `1.2.0`**: [unpackers.py](src/gentool/unpackers.py) detects IS5/IS6 `ISc(`, PKZIP/ZIP-SFX, MSI and Wise containers; extracts ZIP-SFX with traversal protection; lists MSI tables/Property rows through `msilib`; and reuses the verified IS6 CAB walker for IS5 layouts that match, raising a clean error otherwise. CLI: `detect-archive`, `extract-sfx`, `msi-list`, `is5-list`; covered by `test_27_container_detection_and_zip_sfx`.
23. **>4 GiB Split-Archive Packager Support**:
    - Currently single-PE overlays hit the 4 GiB PE offset boundary (`packager.py`). Add multi-volume `.gtpak.001` / `.002` sidecar spans cleanly readable by `GenericSetupStub.cs` so huge legacy multimedia databases (>4 GiB) install cleanly as `[Setup.exe + Setup.gtpak.001...]`.
    - **Delivered in `1.2.0`**: `build_installer(..., split_size=N)` (or `split_size` in the setup JSON) writes `<Setup>.gtpak.001...` spans and keeps only `__gentool_setup__.json` embedded for uninstall config. `GenericSetupStub.cs` adds a seekable `MultiPartStream`, auto-detects spans, and reports missing volumes cleanly. Covered by the >1 MB split test `test_29_split_gtpak_installer` with a byte-for-byte SHA-256 comparison.
24. **Static Binary Diff -> Automatic `pe_patcher` Spec Generator (`diff-pe`)**:
    - Compare original vs. repaired 32-bit binaries and emit an exact, SHA-256-locked, `.reloc`-aware JSON `patch_spec.json` ready for distribution.
    - **Delivered in `1.2.0`**: [diff_pe.py](src/gentool/diff_pe.py) emits contiguous changed regions with original/patched SHA-256 locks, clears base relocations whose operands changed, and updates the PE checksum; CLI `diff-pe` writes the spec. `test_28_diff_pe_round_trip` verifies `apply_patch_spec` reproduces the exact target SHA-256.

---

### D. Phase 4 — Long-Term Platform & Ecosystem (shipped across `1.3.0`–`1.4.0`)

25. **Community Application Compatibility Recipe Hub (`profiles/`)**:
   - Curated, metadata-only YAML/JSON compatibility recipes keyed by PE hash + original product metadata (never shipping proprietary binaries), allowing one-click fixes for common legacy toolkits (XVT, MFC 4.2, VB6, Delphi 5–7, PowerBuilder).
   - **Delivered in `1.3.0`**: [recipes.py](src/gentool/recipes.py) + [profiles/](profiles/README.md) (schema in [profiles/schema.json](profiles/schema.json)). The validator rejects absolute paths, `..` traversal, embedded `MZ`/base64 payloads and unknown shim flags, satisfying the acceptance criterion. CLI: `list-recipes`, `match-recipe`, `apply-recipe` (writes `wincompat.ini` after a SHA-256 match and clamps INI coordinates); covered by `test_30_recipe_hub_validates_matches_and_applies`.
26. **Reg-Free COM / Side-by-Side (SxS) OCX Bundler**:
   - Automatically generate SxS XML assembly manifests for unregistered legacy ActiveX `.ocx` / `.dll` COM servers so apps run portably without polluting `SysWOW64` or requiring `regsvr32` administrator prompts.
   - **Delivered in `1.3.0`**: [sxs.py](src/gentool/sxs.py) + `sxs-manifest` read the server PE (machine, `DllGetClassObject`/`DllRegisterServer`, `RT_TYPELIB` LIBID, candidate CLSIDs) and emit `<file>`/`<comClass>` entries with SHA-1 file hashes, validating the XML structure before writing. `mt.exe` is not bundled, so CI verifies the manifest through `validate_sxs_manifest()` instead; covered by `test_31_sxs_manifest_reg_free_com`.
27. **Crash Dump (`minidump` / WER) Triage Command (`triage-dmp`)**:
    - Inspect user-mode `.dmp` files from crashing 32-bit apps (faulting module/RVA, common NULL `CWnd*` dereference patterns, DEP/NX faults on JIT thunks like old ATL/MFC 4.x `WndProc` thunks) and suggest exact DEP/NX opt-out or IAT thunk fixes.
    - **Delivered in `1.3.0`**: [dmp.py](src/gentool/dmp.py) parses `MINIDUMP_HEADER`, the module list, exception streams and `SystemInfo` in pure Python (no `dbghelp`/`cdb`), resolves the faulting module and RVA, and classifies NULL-dereference, DEP/NX-execution and stack-overflow faults with the matching `nx_compat`/shim remedy. CLI: `triage-dmp`; covered by `test_32_minidump_triage_resolves_faults` against a synthetic dump built by [helper_minidump.py](tests/helper_minidump.py).
28. **AppVerifier / Detours Telemetry JSONL Mode in `wincompat32.dll`**:
    - Optional ring-buffer / debug log file writer inside `wincompat32.dll` recording intercepted API calls and clamped coordinates for reproducible bug reports.
    - **Delivered in `1.4.0`**: `wincompat32.dll` appends JSONL records (`t`, `p`, `e`, `a`, `b`) through one `FILE_APPEND_DATA` handle when `Telemetry=1` / `GENTOOL_SHIM_TELEMETRY=1` is set, writing to `GENTOOL_SHIM_LOG` or `wincompat32.jsonl` beside the host EXE. The writer is hand-emitted PIC code (no C compiler, no CRT) and is best-effort: an unopenable file disables it for that process, and an `attach` record proves the hook set loaded. [shim_telemetry.py](src/gentool/shim_telemetry.py) reads logs with truncated tails and the `shim-log` CLI summarizes events, PIDs, tick span and clamped coordinates; covered by `test_35_shim_telemetry_jsonl`.
29. **Authenticode / Code-Signing Hooks in Packager**:
    - Optional `signtool.exe` timestamped signing hook cleanly executed *before* appending the `GTSK2026` / `GTPK2026` ZIP overlay or via detached certificate workflows.
    - **Delivered in `1.3.0`**: [signing.py](src/gentool/signing.py) locates `signtool.exe` (PATH, Windows Kits folders, or an explicit `--signtool`), builds the `/fd`-pinned, `/tr`-timestamped sign command from the setup JSON `signing` block, and signs the compiled stub *before* the ZIP overlay is appended - so the signature still covers the real PE headers. A failing signer aborts the build instead of shipping an unsigned installer; covered by `test_33_packager_signs_stub_before_overlay`.

---

## Detailed Implementation Plan

### Step-by-Step Phase Execution

1. **Phase 1 Completion (`1.0.1` Quick Wins)**
   - **Scope**: CLI SARIF/Markdown export, `DLGTEMPLATE` scanner, `create-shim-shortcut`, `apply-profile`, GUI hint updates.
   - **Acceptance Criteria**:
     - `gentool scan <dir> --format sarif` emits valid SARIF v2.1.0 JSON schema output.
     - `create-shim-shortcut` produces a valid `.lnk` invoking `WinCompatLaunch32.exe` cleanly.
     - `python -m unittest` covers every new flag and fails cleanly on invalid recipes.
   - **Validation**: `tools/build_all.ps1`, `python -m unittest discover -s tests -v`, `python tools/check_repo.py`.

2. **Phase 2 (`1.1.0` Runtime & UX Upgrade)**
   - **Scope**: Async GUI worker thread, DPI/Win7 spoof hooks in `wincompat32.dll`, external `.manifest` synthesizer, runtime DLL dependency audit, `trace-ui` animation check.
   - **Acceptance Criteria**:
     - `gentool-gui.exe` stays interactive (window repaints & Cancel works) during simulated multi-second CLI runs.
     - `TestBrokenWin7App` variant checking `GetVersion()` / high-DPI sees spoofed values when `SpoofWin7` hook is enabled.
   - **Rollback Strategy**: Feature-flag new `wincompat32.dll` hooks behind runtime configuration defaults (`off` unless requested) so existing `EnableWindow` + coordinate-clamp behavior remains 100% deterministic.

3. **Phase 3 (`1.2.0` Deep Remediation & >4 GiB Split Payloads)**
   - **Scope**: Flag-configurable `wincompat32.dll` (including `#32770` Z-order & modeless dialog guard), `cave_builder.py`, `diff-pe`, multi-volume `.gtpak` span reader in `GenericSetupStub.cs`.
   - **Acceptance Criteria**:
     - Multi-volume installer span test (>1 MB split across `001`/`002` volumes in CI) extracts with byte-for-byte SHA-256 match.
     - `diff-pe` round-trips a patched synthetic PE32 DLL and `apply_patch_spec` reproduces the exact SHA-256.

4. **Phase 4 (Ecosystem & Diagnostics, shipped in `1.3.0`)**
   - **Scope**: Community recipe schema & validator, SxS manifest generator for `.ocx`, minidump DEP/thunk triager.
   - **Acceptance Criteria**:
     - Schema validator rejects any profile referencing absolute paths or proprietary binaries.
     - SxS generator produces structurally valid Windows manifest XML. `mt.exe` is not part of the build image, so CI verifies the manifest with `validate_sxs_manifest()` instead of an `mt.exe` round-trip.
