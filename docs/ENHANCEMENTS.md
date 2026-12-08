# gentool — Enhancement Backlog

The exhaustive, prioritised list of what `gentool` should become after 1.4.0.
This is the forward-looking backlog; [ROADMAP.md](../ROADMAP.md) is the record of
Phases 1–4, which are delivered. Nothing here repeats a shipped item.

Every entry carries an **impact** (who is hurt without it) and an **effort**
(S ≤ half a day, M ≤ two days, L ≤ a week, XL more). IDs are stable and are
referenced from [PLAN.md](PLAN.md) and from commit messages.

Cross-repo provenance is marked **[fleet]** where the idea comes from another
`drsamonline` repository — `All4ONE`, `trestle`, `Sorta`, `APEX`, `TTB`,
`forge`, `skills`, `audit`.

---

## How to read the priority

| Tier | Meaning | Rule |
|---|---|---|
| **P0** | The product is unsafe or unusable without it | Ship before anything else |
| **P1** | The product is credible without it only for the author | Ship in the next minor |
| **P2** | Makes it good rather than adequate | Next two minors |
| **P3** | Worth having, no date | Backlog |

---

# Tier P0 — correctness and safety

These are the audit's S1/S2 findings plus the guards that stop them recurring.

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E1 — DONE** | **Lazy Windows bindings.** Move every `ctypes.WinDLL` / `windll` handle behind a `_win()` accessor that raises `RuntimeError("... requires Windows")` only when a Windows-only path runs. Add a `IS_WINDOWS` constant. | `gentool --version` and 8 pure-Python subcommands work on Linux, macOS, Docker, WSL. Unblocks Linux CI. | S |
| **E2 — DONE** | **Two-phase, atomic patching.** Validate every file and every region in the spec, then write. On any failure, write nothing. Wrap the write phase so an `OSError` restores files already written. | `patch-pe` can no longer leave a half-patched application. | M |
| **E3 — DONE** | **Mandatory SHA-256 locks.** Require `orig_sha256` and `patched_sha256` per entry; fail when absent, when `orig_sha256` does not match the file, or when the result does not match `patched_sha256`. | The "SHA-256-locked" promise becomes true. | S |
| **E4 — DONE** | **Allow-list INI keys.** Replace the suffix regex with an explicit key list (`WindowLeft`, `WindowTop`, `MainX`, `MainY`, `PosX`, `PosY`, …) plus `--key` to extend it. One shared compiled pattern in `ini_keys.py`. | `Delay=5000` stops becoming `Delay=80`. | S |
| **E5 — DONE** | **Config schemas + `ConfigError`.** `schemas/setup_config.json`, `schemas/patch_config.json`, `schemas/profile.json`; validate before building; raise an error naming file, key, expected type. | No more `KeyError: 'source_dir'` from inside a library. | M |
| **E6 — DONE** | **Compiler discovery chain.** Framework64 csc → Framework csc → Roslyn `csc.exe` under VS/MSBuild → `dotnet build`. Report which was chosen; `--csc` to pin one. | Packaging works on ARM64, .NET-SDK-only machines, and non-`C:` installs. | M |
| **E7 — DONE** | **Surface compiler diagnostics.** `subprocess.run(capture_output=True)`; put the last 20 lines of compiler output in the exception. | A failed build tells you *why*. | S |
| **E8 — DONE** | **Atomic file writes everywhere.** One `atomic_write(path, data)` helper: temp file in the same directory, `fsync`, `os.replace`. Use it in `pe_patcher`, `is6_cab`, `ini_sanitizer`, `manifest`, `sxs`. | A crash mid-write can no longer truncate a user's binary. | S |
| **E9 — DONE** | **Report unparsed binaries.** Collect `{file, error}` into `report["unparsed"]`; show the count in text output; `--strict` exits non-zero when anything could not be read. | "0 risks" can no longer mean "I could not read your files". | S |
| **E10 — DONE** | **Bounds-check the IS6 header.** Validate `dir_count` / `file_count` against buffer length per entry; raise `ValueError("data1.hdr truncated at offset …")`. | A truncated or hostile `data1.hdr` gives a clear error, not `struct.error`. | S |
| **E11 — DONE** | **Cross-platform test split.** Mark Windows-only tests with a skip guard; add `tests/test_pure.py` for PE/CAB/INI/DMP/SARIF that runs anywhere. | 35 tests can run in Linux CI instead of 0. | M |
| **E12 — DONE** | **CI that would have caught E1.** Add a `lint` job (ubuntu, ruff) and a `test-pure` job (ubuntu, Python 3.10/3.11/3.12/3.13). Keep the Windows job for shim/launcher/live-UI. | The class of bug in E1 is caught on push. | S |

---

# Tier P1 — credibility

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E13 — DONE** | **Fast PE checksum.** `array('H')` / `memoryview.cast('H')` with a 32-bit carry fold, or `numpy.add.reduce` on `uint16`. Target ≥50× on today's 34 s/100 MB. Add a perf regression test. | `patch-pe` on large binaries stops looking hung. | M |
| **E14 — DONE** | **Parse each PE once.** In `scan_directory`, parse once and reuse for the MFC check and the `pe_binaries` record. | Roughly halves scan time on MFC-heavy apps. | S |
| **E15 — DONE** | **`classify_executable` reads the real header.** 64-byte pre-read for `e_lfanew`, then `seek` to the COFF header. | Large-DOS-stub binaries stop being reported as 16-bit. | S |
| **E16 — DONE** | **Stale-volume cleanup.** Delete the existing `<stem>.gtpak.*` set before writing new parts; record the part count in the trailer and refuse to run when parts are missing. | Rebuilding an installer stops leaving orphan payloads. | S |
| **E17 — DONE** | **Exit-code contract.** `0` clean, `1` findings, `2` usage/IO error; document it; `--strict` promotes warnings to findings. | CI can gate on a scan. | S |
| **E18 — DONE** | **JSON report schema.** Publish `schemas/scan_report.json` and validate output against it in tests. Add `schema_version`. | Downstream tools can rely on the shape; CI can assert on it. | M |
| **E19 — DONE** | **SARIF that GitHub actually annotates.** Add `ruleId`, `shortDescription`, `helpUri`, `fullDescription`, `properties.tags`, and `fixes` where a remedy exists. | Findings appear as inline annotations with a link to the fix, instead of opaque results. | M |
| **E20 — DONE** | **Baseline suppression.** `--baseline existing.sarif` marks known findings as `baselineState: unchanged` so a scan reports only what is *new*. | Teams can adopt gentool on a legacy app without drowning. | M |
| **E21 — DONE** | **Scan diff.** `gentool scan-diff before.json after.json` reports fixed, remaining and newly-introduced findings. | Answers "did my remediation actually work?" — the question the whole tool exists for. | M |
| **E22 — DONE** | **Self-contained HTML report.** `--format html` writing one offline file with the same CSS-variable design system as the landing page: severity counts, per-file table, dialog findings, filter by severity. **[fleet]** matches the `All4ONE` single-file page approach. | A report you can email to a client, no assets, no network. | M |
| **E23 — DONE** | **`--fix` gate.** Every mutating verb gets `--dry-run` (most have it) and one consistent confirmation path; a run that would change anything without `--apply` prints the plan and exits `1`. | No command mutates a binary because you forgot a flag. | S |
| **E24 — DONE** | **Signing without `/p` on the command line.** `password_env:` and `password_file:` keys; prefer `/sha1` thumbprint from the store; warn when `/p` is used; document the process-table exposure. | Certificate passwords stop being visible to other local users. | S |
| **E25 — DONE** | **`DeleteObject` for the GUI theme.** Implement `Drop for Win10Theme` deleting every `HFONT`/`HBRUSH`; cache one theme per id. | Theme switching stops leaking GDI handles until drawing fails. | S |

---

# Tier P2 — the modern UI (Rust Win32 restyle)

Direction chosen: **keep the single-binary native Win32 shell, restyle it.**
Full specification in [UI-DESIGN.md](UI-DESIGN.md). These are the build steps.

> **E26 note:** system DPI awareness landed in Phase 3.1 (sharp text, scaled
> fonts and window). Per-monitor-v2 plus `WM_DPICHANGED` is tracked as **E26b**
> and needs a real display to verify, because an unhandled `WM_DPICHANGED` is a
> regression on multi-monitor setups.

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E26 — DONE (system DPI)** | **Per-monitor-v2 DPI awareness.** Manifest with `dpiAwareness = PerMonitorV2`, a `scale(cx)` helper from `GetDpiForWindow`, re-create fonts on `WM_DPICHANGED`. | Sharp text at 125%/150%/200% — the default on modern laptops. | M |
| **E27** | **`theme.rs` token module.** Colours, spacing, radius, type scale, elevation as named constants; light, dark and system-following variants; accent from `DwmGetColorizationColor` / `UISettings`. | One place to change the look; no more ad-hoc `0x00RRGGBB` in window code. | M |
| **E28** | **Sidebar navigation.** Five task pages — Scan, Inspect, Patch, Package, Recipes — instead of one form with a combo box. Owner-drawn nav items with a 3 px accent bar on the active page. | The app reads as a product, not a demo harness. | L |
| **E29** | **Results as a real table.** Sortable `ListView` with severity pills (blocker / major / minor), per-row icon, and a detail pane that explains the finding and offers the remedy command. | The scan result becomes actionable rather than a text log. | L |
| **E30** | **Progress and cancel for every long operation.** Determinate bar where a total is known, marquee otherwise, Cancel wired to the existing worker-termination path. | No more frozen window during a scan. | M |
| **E31** | **Drag-and-drop.** `DragAcceptFiles` on the main window; dropping a folder starts a scan, dropping an `.exe` opens Inspect. | The fastest path to first value. | S |
| **E32** | **Command palette.** `Ctrl+K` filtering every action and subcommand, with the equivalent CLI text shown so the GUI teaches the CLI. | Power users stop reaching for the terminal; new users learn the commands. | M |
| **E33** | **Copyable, exportable log.** Log pane with `Ctrl+C`, "Copy all", "Save as…", and a raw-JSON toggle for the last operation. | Users can paste a report into an issue. | S |
| **E34** | **High-contrast support.** Honour `SPI_GETHIGHCONTRAST`; swap to a system-colour theme rather than fighting it. | Accessibility, and it is a Windows platform expectation. | S |
| **E35** | **Screenshot set.** `docs/screenshots/` — home, scan result, patch plan, dark and light — captured at 100% and 150%. | The README and landing page can show the product. | S |

---

# Tier P2 — diagnostics depth

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E36 — DONE** | **Manifest writer additions.** `longPathAware`, `activeCodePage = UTF-8`, `gdiScaling = true`, and `dpiAwareness` per-monitor-v2 in `synthesize-manifest`. | Fixes three separate Windows 10/11 regressions that a legacy app hits today. | M |
| **E37 — DONE** | **Section-aware INI editing.** Parse with sections, preserve comments, ordering and line endings; only rewrite the keys that changed. | Stop reformatting a vendor's INI to fix two numbers. | M |
| **E38 — DONE** | **Transaction journal.** Every mutation appends `{ts, verb, file, before_sha, after_sha, backup}` to `gentool.journal.jsonl`; `gentool undo --last` reverses it. | One undo for the whole session, not one restore per verb. | L |
| **E39** | **Shim hook expansion.** `SetWindowPos` / `MoveWindow` clamp to the virtual screen; `GetSystemMetrics` version spoof; `RegQueryValueEx` version lie as an alternative to the manifest spoof. | Covers regressions the current `EnableWindow` hook cannot. | L |
| **E40 — DONE** | **`wincompat.ini` schema + validation.** Publish the key list, validate on load, log unknown keys instead of ignoring them. | Users can tell a typo from a no-op. | S |
| **E41 — DONE (validation; `--migrate` deferred)** | **Recipe schema versioning.** `schema_version` in every recipe; `gentool list-recipes --migrate` upgrades old ones; reject newer-than-supported with a clear message. | The hub can evolve without breaking pinned recipes. | M |
| **E42 — DONE** | **Minidump depth.** Exception record, faulting module resolution from the module list, and a one-line "probable cause" line for the three common legacy crash shapes. | `triage-dmp` becomes a diagnosis, not a header dump. | M |
| **E43 — DONE (currency + offline)** | **Dependency resolver currency.** Versioned runtime table (VB6 SP6, MFC 4.2/7.1/14.x, MSVCRT, .NET) with per-Windows-version install links and a `--offline` mode that prints the required redistributable list only. | Links rot; a table can be updated without a release. | M |

---

# Tier P3 — packaging and release

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E44 — DONE (x64/x86; ARM64 explained)** | **Multi-arch stubs.** Compile x86, x64 and arm64 variants of the setup and patch stubs; pick at build time or emit all three with a launcher. | ARM64 Windows is now a real target. | L |
| **E45 — DONE** | **Reproducible builds.** `SOURCE_DATE_EPOCH`, fixed zip timestamps and ordering, sorted manifest; `--verify-reproducible` rebuilds and compares hashes. **[fleet]** the `Sorta` and `trestle` repos both make measured, reproducible claims. | Two builds of a tag are byte-identical. | M |
| **E46 — DONE** | **Installer completeness.** Uninstaller generation, Add/Remove Programs registration, per-user vs per-machine choice, and a `--verify` mode that checks an installed tree against the manifest. | A packaged installer that behaves like an installer. | L |
| **E47 — DONE** | **Release manifest.** `MANIFEST.json` at the repository root listing every release artifact with size and SHA-256. **[fleet]** `All4ONE` ships exactly this. | Users can verify a download. | S |
| **E48 — DONE** | **Signing in CI.** Optional `signtool` step on tag, plus `signtool verify /pa` as a gate; fail the release when a signature is missing or invalid. | A release is either signed or it does not ship. | M |
| **E49** | **PyPI metadata.** Add `[project.urls]` (Homepage, Documentation, Repository, Issues, Changelog), `[project.optional-dependencies].lint`, and a `PROJECT_URLS`-equivalent for the landing page. | The PyPI page stops being a dead end. | S |

---

# Tier P3 — documentation

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E50 — DONE** | **Generated CLI reference.** `tools/gen_cli_docs.py` walks the argparse tree and writes `docs/CLI.md` with every subcommand, argument, default and one example. A test fails when `docs/CLI.md` is stale. | 31 subcommands documented from the source of truth, never hand-drifting. | M |
| **E51 — DONE** | **User-facing docs set.** `docs/INSTALLATION.md`, `docs/USER_GUIDE.md`, `docs/TROUBLESHOOTING.md`, `docs/FAQ.md`, `docs/PRIVACY.md`. **[fleet]** `All4ONE` ships all five. | Someone who is not the author can use the tool. | L |
| **E52 — DONE** | **Architecture diagram.** One hand-authored SVG in `docs/assets/` showing scan → decide → remediate → package, with the module for each stage. No generated maps. | The README can explain the shape in one image. | S |
| **E53 — DONE** | **ADRs.** `docs/adr/` for the decisions that will otherwise be re-litigated: zero runtime dependencies, native Win32 over a webview, metadata-only recipe hub, MIT→PolyForm. | New contributors stop re-arguing settled questions. | M |
| **E54 — DONE** | **Contributing guide for recipes.** A step-by-step "add a compatibility recipe" path with the schema, a worked example and the test to run. | The hub can grow without the author. | S |
| **E55 — DONE** | **Session state hygiene.** Move `SESSION_STATE.md` to `docs/SESSION_STATE.md` and mark it as an internal log. **[fleet]** matches how the other repos keep internal notes out of the root. | Root stays a product surface. | S |

---

# Tier P3 — ecosystem and cross-repo

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E56** | **Standalone recipe hub.** Move `profiles/` to `drsamonline/gentool-profiles`, consumed by `--hub URL` with a cached local copy and a signature check. **[fleet]** mirrors how `skills` is a separate self-updating catalogue for the whole fleet. | Recipes can be contributed and updated without a gentool release. | L |
| **E57** | **Org-level community health files.** Move `FUNDING.yml`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md` and the Support table into `drsamonline/.github` so all ~100 repos inherit them instead of each carrying a copy. **[fleet]** this is the single highest-leverage change for the whole account. | One edit updates every repository. | M |
| **E58 — DONE (PR #10)** | **Fleet skill export.** Publish gentool's workflows as agent-consumable skills in the `skills` repo (scan-a-legacy-app, extract-an-IS6-installer, build-a-patch-spec). **[fleet]** the `skills` repo already extracts skills from every project. | gentool's method becomes reusable by automation, not just by people. | M |
| **E59 — DONE** | **Audit-fleet integration.** Emit a changelog entry in the format the `audit` repo consumes, so a gentool release appears in the fleet change log automatically. **[fleet]** | The fleet's audit trail stays complete without manual work. | S |
| **E60 — DONE** | **Shared badge and sponsor block generator.** `tools/sync_readme_blocks.py` that renders the badge row and Support table from one source file. **[fleet]** the same Support table is hand-copied in `All4ONE`, `TTB`, `Sorta` and `APEX` today. | One source of truth for the block; no drift. | M |

---

# Tier P3 — testing and security

| ID | Enhancement | Impact | Effort |
|---|---|---|---|
| **E61 — DONE** | **Coverage gate.** `pytest --cov` with `--cov-fail-under=80` on the pure-Python surface. | Prevents silent regressions in parsers. | S |
| **E62 — DONE** | **Property-based PE tests.** `hypothesis` strategies that mutate a valid PE header and assert the parser raises a named error instead of crashing or looping. | The hand-written parser is the highest-risk code in the tree. | M |
| **E63 — DONE** | **Parser fuzz corpus.** Seed a small corpus for `is6_cab`, `dmp`, `unpackers`; run under `atheris` in a nightly job. | Same, for the container formats. | L |
| **E64 — DONE** | **Golden-file output tests.** Freeze one SARIF and one Markdown report and diff against them, so an output change is a visible decision. | Output stability becomes testable. | S |
| **E65 — DONE** | **Dependency audit.** `pip-audit` in CI, plus a monthly `dependabot.yml` for pip, cargo, nuget and actions. **[fleet]** `TTB` already ships `dependabot.yml`. | Known-vulnerable dependencies surface automatically. | S |
| **E66 — DONE** | **Threat model in SECURITY.md.** State the trust boundary explicitly: gentool processes untrusted binaries and installer archives, so parser robustness *is* the security posture. | Sets expectations and invites the right reports. | S |
| **E67** | **Lint gate.** `[tool.ruff]` with line length 100 and a selected rule set; `--fix` the 209 safe findings; add ruff to CI and to `[project.optional-dependencies].lint`. | 692 findings stop being invisible. | S |
| **E68 — DONE** | **Argument help coverage.** 85 of the 106 CLI arguments in `gentool_cli.py` carry no `help=` string, so `--help` and [CLI.md](CLI.md) show a bare name. Write help for all of them, and add a `check_repo.py` rule that fails when a new argument ships without one. | `--help` becomes usable; the CLI reference stops being half empty. | M |

---

## Verified as already correct

Checked during the audit and **not** listed above, because they are fine:

- **Zip-slip protection** in `unpackers.extract_sfx` (`is_relative_to` guard at
  `unpackers.py:96`) and in `is6_cab.extract_is6_cab`.
- **Path traversal protection** in `pe_patcher.apply_patch_spec`
  (`is_relative_to` guard before every write).
- **Code-cave executability**: `cave_builder` checks
  `IMAGE_SCN_MEM_EXECUTE` before offering a cave, and re-checks at inject time.
- **No shell injection surface**: zero uses of `shell=True`, `os.system`,
  `eval` or `exec` in `src/`.
- **No unfinished markers**: zero `TODO`/`FIXME`/`XXX`/`HACK` in `src/` or `docs/`.
- **Version single-sourcing** is correct and enforced by `check_repo.py`.
- **`signing.py`** already redacts passwords from logs and fails loudly when no
  signing tool is found.

---

## Counts

| Tier | Items |
|---|---|
| P0 | 12 |
| P1 | 13 |
| P2 | 18 |
| P3 | 25 |
| **Total** | **68** |

Sequenced into batches in [PLAN.md](PLAN.md).

---

## Decided: Windows-only distribution

Releases are Windows x64 only. The release workflow refuses a non-Windows
runner and PyPI publishing is disabled, because a platform-neutral wheel would
advertise a Windows toolkit to Linux and macOS users. `build-shim` is the
exception worth knowing about: it emits a byte-identical `wincompat32.dll` on any
host, because it is pure Python. See [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md).

---

## Note on E41 (`--migrate`)

Recipe schema versioning is enforced: `validate_recipe` rejects any `schema`
value other than `1` with `unsupported schema N; this gentool understands 1`, and
`profiles/schema.json` pins `"schema": {"const": 1}`.

The `--migrate` half is **not** built, deliberately. There is exactly one schema
version, so a migration would have no source version to read from and would exist
only as untested scaffolding. It lands with schema 2, where it can be written
against a real old format and tested with real old recipes.

---

## Note on E43 ("per-Windows-version install links")

The links are the same on Windows 10 and Windows 11: Microsoft ships one
redistributable per Visual C++ generation and it installs identically on both.
Adding a `windows:` field per entry would have been a column of identical values,
so instead the work went where the table was actually wrong — five modern
runtimes were missing entirely:

| Added | Why it mattered |
|---|---|
| `msvcp140.dll` | The most common missing DLL in VC++ 2015+ binaries |
| `vcruntime140_1.dll` | Split out in VS2019; installing only `vcruntime140.dll` is not enough |
| `ucrtbase.dll` | Universal CRT — present on Win10/11, and if absent the system is damaged |
| `msvcp120.dll` | VC++ 2013 C++ runtime; not covered by the 2015-2022 package |
| `msvcp100.dll` | VC++ 2010 C++ runtime; not covered either |

`audit-deps --offline` prints the redistributable list without URLs, for the
air-gapped machine where the legacy software actually lives.

---

## Note on E44 ("multi-arch stubs: x86/x64/arm64")

x64 and x86 are supported: `build-installer`/`build-patcher` take `--arch`, the
config takes an `arch` key, and the value is validated before anything is built.

**ARM64 is not available and cannot be made available.** The stubs are .NET
Framework 4.x WinForms, and Microsoft never shipped an ARM64 build of .NET
Framework. ARM64 Windows runs x64 code under emulation, so an x64 stub is the
correct artifact there — a separate ARM64 build would be both impossible and
unnecessary. Both the config validator and `compile_stub()` say so explicitly
rather than failing with a compiler error.
