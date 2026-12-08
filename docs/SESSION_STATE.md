<!-- Internal work log. Not user documentation. Kept in docs/ so the
     repository root stays a product surface. -->

# GENTOOL Session State

## Last action

**Batch 0 (foundation) — 2026-12-07.** Version 1.4.0 pushed to
`github.com/drsamonline/GENTOOL` as the initial commit, with the audit, the
enhancement backlog, the plan, the UI design specification, the generated CLI
reference, a rewritten README, a hero card, a landing page and the licence
switch to PolyForm Noncommercial 1.0.0.

Before this batch the repository was **empty** — zero commits, no branches.
1.4.0 existed only as a zip.

## Where the project actually stands

| | |
|---|---|
| Version | 1.4.0 |
| Platform | Windows 10/11; 27 of 32 commands also run on Linux/macOS — see [docs/PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md) |
| Release scope | **Windows x64 only**; PyPI publishing disabled by decision |
| Phases 1–4 (ROADMAP.md) | Delivered |
| Blocking defects | **0** — A1 fixed in Batch 1.1; A2 and A3 fixed in Batch 1.2 |
| Total audit findings | 36 |
| Enhancement backlog | 68 items — see [docs/ENHANCEMENTS.md](ENHANCEMENTS.md) |
| Next batch | **E56 standalone recipe hub** |
| CI workflows | ci.yml (8 jobs), pages.yml, release.yml, fuzz.yml (nightly) |

## The blocking defects, in one line each

1. ~~**The CLI cannot start on any non-Windows platform.**~~ **Fixed in Batch 1.1.**
2. ~~**`patch-pe` is not atomic.**~~ **Fixed in Batch 1.2.**
3. ~~**The SHA-256 patch guard is dead code.**~~ **Fixed in Batch 1.2.**

## Phase 6 — documentation and ecosystem (in progress)

| Item | State |
|---|---|
| E52 — architecture diagram | done, `docs/assets/architecture.svg` |
| E53 — six ADRs | done, `docs/adr/` |
| E54 — recipe contributing guide | done |
| E55 — session state out of the root | done |
| E56 — standalone recipe hub (L) | pending |
| E57 — org health files | deliverable built; **needs the user to create `drsamonline/.github`** |
| E58 — fleet skill export | done, PR drsamonline/skills#10 |
| E60 — badge + support block generator | done, `tools/sync_readme_blocks.py` |
| E59 — fleet audit log entry | done, `tools/emit_audit_entry.py` |

## Phase 7 — assurance (in progress)

| Item | State |
|---|---|
| E61 — coverage gate at 65% | done |
| E62 — property-based parser tests | done, 11 properties |
| E65 — Dependabot + `pip-audit` job | done |
| E67 — lint gate | done (Phase 1) |
| E63 — fuzz corpus + nightly atheris harness | done (found a bug) |
| E64 — golden-file report tests | done |
| E66 — threat model (found and fixed a decompression bomb) | done |
| E68 — help text for all 89 undocumented arguments | done |
| CI jobs | **5** (lint, test-pure ×4, gui-check, dependency-audit, windows) |

## Phase 5 — release hardening (in progress)

| Item | State |
|---|---|
| E45 — reproducible zip, verified in CI | done, `--verify-reproducible` |
| E47 — `MANIFEST.json` with size + SHA-256 | done, 7 tests |
| E48 — signature verification + release gate | done |
| E38 — journal + `undo` | done |
| E44 — x64/x86 stubs, ARM64 explained | done |
| E46 — installer completeness (ARP, per-machine) | done |

## Phase 4 — diagnostics depth (in progress)

| Item | State |
|---|---|
| E36 — `activeCodePage` + `gdiScaling` manifest settings | done, 6 tests |
| E37 — line-ending/section-preserving INI editing | done, 9 tests |
| E40 — `shim-ini` validator | done |
| E42 — one-line probable cause | done |
| E43 — runtime table currency + `--offline` | done |
| E41 — recipe schema versioning | enforced; `--migrate` deferred to schema 2 |
| E38 — transaction journal + undo · E39 shim hooks · E40–E43 | pending |

## Phase 6 — documentation tooling (in progress)

| Item | State |
|---|---|
| E50 — generated `docs/CLI.md` + staleness test + CI gate | done |
| E51 — installation, user guide, troubleshooting, FAQ, privacy | done |
| E52 — architecture diagram · E53 — ADRs | pending |

## Phase 3.1 — UI foundations (partial)

| Item | State |
|---|---|
| E26 — system DPI awareness + scaled fonts/window | done, verified by `gui-check` |
| E26b — per-monitor-v2 + `WM_DPICHANGED` | deferred: needs a real display |
| E27 — `theme.rs` token module | not started (would split the theme across two sources) |
| E28+ — sidebar, results table, palette | need visual iteration |

## Phase 2.3 — mutation safety + GUI hygiene (done)

| Item | State |
|---|---|
| E23 — `--apply` gate on `patch-pe` and `is6-extract` | done |
| E23 — `is6-extract --dry-run` (was missing entirely) | done |
| E24 — `/p` exposure warning + `password_env` | done |
| E25 — `Drop for Win10Theme` + `cached_theme` | done, verified by new `gui-check` CI job |
| CI jobs | **5** (lint, test-pure ×4, gui-check, windows) |
| Linux suite | **113 passed, 17 skipped** |

## Phase 2.2 — reports worth sending (done)

| Item | State |
|---|---|
| E19 — SARIF rules, helpUri, tags, ruleIndex, fingerprints | done |
| E19 — unreadable files emitted as `GENTOOL008` | done |
| E20 — `--baseline` suppression | done |
| E21 — `scan-diff` subcommand | done (30 commands now) |
| E22 — self-contained HTML report | done, `scan --format html` |
| Command count updated everywhere | README, card, landing, audit, CLI.md |
| Linux suite | **102 passed, 17 skipped** |

## Phase 2.1 — performance (done)

| Item | State |
|---|---|
| E13 — fast PE checksum | done, 13x measured (20 MB: 8.4 s → 645 ms) |
| E14 — parse each PE once | done in Batch 1.5 |
| E15 — follow `e_lfanew` | done, verified at 0x40/0x80/0x1000/0x2000 |
| New tests | `PeChecksumTests`, `HeaderDiscoveryTests` |
| Linux suite | **87 passed, 17 skipped** |

## Batch 1.5 — honest diagnostics (done)

| Item | State |
|---|---|
| E9 — `unparsed` reporting + single parse | done |
| E10 — IS6 header bounds checks | done |
| E17 — `--strict` and the exit-code contract | done, 0 / 1 / 2 |
| E18 — published report schema + `schema_version` | done, `schemas/scan_report.json` |
| Phase 1 | **complete — every P0 item closed** |
| Linux suite | **77 passed, 18 skipped** |

## Batch 1.4 — packaging robustness (done)

| Item | State |
|---|---|
| E5 — config validation + `ConfigError` | done, `src/gentool/config.py`, CLI exits 2 |
| E6 — compiler discovery chain | done, `find_csc()`, incl. SDK `csc.dll` |
| E7 — compiler diagnostics surfaced | done, last 20 lines in the error |
| E16 — stale span cleanup | done, `_clean_volumes()` |
| New tests | `PackagingConfigTests`, `CompilerDiscoveryTests`, `StaleVolumeTests` |
| Linux suite | **69 passed, 17 skipped** |

## Batch 1.3 — INI correctness (done)

| Item | State |
|---|---|
| E4 — allow-list coordinate keys | done, `src/gentool/ini_keys.py` |
| E4 — `--key NAME=x|y` extension | done |
| B2 — blank-line stripping off by default | done |
| New tests | `IniKeyAllowListTests` (portable) |
| Linux suite | **57 passed, 16 skipped** |

## Batch 1.2 — atomic, verified patching (done)

| Item | State |
|---|---|
| E2 — two-phase `apply_patch_spec` | done, validate-all then write-all |
| E3 — mandatory SHA-256 locks | done, both hashes required and enforced |
| E8 — `fsutil.atomic_write` everywhere | done, 10 modules routed |
| New tests | `AtomicPatchTests`, `AtomicWriteTests` (portable) |
| Linux suite | **50 passed, 16 skipped** |

## Batch 1.1 — cross-platform import (done)

| Item | State |
|---|---|
| E1 — lazy Windows bindings | done, `src/gentool/_win32.py` |
| E11 — cross-platform test split | done, `tests/test_pure.py`, 16 skips on non-Windows |
| E12 — CI lint + test-pure jobs | done, 3 jobs total |
| Linux suite | 39 → 50 → 57 → 69 → 78 → 87 → 102 → 113 → **199 passed, 17 skipped** (E38) |
| `ruff check src tools tests` | clean |
| New findings while fixing | C14 (POSIX path semantics), C15 (GUID width) |

## Verification of this batch

| Check | Result |
|---|---|
| `compileall src/ tools/` | clean |
| All relative Markdown links | resolve |
| `docs/index.html` + `404.html` | well-formed, zero external asset requests, all in-page anchors resolve |
| `docs/CLI.md` | 32 commands generated from the argparse tree |
| Licence consistency | `LICENSE`, `pyproject.toml`, README badge, landing page, footer |
| `tools/check_repo.py` | passes — the CLI-claim check needs the Windows ctypes surface, so it was run with a shim (see note) |
| First Windows CI run | **35 tests, 2 failures** — found two test defects (C12, C13) that had been invisible while the repository was empty. |
| Final Windows CI run | **35 tests, OK** — green on `main`. |
| GitHub Pages | **live at https://drsamonline.github.io/GENTOOL/**. GitHub publishes it as *legacy, from `main` /` root*, so the site index is the repository-root `index.html`. That file is a **mirror of `docs/index.html`**, generated by `tools/sync_landing.py`; `tools/check_repo.py` and the CI lint job fail when they drift. `docs/index.html` remains the only file to edit. |

> Note: `check_repo.py`'s `check_documented_cli_claims()` spawns
> `python src/gentool_cli.py <cmd> --help` in a child process, which cannot
> import on Linux because of defect 1. It was verified here by supplying a
> `sitecustomize.py` that stubs the Win32 ctypes surface, proving all 29
> documented subcommands exist and parse. **Once Batch 1.1 lands, this
> workaround is deleted** and the check runs natively everywhere.

## Known gaps carried forward

- `signtool` discovery and timestamping are still only covered by a fake signer.
- 85 of 106 CLI arguments have no `help=` text (E68).
- 692 ruff findings, no lint gate (E67).
- CI is Windows-only, so defect 1 was invisible to it (E12).
- No screenshots of the running GUI exist yet (E35).

## Working directory

`GENTOOL/` — branch `main`.
