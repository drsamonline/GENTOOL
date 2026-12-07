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
| Phases 1–4 (ROADMAP.md) | Delivered |
| Blocking defects | **2** — A1 fixed in Batch 1.1; A2 (atomic patching) and A3 (SHA guard) remain |
| Total audit findings | 34 |
| Enhancement backlog | 68 items — see [docs/ENHANCEMENTS.md](docs/ENHANCEMENTS.md) |
| Next batch | **1.2 — atomic, verified patching (E2, E3, E8)** |

## The blocking defects, in one line each

1. ~~**The CLI cannot start on any non-Windows platform.**~~ **Fixed in Batch 1.1.**
2. **`patch-pe` is not atomic.** A mismatch on the *n*-th file aborts with files
   1..*n*-1 already written and no rollback.
3. **The SHA-256 patch guard is dead code.** Without `orig_sha256` in the spec,
   the verification branch never runs.

## Batch 1.1 — cross-platform import (done)

| Item | State |
|---|---|
| E1 — lazy Windows bindings | done, `src/gentool/_win32.py` |
| E11 — cross-platform test split | done, `tests/test_pure.py`, 16 skips on non-Windows |
| E12 — CI lint + test-pure jobs | done, 3 jobs total |
| Linux suite | **39 passed, 16 skipped** |
| `ruff check src tools tests` | clean |
| New findings while fixing | C14 (POSIX path semantics), C15 (GUID width) |

## Verification of this batch

| Check | Result |
|---|---|
| `compileall src/ tools/` | clean |
| All relative Markdown links | resolve |
| `docs/index.html` + `404.html` | well-formed, zero external asset requests, all in-page anchors resolve |
| `docs/CLI.md` | 29 commands generated from the argparse tree |
| Licence consistency | `LICENSE`, `pyproject.toml`, README badge, landing page, footer |
| `tools/check_repo.py` | passes — the CLI-claim check needs the Windows ctypes surface, so it was run with a shim (see note) |
| First Windows CI run | **35 tests, 2 failures** — found two test defects (C12, C13) that had been invisible while the repository was empty. |
| Final Windows CI run | **35 tests, OK** — green on `main`. |
| GitHub Pages | **not yet enabled.** The Pages workflow fails at site creation with `Resource not accessible by integration`; the App token cannot create the Pages site. Enable once in Settings → Pages → Source: **GitHub Actions**, after which every push to `docs/` deploys. |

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
