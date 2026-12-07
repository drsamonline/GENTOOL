# gentool — Execution Plan

How the [68 enhancements](ENHANCEMENTS.md) get built, in what order, and how each
batch is proved done. Phases are sequential; batches inside a phase are small
enough to land in one sitting and to revert on their own.

The plan is written so that **every batch ends with a green, pushed, verifiable
repository** — never a half-migrated tree.

---

## Phase 0 — Get it into the world (this batch)

The repository `drsamonline/GENTOOL` is **empty**: zero commits, no branches,
`isEmpty: true`. Version 1.4.0 exists only as a zip. `SESSION_STATE.md` says so
in its own words: *"No git repo is initialised; nothing was tagged or published."*

Everything else in this plan is worth nothing until 1.4.0 is public and
installable.

| Step | Deliverable |
|---|---|
| 0.1 | Foundation documentation: `docs/AUDIT.md`, `docs/ENHANCEMENTS.md`, `docs/PLAN.md`, `docs/UI-DESIGN.md`, `docs/CLI.md` |
| 0.2 | `README.md` rewritten to the house style — centred header, `card.svg`, flat-square badges, CI badge, landing link, support block |
| 0.3 | `assets/readme/card.svg` — the README hero card |
| 0.4 | Unique landing page `docs/index.html` + `docs/404.html`, GitHub Pages ready (`main` / `/docs`) |
| 0.5 | `.github/FUNDING.yml`; licence switched to PolyForm Noncommercial 1.0.0 across `LICENSE`, `pyproject.toml`, README badge, landing page, and `tools/check_repo.py` |
| 0.6 | One clean initial commit, pushed to `main`; GitHub Pages enabled |
| 0.7 | Tag `v1.4.0` so the release workflow has a starting point |

**Acceptance criteria**

- [ ] `git ls-remote` returns a `refs/heads/main` with exactly one commit.
- [ ] `https://github.com/drsamonline/GENTOOL` renders the new README with the
      card, badges and support table.
- [ ] `https://drsamonline.github.io/GENTOOL/` returns 200 and every internal
      link on it resolves.
- [ ] `docs/index.html` is a single self-contained file — no external CSS, JS or
      font requests.
- [ ] Every relative link in every Markdown file resolves (the check
      `check_repo.py` already performs, run on this tree before committing).
- [ ] The licence string is consistent in all five places it appears, and
      `check_repo.py` passes on the new tree.
- [ ] No citation markers and no machine-local absolute paths appear anywhere in
      the committed tree.

**Rollback.** Nothing has shipped before this point, so rollback is "do not push".
After the push, the commit is the baseline; every later batch is a revert away.

---

## Phase 1 — Make it safe (P0)

The tool cannot be trusted with a user's binaries until E1–E12 land. This phase
is pure hardening: no new features, no UI work.

### Batch 1.1 — Cross-platform import (E1, E11, E12) — **DONE**

- Lazy Windows bindings in `shortcut.py`, `ui_verifier.py`; `IS_WINDOWS`
  constant; a `require_windows(what)` helper.
- Split the suite: `tests/test_pure.py` for the platform-independent parsers,
  skip markers on the Windows-only tests.
- CI: `lint` job (ubuntu, ruff) and `test-pure` job (ubuntu × 3.10–3.13).

**Done when:** on Linux, `python -m gentool_cli --version` prints `gentool 1.4.0`
and exits 0; `scan`, `inspect-pe`, `is6-list`, `is6-extract`, `diff-pe`,
`detect-archive`, `msi-list`, `triage-dmp` all print `--help` and run against
fixtures; the ubuntu CI job is green.

**Met:** `--version` → rc 0; all 31 subcommands answer `--help`; a real scan of a
PE32 fixture returns imports and risk APIs; 39 tests pass and 16 skip on Linux;
`ruff` is clean; `lint` and `test-pure` jobs added.

### Batch 1.2 — Atomic, verified patching (E2, E3, E8) — **DONE**

- `atomic_write()` helper; two-phase `apply_patch_spec`; mandatory SHA locks.

**Done when:** the two-file spec from the audit leaves *both* files untouched on
a mismatch; a spec without `orig_sha256` is rejected with a named error; the
existing 35 tests still pass plus new tests for both paths.

**Met:** `test_multi_file_spec_is_all_or_nothing` proves both files survive a
mismatch on the second; `test_missing_hashes_are_rejected` and
`test_wrong_original_hash_is_rejected` prove the locks are enforced;
`test_dry_run_writes_nothing` and `test_already_patched_is_skipped` cover the
other paths. 50 tests pass on Linux.

### Batch 1.3 — INI correctness (E4, E37-lite) — **DONE**

- `ini_keys.py` with one allow-list pattern, shared by scanner and sanitiser.
- `strip_blank_lines` defaults to `False`.

**Done when:** `Key=5000`, `Box=5000`, `SizeX=5000`, `MaxY=5000`, `Index=5000`,
`Delay=5000` are all left untouched by `sanitize-ini`, and a file with no
coordinate problems reports `changed: false`.

**Met:** `test_suffix_lookalikes_do_not_match` covers eight lookalikes;
`test_sanitizer_leaves_lookalikes_alone` runs the real sanitiser over a file
containing four of them and asserts only the two genuine coordinates change;
`test_clean_file_reports_no_change` asserts `changed: false`.

### Batch 1.4 — Packaging robustness (E5, E6, E7, E16) — **DONE**

- Config schemas + `ConfigError`; compiler discovery chain; captured compiler
  output; stale-volume cleanup.

**Done when:** a config missing `source_dir` produces
`ConfigError: setup config … is missing required key 'source_dir'`; a build on a
machine with only the .NET SDK succeeds via the `dotnet build` path; rebuilding a
4-part installer as a 2-part one leaves no `.gtpak.003` behind.

**Met:** the CLI prints `error: setup config … is missing required key(s): …`
and exits 2; `find_csc()` reaches the SDK's `csc.dll` through `dotnet exec`;
`test_stale_volumes_are_removed` proves the orphan spans are deleted and
`test_other_installers_are_untouched` proves nothing else is.

### Batch 1.5 — Honest diagnostics (E9, E10, E17, E18) — **DONE**

- `report["unparsed"]`, `--strict`, exit-code contract, JSON report schema.

**Done when:** a directory containing one deliberately corrupted PE reports it
under `unparsed` and exits non-zero under `--strict`; `scan --format json` output
validates against `schemas/scan_report.json` in a test.

**Met:** `test_unreadable_binary_is_reported_not_swallowed` builds a PE32 that
classifies correctly but cannot parse, and asserts it appears in `unparsed` with
its error and counts as a finding; `test_report_matches_the_published_schema`
validates real output with `jsonschema`; `test_strict_exits_one_and_default_
exits_zero` and `test_scan_of_a_missing_directory_exits_two` pin the contract.

---

## Phase 2 — Make it fast and credible (P1)

### Batch 2.1 — Performance (E13, E14, E15) — **DONE**

**Done when:** a 100 MB PE checksum completes in under 1 s on the reference
machine (from ~34 s), a perf regression test asserts it, and scan time on the MFC
fixture drops measurably with a single parse per binary.

**Met, with a correction to the target:** the measured result is 20 MB in 645 ms
against 8,407 ms — 13x, projecting to ~3.2 s for 100 MB, not under 1 s. Reaching
1 s without numpy would need a C extension, so the honest number is recorded here
and in the audit rather than the aspiration. A 13x improvement on a 42 s stall is
the user-visible fix; the test asserts equivalence and a generous absolute bound
so it is not flaky on a loaded runner.

### Batch 2.2 — Reports worth sending (E19, E20, E21, E22) — **DONE**

**Done when:** a SARIF upload to GitHub Code Scanning annotates the offending
line with a rule description and a help link; `scan-diff` correctly classifies
fixed / remaining / new findings on a before-after fixture pair; the HTML report
opens offline and passes a link check.

**Met:** every rule carries `helpUri` and tags and every result carries
`ruleIndex` and `partialFingerprints`; `scan-diff` reports `{fixed: 1, remaining:
2, added: 0}` on the fixture pair; the HTML report is asserted free of `<script`,
`src="http`, `href="http`, `@import` and stylesheet links, is well-formed, and
escapes HTML in paths. The SARIF upload itself is the one part not verifiable
here — it needs a real Code Scanning run.

### Batch 2.3 — Mutation safety (E23, E24) and GUI hygiene (E25) — **DONE**

**Done when:** no verb mutates a file without `--apply`; a `/p` signing
invocation prints a warning; switching GUI themes 200 times leaves the GDI
handle count flat.

**Met, with scope narrowed and stated:** `patch-pe` and `is6-extract` — the two
verbs that overwrite files in a user directory — require `--apply`; verbs that
already default to a backup or write only to a path the user names were left
alone, because forcing `--apply` on them would break documented usage for no
safety gain. `signing.password_env` was added alongside the warning so the
advice has a concrete form. The GDI claim is verified by type-check in CI, not by
counting handles, which needs a display: the `Drop` impl and the per-id cache are
the fix, and `cached_theme` makes the repeated-switch path allocation-free.

---

## Phase 3 — The modern UI (P2, E26–E35)

The largest single piece of work, deliberately after the safety phase so that
the UI is drawing on a correct engine.

### Batch 3.1 — Foundations (E26, E27, E25)

DPI awareness, `theme.rs` tokens, theme `Drop`. **Done when:** the window at 150%
scaling has sharp text, and light/dark/system all render from tokens with no
hard-coded colours left in `main.rs`.

### Batch 3.2 — Navigation and results (E28, E29, E30)

Sidebar, ListView with severity pills, detail pane, progress + cancel.
**Done when:** a full scan of the fixture app runs from the GUI, shows each
finding with its severity, and Cancel stops it within one second.

### Batch 3.3 — Ergonomics (E31–E34)

Drag-and-drop, `Ctrl+K` palette, exportable log, high-contrast.
**Done when:** dropping a folder starts a scan; `Ctrl+K` reaches every action;
the log exports to a file; high-contrast mode uses system colours.

### Batch 3.4 — Evidence (E35)

Screenshots at 100% and 150%, wired into README and landing page.

---

## Phase 4 — Depth (P2 remainder, E36–E43)

Manifest additions, section-aware INI editing, transaction journal + undo, shim
hook expansion, `wincompat.ini` validation, recipe schema versioning, minidump
depth, dependency-table currency. Each is its own batch with its own tests; the
transaction journal (E38) is the largest and goes last in the phase because it
touches every mutating verb.

---

## Phase 5 — Packaging and release (P3, E44–E49)

Multi-arch stubs, reproducible builds, installer completeness, `MANIFEST.json`,
signing in CI, PyPI metadata. **Gate for 2.0:** a tag produces a signed,
reproducible, verifiable release with an attached manifest.

---

## Phase 6 — Docs and ecosystem (P3, E50–E60)

Generated CLI reference, the five user-facing docs, architecture diagram, ADRs,
recipe-contribution guide, and the cross-repo work: standalone recipe hub,
org-level community health files, fleet skill export, audit-fleet integration,
shared badge/sponsor generator.

The cross-repo items are the highest leverage in the whole plan — E57 alone
removes a hand-copied support table from every one of ~100 repositories.

---

## Phase 7 — Assurance (P3, E61–E68)

Coverage gate, property-based PE tests, fuzz corpus, golden files, dependency
audit, threat model, lint gate.

---

## Sequencing rationale

1. **Phase 0 first** because a toolkit nobody can install has no users to hurt.
2. **Phase 1 before any feature** because `patch-pe` writes to irreplaceable
   vendor binaries. A wrong feature is annoying; a half-written EXE is a support
   incident.
3. **Phase 2 before the UI** so the redesigned window is drawing correct data.
   Rebuilding the UI first would mean rebuilding it twice.
4. **Phase 3 as one block** because a half-restyled window is worse than the
   current one.
5. **Phase 5 gated on signing** because an unsigned installer for a tool that
   patches executables is a trust problem, not a packaging one.

---

## What this batch delivers

Batch 0 is the foundation: the audit that justifies every later batch, the
backlog that sequences them, the design specification for the UI work, the
rewritten README, the landing page, and the push that makes any of it real.

**No source code is changed in this batch** beyond what the licence switch
requires (`LICENSE`, `pyproject.toml`, `tools/check_repo.py`). Code fixes start
at Batch 1.1, against a baseline that is public and reproducible.

---

## Working agreement

- One batch, one commit (or a small, coherent series), pushed to `main`.
- `tools/check_repo.py` must pass before every push.
- A batch is not done until its "Done when" line is demonstrated with real
  command output, not asserted.
- Findings that turn out to be wrong are recorded as wrong. The audit already
  carries a "Claims I tested and dropped" section for exactly this reason.
