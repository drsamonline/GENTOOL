
> **Not part of the Windows-care consolidation, 2026-12-19.** The fleet's Windows *care* is one
> engine, [`trestle`](https://github.com/drsamonline/trestle), and the overlap was mapped command
> by command in
> [`trestle/docs/WINDOWS-ENGINE.md`](https://github.com/drsamonline/trestle/blob/main/docs/WINDOWS-ENGINE.md).
> **GENTOOL overlaps it on nothing**: this tool applies profiles and recipes to an application
> directory and patches binaries, which is not Windows care. Folding it in would put an installer
> patcher inside a system tweaker. It stays separate on purpose.

<div align="center">

# gentool

<!-- visual:start -->
<p align="center">
  <img src="assets/readme/card.svg" alt="GENTOOL: Diagnose, shim, patch and repackage legacy Win32 software - without a debugger, a VM, or a support ticket." width="100%">
</p>
<!-- visual:end -->

### Diagnose, shim, patch and repackage legacy Win32 software — without a debugger, a VM, or a support ticket.

<!-- badges:start -->
![version](https://img.shields.io/badge/version-1.4.0-4C8DFF?style=flat-square)
![commands](https://img.shields.io/badge/commands-32-3FB950?style=flat-square)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4?style=flat-square)
![python](https://img.shields.io/badge/python-3.10%2B-F7C948?style=flat-square)
![licence](https://img.shields.io/badge/licence-PolyForm%20Noncommercial%201.0.0-BB8AF7?style=flat-square)
<!-- badges:end -->

[![CI](https://github.com/drsamonline/GENTOOL/actions/workflows/ci.yml/badge.svg)](https://github.com/drsamonline/GENTOOL/actions/workflows/ci.yml)

**🌐 [Landing page](https://drsamonline.github.io/GENTOOL/)** · **🖼️ [What it looks like](#what-it-looks-like)** · **📚 [CLI reference](docs/CLI.md)** · **🔍 [Audit](docs/AUDIT.md)** · **🗺️ [Plan](docs/PLAN.md)**

</div>

---

## Platform

**gentool is a Windows toolkit.** Every artifact it produces is a Windows
artifact, and releases are Windows x64 only.

That said, the engine is pure Python byte manipulation, so 27 of the 32 commands
need no Windows API and run on Linux, macOS and in containers — enough to scan an
application folder, produce a report, unpack an installer and build a patch spec
on a build server.

| | |
|---|---|
| Runs anywhere (27) | `scan`, `scan-diff`, `inspect-pe`, `patch-pe`, `sanitize-ini`, `is6-list`, `is6-extract`, `diff-pe`, `triage-dmp`, `build-shim`, `shim-ini`, … |
| Requires Windows (5) | `verify-ui`, `trace-ui`, `create-shim-shortcut`, `build-installer`, `build-patcher` |
| Desktop GUI | Windows only, native Win32 |

Off Windows the five exit **3** with a message naming what does work — verified on Linux
against a real 5.5 MB PE, not assumed. The surprising one: `build-shim` **builds a working
32-bit DLL on Linux**, so a CI runner can produce the shim a Windows machine deploys.
Full matrix, measured command by command: **[docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md)**.

## How it fits together

<img src="docs/assets/architecture.svg" alt="Four stages — diagnose, decide, remediate, repackage — with the module for each, plus the cross-cutting modules every stage depends on." width="100%">

## What this is

Legacy Windows 7 and XP 32-bit applications break on Windows 10 and 11 in
repeatable ways. The window freezes after you open a dialog. The app reopens
100,000 pixels off-screen. The installer refuses to run. `gentool` is a
diagnostic and remediation toolkit for exactly those failures: it tells you which
binary or INI file is going to break, then gives you the smallest change that
fixes it.

It does the work with no third-party runtime beyond `pefile` — the PE parser,
InstallShield cabinet reader, DIALOG template walker and x86 shim builder are all
hand-written. That is deliberate: this tool runs on the locked-down, offline
machine where the broken software lives.

## The problems it solves

| Symptom you see | Actual cause | What `gentool` does |
|---|---|---|
| Window freezes, clicks beep, after opening a dialog | Top-level `EnableWindow(hwnd, FALSE)` deadlocks under DWM | `wincompat32.dll` IAT hook blocks disabling a visible top-level window |
| Popup or main window opens off-screen at `64000` or `-32000` | Legacy coordinate persistence and multi-monitor sentinel bugs | `sanitize-ini` clamps known coordinate keys back to `(40, 80)` |
| Setup will not run at all | InstallShield 6 `ISc(` cabinet set, 16-bit loader | `is6-extract` unpacks and MD5-verifies every file |
| App reports the wrong Windows version | `GetVersionEx` lying since Windows 8.1 | `synthesize-manifest` writes an external manifest, or `--spoof-win7` |
| Blurry UI at 125% scaling | No DPI awareness in a pre-Vista manifest | Manifest with per-monitor DPI, or a shim |
| App dies silently, no error | No crash handler, no dump | `triage-dmp` reads a minidump and names the faulting module |
| Installer is 3 GB and WoW64 hangs | 32-bit self-extractor on a large payload | `build-installer` compiles an x64 stub, splits spans at 1 GiB |

## Quick start

```powershell
pip install -e ".[dev]"

# What is wrong with this application folder?
python src\gentool_cli.py scan C:\LegacyApp

# Show it as GitHub Code Scanning annotations
python src\gentool_cli.py scan C:\LegacyApp --format sarif > gentool.sarif

# Fix the off-screen coordinates, after previewing the change
python src\gentool_cli.py sanitize-ini C:\LegacyApp\app.ini --dry-run
python src\gentool_cli.py sanitize-ini C:\LegacyApp\app.ini

# Launch the app under the runtime shim
bin\WinCompatLaunch32.exe --dll bin\wincompat32.dll C:\LegacyApp\app.exe
```

The native helpers (`wincompat32.dll`, `WinCompatLaunch32.exe`, the two x64
packager stubs, and the GUI) are built by `tools\build_all.ps1`. They are **not**
committed — `bin/*.exe` and `bin/*.dll` are gitignored — so build them once, or
take them from a [release](https://github.com/drsamonline/GENTOOL/releases).

## What it looks like

The desktop studio, restyled: a task per page, results as a table with severity,
and every action showing the CLI command it runs. The full specification is in
[docs/UI-DESIGN.md](docs/UI-DESIGN.md).

![gentool GUI](docs/assets/ui-mockup.svg)

## The 32 commands

| Group | Commands |
|---|---|
| **Diagnose** | `scan` · `scan-diff` · `inspect-pe` · `audit-deps` · `verify-ui` · `trace-ui` · `triage-dmp` |
| **Remediate** | `sanitize-ini` · `patch-pe` · `patch-dialog` · `inject-cave` · `find-caves` · `synthesize-manifest` · `sxs-manifest` · `create-shim-shortcut` · `apply-recipe` · `apply-profile` |
| **Unpack** | `is6-list` · `is6-extract` · `is5-list` · `detect-archive` · `extract-sfx` · `msi-list` |
| **Build** | `build-shim` · `build-installer` · `build-patcher` |
| **Recipes** | `list-recipes` · `match-recipe` · `diff-pe` · `shim-log` |
| **Shim config** | `shim-ini` |

Every command, argument and default is in **[docs/CLI.md](docs/CLI.md)**.

## How it fits together

```text
   legacy app folder
          │
          ├─ scan ──────────────► findings (text · JSON · SARIF · Markdown)
          │                          │
          │                          ├─ sanitize-ini      fix coordinates, paths
          │                          ├─ synthesize-manifest  DPI, OS, version
          │                          ├─ patch-pe          byte-level, SHA-locked
          │                          └─ build-shim + shortcut  runtime IAT hook
          │
          └─ is6-extract ───────► files ──► build-installer ──► Setup.exe
```

- **`scanner.py`** walks a directory, classifies every binary by header, parses
  PE32/PE32+ imports, risk APIs and RT_DIALOG templates, and flags off-screen INI
  keys. No external tools.
- **`shim_builder.py`** emits a 32-bit DLL from hand-assembled x86 machine code:
  an IAT hook on `user32!EnableWindow` plus an optional JSONL telemetry block,
  off by default.
- **`pe_patcher.py`** applies a JSON spec of byte regions with SHA-256 locks,
  clears conflicting `.reloc` slots, and recomputes the PE checksum.
- **`packager.py`** compiles an x64 WinForms stub, signs it, then appends the
  payload — so the Authenticode signature survives the overlay.

## Documentation

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | The four stages and the module behind each |
| [Decisions](docs/adr/) | Six ADRs: dependencies, GUI, recipes, licence, releases, patching |
| [Adding a recipe](docs/RECIPE_GUIDE.md) | Fingerprint a build, write the fix, prove it applies |
| [Installation](docs/INSTALLATION.md) | Portable zip, source, building the native helpers |
| [User guide](docs/USER_GUIDE.md) | Diagnose → decide → remediate → repackage |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Every real error message, and what it means |
| [FAQ](docs/FAQ.md) | Is it a cracking tool, does it work on Linux, will it break my app |
| [Privacy](docs/PRIVACY.md) | No network code; the one optional local log |
| [Threat model](docs/THREAT_MODEL.md) | Assets, trust boundaries, threats and controls |
| [Platform support](docs/PLATFORM_SUPPORT.md) | What runs where, with the 25/5 split |
| [CLI reference](docs/CLI.md) | Every command, argument and default |
| [Architecture](docs/ARCHITECTURE.md) | Module map and data flow |
| [Runtime shim](docs/RUNTIME_SHIM.md) | What `wincompat32.dll` hooks, and why |
| [InstallShield 6](docs/INSTALLSHIELD_IS6.md) | The `ISc(` header format |
| [Packaging guide](docs/PACKAGING_GUIDE.md) | Building a standalone x64 Setup.exe |
| [Binary patching guide](docs/BINARY_PATCHING_GUIDE.md) | Writing a patch spec |
| [UI design](docs/UI-DESIGN.md) | The design system for the desktop studio |
| [Audit](docs/AUDIT.md) | What is wrong with 1.4.0, with reproductions |
| [Enhancements](docs/ENHANCEMENTS.md) | 68 prioritised improvements |
| [Plan](docs/PLAN.md) | Phases, batches and acceptance criteria |

## Status, honestly

Version 1.4.0 works on Windows and has 35 tests. It also has **3 blocking
defects** that the [audit](docs/AUDIT.md) documents with reproductions — the
most serious being that the CLI cannot start on any non-Windows platform, and
that `patch-pe` is not atomic. Both are scheduled for Batch 1.1 and 1.2 in the
[plan](docs/PLAN.md). This README does not claim otherwise.

<!-- support:start -->
## Support

| | |
|---|---|
| UPI (India) | `drsohilboi@ybl` — payee Dr Sohil Momin, open amount |
| GitHub Sponsors | [github.com/sponsors/drsamonline](https://github.com/sponsors/drsamonline) |
| Ko-fi | [ko-fi.com/matneo](https://ko-fi.com/matneo) |
| PayPal | [paypal.me/drsohilmomin](https://paypal.me/drsohilmomin?locale.x=en_GB&country.x=IN) |
| My books | [Amazon author store](https://www.amazon.com/stores/author/B08ZT331LY/allbooks) |
| More apps | [drsamonline.github.io](https://drsamonline.github.io/) |
| Email | [sohilmomin2000@gmail.com](mailto:sohilmomin2000@gmail.com) |
<!-- support:end -->

## Contributing

Issues and compatibility reports are the most useful contribution — the
[app compatibility report](.github/ISSUE_TEMPLATE/app_compatibility_report.md)
template asks for the four things needed to reproduce a legacy failure. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Tests

```
python3 -m pytest tests -q
207 passed, 18 skipped
```

**208 passed, 17 skipped with the `dev` extras installed** (`pip install -e ".[dev]"`), which is what the
CI test job installs: one more assertion runs when `capstone` is present, and `capstone` is one of the dev
extras.

The two optional dependencies the suite needs are `pefile` and `hypothesis`; without them pytest
stops at collection rather than reporting a count.

## Licence

[PolyForm Noncommercial 1.0.0](LICENSE) — free for personal, research,
educational and other noncommercial use. Commercial use needs a licence:
[sohilmomin2000@gmail.com](mailto:sohilmomin2000@gmail.com).

Built by [Dr Sohil Momin](https://drsamonline.github.io/). It processes
untrusted binaries by design, so parser robustness is the security posture —
see [SECURITY.md](SECURITY.md).
