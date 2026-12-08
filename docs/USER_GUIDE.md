# User guide

The four stages of the workflow, in the order you actually use them. Every
command below is real; `--help` on any of them shows the full option list, and
[docs/CLI.md](CLI.md) has the generated reference.

The one rule that matters throughout: **nothing is written without you asking
for it.** Every mutating command plans first, and the two that overwrite files in
place — `patch-pe` and `is6-extract` — refuse to write without `--apply`.

---

## Stage 1 — Diagnose

Start by finding out what is wrong. Point `scan` at the application folder.

```powershell
python -m gentool_cli scan C:\LegacyApp
```

It classifies every binary by header, parses PE32/PE32+ imports and risk APIs,
walks `RT_DIALOG` templates for off-screen or disabled dialogs, and reads INI
files for sentinel coordinates. The text report is a summary; the other formats
carry the detail:

| Format | Use it for |
|---|---|
| `--format json` | Feeding another tool, or `scan-diff` |
| `--format sarif` | GitHub Code Scanning annotations |
| `--format md` | A compatibility report you paste into a ticket |
| `--format html` | One self-contained file you can email or open offline |

```powershell
python -m gentool_cli scan C:\LegacyApp --format html > report.html
```

### Reading the result honestly

The report has a **"Files that could not be read"** count. If it is not zero,
those files were *not* analysed, and a low finding count does not cover them.
`--strict` makes the exit code reflect that.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran. With `--strict`, nothing found |
| `1` | With `--strict`: something was found, or a file could not be read |
| `2` | Usage error, missing path, unreadable config |

Without `--strict`, a scan exits `0` even when it finds problems, so existing
scripts keep working. Use `--strict` in CI.

### Looking at one binary

```powershell
python -m gentool_cli inspect-pe C:\LegacyApp\app.exe --json
```

Shows architecture, ASLR/NX flags, the import list, which risk APIs are imported,
and every dialog template with its coordinates and style.

---

## Stage 2 — Decide

Two ways to decide what to change.

### Match a known recipe

A recipe is metadata, not code: a SHA-256 of a specific build plus the INI keys
and patch regions known to fix it.

```powershell
python -m gentool_cli list-recipes profiles          # what is available
python -m gentool_cli match-recipe C:\LegacyApp\app.exe --hub profiles
```

`match-recipe` compares the binary's SHA-256 against every recipe, so it only
matches the exact build the recipe was written for.

### Generate a patch spec from a working build

If you have a version that works, diff it against the broken one:

```powershell
python -m gentool_cli diff-pe C:\Builds\old.dll C:\Builds\new.dll --out patch_spec.json --name app.dll
```

The spec records the byte regions that differ, **both** SHA-256 locks, and any
relocation entries that must be cleared so ASLR cannot undo the patch.

---

## Stage 3 — Remediate

Four kinds of fix, smallest first.

### Fix the INI (no binary touched)

```powershell
python -m gentool_cli sanitize-ini C:\LegacyApp\app.ini --dry-run
python -m gentool_cli sanitize-ini C:\LegacyApp\app.ini
```

Only known coordinate keys are rewritten — `Left`, `Top`, `WindowLeft`, `PosX`,
`MainY`, `Hor`, `Vert` and similar. A key like `Delay=5000` or `Key=7000` is left
alone. Comments, key order, spacing and line endings are preserved, and a file
with nothing to fix is not written at all.

Scope the fix to a section when the same key means different things in different
blocks:

```powershell
python -m gentool_cli sanitize-ini app.ini --section Window
```

Add your own keys with `--key`:

```powershell
python -m gentool_cli sanitize-ini app.ini --key PanoramaX=x --key PanoramaY=y
```

A backup is written beside the file as `app.ini.bak_<timestamp>`.

### Write a manifest (no binary touched)

The single highest-value fix for version and DPI problems.

```powershell
python -m gentool_cli synthesize-manifest C:\LegacyApp\app.exe
python -m gentool_cli synthesize-manifest C:\LegacyApp\app.exe --spoof-win7 --force
```

This writes `app.exe.manifest` next to the executable. Windows reads it before
the app starts, so `GetVersionEx` and DPI behaviour change without touching the
EXE. `--spoof-win7` advertises only Windows 7 (6.1.7601) for apps that refuse to
run on anything newer.

Two further settings, both opt-in because each changes process-wide behaviour:

| Flag | Writes | Use when |
|---|---|---|
| `--active-code-page` | `activeCodePage=UTF-8` | Text is mojibake on a non-Western system. May break an app that assumes the old ANSI page |
| `--gdi-scaling` | `gdiScaling=true` | The app is blurry and cannot be made DPI-aware. Windows 10 1607+ |

`--dpi per-monitor` (the default) writes both `dpiAware=true/pm` and
`dpiAwareness=PerMonitorV2`, which is the correct pair for a Windows 10 app.

For legacy ActiveX servers that need `regsvr32` and admin rights:

```powershell
python -m gentool_cli sxs-manifest C:\LegacyApp\app.exe C:\LegacyApp\widget.ocx
```

### Patch the binary

```powershell
python -m gentool_cli patch-pe C:\LegacyApp --spec patch_spec.json --dry-run
python -m gentool_cli patch-pe C:\LegacyApp --spec patch_spec.json --apply
```

Without `--apply` it validates, prints the plan and exits `1`. With `--apply` it
works in two phases: validate every file and region, then write. If anything
fails, nothing is written. Backups go to `_gentool_backup_<timestamp>`.

To undo:

```powershell
python -m gentool_cli patch-pe C:\LegacyApp --restore
python -m gentool_cli undo --last 1          # or --all, or --dry-run first
```

`undo` reads the journal every change is recorded in, so you do not need to know
which backup directory belongs to which run. It refuses to restore a file that has
changed since, rather than discarding the later edit.

### Shim it at load time

When you cannot or will not patch the binary, hook it instead.

```powershell
python -m gentool_cli build-shim --out bin\wincompat32.dll
bin\WinCompatLaunch32.exe --dll bin\wincompat32.dll C:\LegacyApp\app.exe
```

The shim blocks `EnableWindow(hwnd, FALSE)` on a visible top-level window, which
is the call that deadlocks legacy modal dialogs under DWM.

To make it permanent, create a shortcut that always launches through the shim:

```powershell
python -m gentool_cli create-shim-shortcut C:\LegacyApp\app.exe --out "$env:USERPROFILE\Desktop\LegacyApp.lnk"
```

---

## Stage 4 — Repackage

If the installer itself is the problem, unpack it and build a new one.

```powershell
python -m gentool_cli is6-list D:\Setup\Disk1
python -m gentool_cli is6-extract D:\Setup\Disk1 --out C:\Extracted --apply
```

Every extracted file is verified against the MD5 recorded in the cabinet header,
so a corrupt extraction fails loudly instead of producing a broken install.

Then build a new installer from a config:

```powershell
python -m gentool_cli build-installer --config examples\sample_setup_config.json --out dist\App_Setup.exe
python -m gentool_cli build-patcher --config examples\sample_patch_config.json --out dist\App_Patch.exe
```

Both compile an **x64** stub, so payloads over 2 GB do not hit the WoW64 loader
stall that a 32-bit self-extractor does. See
[PACKAGING_GUIDE.md](PACKAGING_GUIDE.md).

---

## Doing the whole thing at once

A profile chains scan, INI clamp, patch and shortcut:

```powershell
python -m gentool_cli apply-profile examples\sample_profile.json C:\LegacyApp --dry-run
python -m gentool_cli apply-profile examples\sample_profile.json C:\LegacyApp
```

A recipe does the same from a shared, metadata-only definition:

```powershell
python -m gentool_cli apply-recipe profiles\my-app.json C:\LegacyApp --dry-run
```

---

## Checking your work

The question the tool exists to answer: did the fix actually fix anything?

```powershell
python -m gentool_cli scan C:\LegacyApp --format json > before.json
# ... apply a remediation ...
python -m gentool_cli scan C:\LegacyApp --format json > after.json
python -m gentool_cli scan-diff before.json after.json
```

The result classifies every finding as `fixed`, `remaining` or `added`.

To adopt gentool on a legacy app without drowning in pre-existing findings, save
a baseline once and suppress it thereafter:

```powershell
python -m gentool_cli scan C:\LegacyApp --format sarif > baseline.sarif
python -m gentool_cli scan C:\LegacyApp --format sarif --baseline baseline.sarif
```

Findings already in the baseline are marked `unchanged`, so a pull request
reports only what it introduced.

---

## Where your files go

| Command | What it writes | How to undo |
|---|---|---|
| `sanitize-ini` | the INI, plus `app.ini.bak_<ts>` | copy the backup back |
| `patch-pe` | the binary, plus `_gentool_backup_<ts>/` and a journal entry | `patch-pe --restore` or `undo` |
| `is6-extract` | extracted files, plus `_is6_backup_<ts>/` if overwriting | copy the backup back |
| `synthesize-manifest` | `app.exe.manifest` | delete the file |
| `sxs-manifest` | `app.exe.manifest` | delete the file |
| `create-shim-shortcut` | the `.lnk` | delete the file |
| `build-installer` / `build-patcher` | the `.exe` you named | delete the file |
| `build-shim` | the `.dll` you named | delete the file |

Nothing is written outside the folder you point at, and nothing is written
outside the path you name.
