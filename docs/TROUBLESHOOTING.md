# Troubleshooting

Real failure modes, what they mean, and what to do. Every message below is the
actual text the tool prints.

---

## "The CLI will not start"

### `AttributeError: module 'ctypes' has no attribute 'WinDLL'`

You are on version 1.4.0 or earlier and running off Windows. That was audit
finding A1, **fixed**: the package now imports everywhere, and the five
Windows-only commands fail with a clear message instead. Update to a build after
Batch 1.1, or install the portable Windows zip.

### `RuntimeError: loading user32.dll requires Windows`

Expected. You ran one of `verify-ui`, `trace-ui` or `create-shim-shortcut` on a
non-Windows host. The message lists the commands that do work there. See
[PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md).

---

## Scanning

### "Files that could not be read: 3"

Those files were **not** analysed. The scan result does not cover them, and a low
finding count is not a clean bill of health. The text report prints each file and
the exception. Run `inspect-pe` on one to see the detail:

```powershell
python -m gentool_cli inspect-pe C:\LegacyApp\broken.dll
```

Common causes: the file is locked by a running process, it is truncated, or it is
not a PE file at all despite the extension.

### A 16-bit binary is reported as `DOS_MZ` when it is really an old EXE

`DOS_MZ` means the file starts with `MZ` but no NE/LE/PE header was found at
`e_lfanew`. For a genuine DOS executable that is correct and the finding is
accurate: it cannot run on 64-bit Windows.

### The scan finds nothing but the app is clearly broken

A clean scan means no *known* risk pattern was detected, not that the app is fine.
The patterns covered are: 16-bit binaries, kernel drivers, read-only binaries,
`EnableWindow`-class imports, dialog templates with sentinel coordinates or no
`DS_SETFONT`, off-screen INI keys, and InstallShield 6 cabinet sets. A crash with
no visible window is outside that list — use `triage-dmp` on a crash dump.

---

## Patching

### `PatchSpecError: ... 'orig_sha256' is required and must be a 64-character SHA-256`

The spec was hand-written without the hash locks. Generate it instead:

```powershell
python -m gentool_cli diff-pe old.dll new.dll --out spec.json --name app.dll
```

### `PatchSpecError: app.dll: file is not the build this spec describes`

The file on disk does not match `orig_sha256`. Either it is a different build, or
it has already been modified by something else. This is the guard doing its job —
patching a different build would corrupt it.

### `PatchApplyError: applying this spec produced <hash>, but the spec promises <hash>`

The spec's regions do not actually produce the claimed result. Usually the
`clear_reloc_rvas` or `update_checksum` flags were edited by hand. Regenerate the
spec with `diff-pe`.

### `patch-pe` exits 1 and says "No bytes written"

That is the `--apply` gate. It validated, printed the plan and stopped. Add
`--apply` to write:

```powershell
python -m gentool_cli patch-pe C:\LegacyApp --spec spec.json --apply
```

### `PatchSpecError: ... path escapes the target directory`

A spec entry tried to write outside the folder you named, for example `../evil.dll`.
This is refused unconditionally.

---

## InstallShield cabinets

### `ValueError: data1.hdr is truncated or malformed: the file descriptor table needs bytes [0x100:0xd4770] but the file is 0x220 bytes`

The header is truncated or corrupt. Copy the whole Disk1 folder again from
original media — a partially-copied cabinet set produces exactly this.

### `ValueError: data1.hdr declares 5000 directories and 999999 files; that is not a plausible InstallShield 6 header`

Same cause, caught earlier. The counts are read from the file and sanity-checked
before anything is allocated or read.

### `ValueError: MD5 mismatch for setup\foo.dll`

A file inside the cabinet does not match the digest recorded in the header. The
cabinet is corrupt. Re-copy from source media; do not force the extraction.

### `is6-extract` exits 1 and writes nothing

The `--apply` gate. Add `--apply`. `--dry-run` verifies every entry and writes
nothing, exiting `0`.

---

## Packaging

### `ConfigError: setup config setup.json is missing required key(s): version`

The config is incomplete. Required keys:

| Config | Required |
|---|---|
| Setup | `app_name`, `version`, `default_dir`, `main_exe`, `source_dir` |
| Patch | `app_name`, `default_dir`, `marker_exe`, `layers[]` with `source_dir` |

### `FileNotFoundError: No C# compiler found. Searched: ...`

No compiler was found anywhere in the search chain. Install the .NET Framework
4.x runtime, the .NET SDK, or Visual Studio Build Tools — or point at one:

```powershell
$env:GENTOOL_CSC = "C:\Program Files\dotnet\sdk\9.0.100\Roslyn\bincore\csc.dll"
```

See [INSTALLATION.md](INSTALLATION.md#if-the-build-cannot-find-a-compiler).

### `C# compilation failed (exit 1) using ...`

The compiler ran and rejected the stub. The last 20 lines of its output are
included. Usually the .NET Framework reference assemblies are missing.

### `ValueError: Total single-PE size exceeds 4 GiB PE overlay limit; set split_size`

The payload plus stub would exceed what a single PE overlay can hold. Set
`split_size` in the config, or pass `--split-size`, to emit spans instead.

### A rebuilt installer picks up files from an older build

It should not: rebuilding deletes the previous `<stem>.gtpak.*` set first, and
reports what it removed as `removed_stale_volumes`. If you see stale spans, an
older gentool built them; delete `<stem>.gtpak.*` beside the EXE and rebuild.

---

## Live UI checks

### `verify-ui` reports no anomalies but the window is clearly broken

`verify-ui` looks for specific Win32 states: a visible top-level window that is
disabled, a window parked at ±3200 or beyond, a visible window with an invisible
owner, and `GetLastActivePopup` pointing at a hidden or off-screen window. It does
not judge visual appearance, layout or painting.

### `verify-ui` returns before the app has finished starting

It waits for the window tree to stop changing for a settle period, not for a fixed
time. For a slow starter, raise the budget and the quiet period:

```powershell
python -m gentool_cli verify-ui C:\LegacyApp\app.exe --wait 10
```

---

## Build and test

### `check_repo.py` fails with "index.html is out of date with docs/index.html"

The landing page mirror is stale. Edit `docs/index.html`, then:

```powershell
python tools/sync_landing.py
```

### `check_repo.py` fails with "docs/CLI.md is out of date"

The CLI reference is generated. Regenerate it:

```powershell
python tools/gen_cli_docs.py
```

### Tests skip on Linux

Expected: 17 tests need a Windows desktop, a C# compiler or the prebuilt native
helpers. They are skipped, not failing. Run on Windows for full coverage.

---

## Antivirus flags a patched executable

Expected, and not a bug. A binary whose bytes you changed no longer matches its
Authenticode signature, so heuristic scanners treat it as tampered — which,
literally, it is. Options, in order of preference:

1. **Do not patch.** Use `synthesize-manifest` or the runtime shim instead; both
   leave the binary untouched and unsigned-but-valid.
2. **Patch, then re-sign** with your own code-signing certificate. The packager
   can sign stubs; for a patched third-party binary, sign it with `signtool`.
3. **Exclude the folder** in your scanner, accepting the risk consciously.

See [FAQ.md](FAQ.md#is-this-a-cracking-tool) for what this tool is and is not.
