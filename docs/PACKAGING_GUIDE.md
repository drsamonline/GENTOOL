# Config-Driven x64 Packaging Guide

Legacy 32-bit `.NET` and NSIS/Inno self-extracting installers frequently fail or hang before `Main()` under Windows 10/11 WoW64 when appended overlays grow past 1.5–2.0 GB.

**gentool** solves this with native **x64** `.NET Framework 4.x` stubs (`GenericSetupStub.cs`, `GenericPatchStub.cs`) that stream payloads cleanly via bounded `SubStream` readers (`GTSK2026` / `GTPK2026` 16-byte trailers) without loading the entire archive into RAM.

## 1. Standalone Installer (`build-installer`)

Create a JSON configuration (see [sample_setup_config.json](../examples/sample_setup_config.json)):

```json
{
  "app_name": "LegacyApp",
  "version": "1.0.0",
  "publisher": "Example Publisher",
  "default_dir": "C:\\LegacyApp",
  "main_exe": "app.exe",
  "uninstall_key": "GentoolLegacyApp",
  "ini_file": "app.ini",
  "source_dir": "./staged_app",
  "exclude_patterns": ["*.bak*", "*.orig", "*.tmp"]
}
```

Build the standalone `Setup.exe`:

```powershell
python src\gentool_cli.py build-installer --config examples\sample_setup_config.json --out dist\LegacyApp_Setup.exe
```

### Runtime Flags Supported by Generated `Setup.exe`

- Interactive wizard UI with path browse, Desktop/Start Menu shortcut toggles, and instant launch
- Silent install: `LegacyApp_Setup.exe /S --target=C:\LegacyApp`
- Clean uninstall: Generated `Uninstall.exe` + Windows Add/Remove Programs (`HKLM` or `HKCU`) registration, supporting `Uninstall.exe /S`

## 2. Config-Driven In-Place Patcher (`build-patcher`)

Bundle update layers and patched runtime files cleanly (see [sample_patch_config.json](../examples/sample_patch_config.json)):

- `policy: "update_always"`: Replaces existing binaries/DLLs/update payloads after backing up existing files into `_gentool_backup_<timestamp>`.
- `policy: "create_if_missing"`: Ships starter configs/INI files only when absent, preserving user customizations.

```powershell
python src\gentool_cli.py build-patcher --config examples\sample_patch_config.json --out dist\LegacyApp_Patch.exe
```

Supports interactive UI or `LegacyApp_Patch.exe /S --target=C:\LegacyApp` (and automatic INI coordinate clamping when `ini_file` is configured).

## Compiler discovery

The x64 stubs are compiled with whatever C# compiler is available. Search order:

1. `GENTOOL_CSC` — full path to a compiler, for pinning a specific one.
2. `csc.exe` on `PATH`.
3. `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe` (the classic location).
4. `%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe` (32-bit Framework).
5. Roslyn `csc.exe` under Visual Studio or Build Tools.
6. The .NET SDK's managed `csc.dll`, run through `dotnet exec`.

So a machine with only the .NET SDK, or an ARM64 install with no Framework, can
still build. When nothing is found the error lists every location searched and
names the remedies. A failed compilation reports the last 20 lines of compiler
output and the command that produced it.

## Configuration validation

Both configs are validated before anything is compiled or written. A missing or
mistyped key produces a message naming the file and the key, and the CLI exits
`2`:

```text
error: setup config setup.json is missing required key(s): default_dir,
main_exe, source_dir, version. Expected at least: app_name, default_dir,
main_exe, source_dir, version.
```

Required keys:

| Config | Required |
|---|---|
| Setup | `app_name`, `version`, `default_dir`, `main_exe`, `source_dir` |
| Patch | `app_name`, `default_dir`, `marker_exe`, `layers[]` with `source_dir` |

`layers[].policy` must be one of `update_always`, `create_if_missing`,
`overwrite_if_newer`, `never`. `split_size`, when present, must be at least 1024
bytes. Relative paths resolve against the config file's own directory.

## Rebuilding with fewer spans

Span files are named `<stem>.gtpak.001`, `002`, … A rebuild deletes the previous
set first, so shrinking a 4-part installer to 2 parts cannot leave orphans for
the stub to pick up. The removed paths are reported as `removed_stale_volumes`.
