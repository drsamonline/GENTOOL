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
