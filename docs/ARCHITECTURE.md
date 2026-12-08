# Architecture Overview

**gentool** is organized into a zero-bloat Python analysis/patching core, a pure-byte-emitted 32-bit native IAT hook DLL (`wincompat32.dll`), lightweight `.NET Framework 4.x` stubs for 32-bit injection and x64 self-extracting packaging, and an optional native Rust Win32 GUI.

## Component Map

![gentool architecture: four stages with the module behind each](assets/architecture.svg)

The diagram is hand-authored (`assets/architecture.svg`) so it stays readable in a
diff and does not depend on a renderer.

### Module map

| Stage | Modules |
|---|---|
| **Diagnose** | `scanner.py` · `pe_patcher` (inspect) · `is6_cab.py` · `dmp.py` · `dep_resolver.py` · `unpackers.py` |
| **Decide** | `recipes.py` · `diff_pe.py` · `profile_runner.py` |
| **Remediate** | `ini_sanitizer.py` · `manifest.py` · `sxs.py` · `pe_patcher.py` · `shim_builder.py` · `shortcut.py` |
| **Repackage** | `is6_cab.py` · `packager.py` · `signing.py` · the two C# stubs |
| **Every stage** | `fsutil.py` (atomic write) · `journal.py` (undo) · `_win32.py` (platform) · `config.py` (validation) · `report.py` (one finding model) |
| **Surfaces** | `gentool_cli.py` (32 commands) · `gentool-gui.exe` · `WinCompatLaunch32.exe` |
