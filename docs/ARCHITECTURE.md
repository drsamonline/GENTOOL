# Architecture Overview

**gentool** is organized into a zero-bloat Python analysis/patching core, a pure-byte-emitted 32-bit native IAT hook DLL (`wincompat32.dll`), lightweight `.NET Framework 4.x` stubs for 32-bit injection and x64 self-extracting packaging, and an optional native Rust Win32 GUI.

## Component Map

```mermaid
flowchart LR
    CLI["src/gentool_cli.py"] --> SCAN["scanner.py (PE + INI Risks)"]
    CLI --> INI["ini_sanitizer.py (Coord Clamping)"]
    CLI --> IS6["is6_cab.py (IS6 ISc Extractor)"]
    CLI --> PE["pe_patcher.py (Binary & .reloc Fixes)"]
    CLI --> SHIM["shim_builder.py -> bin/wincompat32.dll"]
    CLI --> PACK["packager.py -> x64 Setup/Patcher EXE"]
    CLI --> UIV["ui_verifier.py (Live Check + Timed Window Trace)"]
    CLI --> PROF["profile_runner.py (Declarative Recipes)"]
    CLI --> LNK["shortcut.py (IShellLink .lnk Generator)"]
    CLI --> MAN["manifest.py (External .exe.manifest)"]
    CLI --> DEP["dep_resolver.py (Missing Runtime Audit)"]
    PROF --> SCAN
    PROF --> INI
    PROF --> PE
    PROF --> LNK
    GUI["bin/gentool-gui.exe (Rust Win32 GUI)"] --> CLI
    LAUNCH["bin/WinCompatLaunch32.exe (x86)"] --> SHIM
```

## Design Principles

1. **No MSVC / MinGW32 Build Requirement for Target End-Users**: `wincompat32.dll` is synthesized directly from clean-room Python machine-code assembly (`shim_builder.py`), while `WinCompatLaunch32.exe` and x64 packager stubs compile cleanly with the built-in `C:\Windows\Microsoft.NET\Framework*\v4.0.30319\csc.exe`.
2. **WoW64 >2 GB Appended-ZIP Safety**: 32-bit `.NET` single-file overlays above ~1.5–2.0 GB frequently stall in WoW64 PE loaders. `GenericSetupStub.cs` and `GenericPatchStub.cs` compile strictly for **x64** and stream only the trailing byte window (`[offset .. offset + length]`) via `SubStream` with `GTSK2026` / `GTPK2026` footers.
3. **Reversible Modifications**: `ini_sanitizer.py`, `pe_patcher.py`, `is6_cab.py`, and `GenericPatchStub.cs` clear legacy `ReadOnly` attributes cleanly and write timestamped / `.gentool_bak` backups unless `--no-backup` is requested.
4. **Open-Source Repo Hygiene**: All binaries in `bin/` are reproducible from `tools/build_all.ps1` and excluded from git via `.gitignore`.
