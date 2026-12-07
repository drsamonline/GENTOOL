# Contributing to gentool

Thank you for helping improve **gentool**! Contributions that make legacy Windows 7/XP 32-bit applications run reliably on Windows 10 and Windows 11 are welcome.

## Development Setup

1. **Python 3.10+** with `pefile` (`pip install pefile` or `pip install -e .[dev]`, optionally `capstone` for shim disassembly tests).
2. **.NET Framework 4.x (`csc.exe`)** on Windows for building `WinCompatLaunch32.exe` (x86) and the x64 packager stubs (`GenericSetupStub.exe`, `GenericPatchStub.exe`).
3. **Rust (`x86_64-pc-windows-gnu` or MSVC)** for optional compilation of the native Win32 GUI (`src/gentool_gui/main.rs`).

## Building Binaries & Running Checks

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\build_all.ps1
python -m unittest discover -s tests -p "test_*.py" -v
python tools\check_repo.py
```

## Pull Request Guidelines

- Keep all code clean-room and vendor-neutral; never commit proprietary application binaries, license keys, or local user file paths.
- Preserve existing docstrings and keep Python modules zero-dependency except where optional (`pefile`).
- Update `docs/` and `CHANGELOG.md` when adding CLI subcommands or patcher capabilities.
- Ensure `tools\build_all.ps1`, the unit/integration test suite, and `tools\check_repo.py` pass before opening a pull request.
