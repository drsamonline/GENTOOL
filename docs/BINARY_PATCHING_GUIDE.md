# Binary & INI Remediation Guide

## 1. Scanning for Windows 10/11 Compatibility Risks

```powershell
python src\gentool_cli.py scan C:\LegacyApp --threshold 3200
```

`scanner.py` inspects all `.exe`, `.dll`, `.ocx`, and `.ini` files and reports:
- 32-bit vs 64-bit PE architecture, `OSMajorVersion`/`OSMinorVersion` subsystems, ASLR/NX flags
- Risk imports (`EnableWindow`, `GetLastActivePopup`, `CreateWindowExA/W`, `MoveWindow`, `SetWindowPos`) common in modal/popup lockups
- Legacy runtime dependencies (`MFC42*.dll`, `MSVCRT*.dll`, `MSVBVM60.dll`, `VCL*.bpl`, Crystal/DAO)
- InstallShield 6 CAB sets (`data1.hdr` / `data1.cab` with `ISc(` header)
- INI coordinates matching off-screen sentinel positions (`>= 3200` or `<= -3200`)

## 2. Sanitizing Corrupted INI Coordinates

```powershell
# Preview changes without modifying disk
python src\gentool_cli.py sanitize-ini C:\LegacyApp\app.ini --dry-run

# Apply with automatic backup and path updates
python src\gentool_cli.py sanitize-ini C:\LegacyApp\app.ini --clamp-x 40 --clamp-y 80 --replace C:\OldPath=C:\LegacyApp
```

## 3. Declarative Binary Patch Specs (`pe_patcher.py`)

Patch exact file offsets safely with hash verification, `ReadOnly` attribute clearing, and `.reloc` entry zeroing (see [sample_pe_patch_spec.json](../examples/sample_pe_patch_spec.json)):

```powershell
python src\gentool_cli.py patch-pe C:\LegacyApp --spec my_patch_spec.json --dry-run
python src\gentool_cli.py patch-pe C:\LegacyApp --spec my_patch_spec.json
```

When an instruction operand inside a relocatable DLL/EXE is replaced with an alternate opcode/NOP, any dynamic base relocation pointing inside that patched byte range will corrupt the patched bytes whenever ASLR rebases the module at runtime. Listing those RVA offsets in `clear_reloc_rvas` zeros the corresponding `IMAGE_BASE_RELOCATION` entries automatically.

Roll back at any time:

```powershell
python src\gentool_cli.py patch-pe C:\LegacyApp --restore
```
