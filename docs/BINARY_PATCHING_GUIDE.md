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

### Only known coordinate keys are touched

The sanitiser rewrites a closed list of whole key names (`Left`, `Top`,
`WindowLeft`, `PosX`, `MainY`, `Hor`, `Vert`, …), never a key that merely ends in
`x` or `y`. `Delay=5000`, `Key`, `Box`, `SizeX`, `MaxY` and `Index` are left
exactly as they are.

Add project-specific names with `--key`, which takes `NAME=x` or `NAME=y`:

```powershell
python src\gentool_cli.py sanitize-ini C:\LegacyApp\app.ini --key PanoramaX=x --key PanoramaY=y
```

Blank lines are preserved by default; only the keys that actually change are
rewritten.

## 3. Declarative Binary Patch Specs (`pe_patcher.py`)

Patch exact file offsets safely with hash verification, `ReadOnly` attribute clearing, and `.reloc` entry zeroing (see [sample_pe_patch_spec.json](../examples/sample_pe_patch_spec.json)):

```powershell
python src\gentool_cli.py patch-pe C:\LegacyApp --spec my_patch_spec.json --dry-run
python src\gentool_cli.py patch-pe C:\LegacyApp --spec my_patch_spec.json --apply
```

`patch-pe` and `is6-extract` overwrite files in a directory you point them at, so
neither writes anything without `--apply`: without it they validate, print the
plan and exit `1`. `--dry-run` does the same and exits `0`.

### Both SHA-256 locks are mandatory

Every entry must carry `orig_sha256` and `patched_sha256`. Generate the spec with
`diff-pe`, which computes both from the two binaries:

```powershell
python src\gentool_cli.py diff-pe C:\Builds\old.dll C:\Builds\new.dll --out patch_spec.json --name app.dll
```

A hand-written spec without them is rejected rather than applied blind:

```text
PatchSpecError: app.dll: 'orig_sha256' is required and must be a 64-character
SHA-256. Generate the spec with 'gentool diff-pe', which locks both hashes.
```

`orig_sha256` is checked against the file **before** patching, so a spec built for
one build cannot be applied to another. `patched_sha256` is checked against the
result, so a spec that does not actually produce what it claims is refused.

### Applying is all-or-nothing

`patch-pe` works in two phases:

1. **Validate** every file and every region — both hashes, the expected size, the
   expected original bytes at each offset. Nothing is written.
2. **Write**, atomically, only when every file passed. Each write goes to a
   temporary file that is fsynced and renamed over the target, so an interrupted
   run leaves the old file or the new one, never a truncated one.

If a write still fails (a file lock, a full disk), the files already written are
restored from memory before the error is raised. A mismatch in the second file of
a ten-file spec therefore changes nothing at all.

When an instruction operand inside a relocatable DLL/EXE is replaced with an alternate opcode/NOP, any dynamic base relocation pointing inside that patched byte range will corrupt the patched bytes whenever ASLR rebases the module at runtime. Listing those RVA offsets in `clear_reloc_rvas` zeros the corresponding `IMAGE_BASE_RELOCATION` entries automatically.

Roll back at any time:

```powershell
python src\gentool_cli.py patch-pe C:\LegacyApp --restore
```
