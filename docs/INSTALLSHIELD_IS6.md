# InstallShield 6 `ISc(` CAB Extractor (`is6_cab.py`)

Legacy Windows 98 / XP / 7 software frequently ships installers packaged with InstallShield 6 multi-volume cabinets (`data1.hdr`, `data1.cab`, `data2.cab`, ...). Legacy `setup.exe` bootstrapper stubs often fail to launch under Windows 10/11 due to 16-bit launcher wrappers, missing `stdole`/COM dependencies, or OS version blocks.

## What `is6_cab.py` Does

- Parses the InstallShield `ISc(` header (magic `0x28635349`) directly from `data1.hdr` (or embedded header inside `data1.cab`).
- Reads `CabDescriptor`, `FileDescriptor` tables, and `DirectoryNames` to map every payload file back to its logical install directory and CAB volume (`dataN.cab`).
- Extracts compressed streams using raw `zlib` (`-zlib.MAX_WBITS`), verifying expected byte sizes and clearing `ReadOnly` attributes before writing.
- Sanitizes every directory and filename component to prevent Zip-Slip (`..`, drive letters, or escaping `--out`).

## Commands

```powershell
# Inspect archive contents and group breakdown
python src\gentool_cli.py is6-list D:\Setup\Disk1

# Extract all files cleanly into an output folder
python src\gentool_cli.py is6-extract D:\Setup\Disk1 --out C:\ExtractedApp --backup
```
