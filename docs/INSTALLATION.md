# Installation

gentool runs on **Windows 10 or Windows 11**. Twenty-five of its thirty commands
also run on Linux, macOS and in containers — see
[PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md) — but the toolkit is built and
released for Windows.

There are three ways to install it. Pick one.

---

## Option 1 — portable zip (no Python, no installer)

Download `gentool-<version>-windows-x64.zip` from
[Releases](https://github.com/drsamonline/GENTOOL/releases), extract it anywhere,
and run the CLI or the GUI from the extracted folder.

```powershell
Expand-Archive gentool-1.4.0-windows-x64.zip -DestinationPath C:\Tools\gentool
cd C:\Tools\gentool
.\gentool-gui.exe                       # the desktop studio
python src\gentool_cli.py scan C:\LegacyApp   # the CLI, if Python is present
```

The zip contains the prebuilt native helpers (`wincompat32.dll`,
`WinCompatLaunch32.exe`, the two packager stubs and the GUI), so nothing needs
compiling. This is the option for the locked-down machine where the broken
software lives.

### Verify the download

Every release ships a `MANIFEST.json` with the SHA-256 of each artifact:

```powershell
# PowerShell
$m = Get-Content MANIFEST.json | ConvertFrom-Json
$m.artifacts | ForEach-Object {
  $h = (Get-FileHash $_.name -Algorithm SHA256).Hash.ToLower()
  "{0}  {1}" -f $(if ($h -eq $_.sha256) { "OK  " } else { "FAIL" }), $_.name
}
```

```console
# bash / WSL
sha256sum -c <(jq -r '.artifacts[] | "\(.sha256)  \(.name)"' MANIFEST.json)
```

The archive is reproducible: rebuilding from the same commit produces a
byte-identical zip, so the hash in the manifest is a property of the source, not
of the machine that built it.

---

## Option 2 — from source

Requires **Python 3.10 or newer**.

```powershell
git clone https://github.com/drsamonline/GENTOOL
cd GENTOOL
pip install -e ".[dev]"
```

Then verify:

```powershell
python -m gentool_cli --version
# gentool 1.4.0

python -m gentool_cli scan --help
```

The Python side is now complete. The native helpers are **not** in the repository
(`bin/*.exe` and `bin/*.dll` are gitignored) — build them with Option 3, or copy
them from a release zip.

---

## Option 3 — build the native helpers

Needed only if you want the shim, the launcher, the packager stubs or the GUI
from source.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\build_all.ps1
```

| Output | Needs | What it is |
|---|---|---|
| `bin\wincompat32.dll` | nothing — pure Python code generation | 32-bit IAT hook shim |
| `bin\WinCompatLaunch32.exe` | .NET Framework 4.x `csc.exe` | suspended-process injector |
| `bin\GenericSetupStub.exe` | .NET Framework 4.x `csc.exe` | x64 installer stub |
| `bin\GenericPatchStub.exe` | .NET Framework 4.x `csc.exe` | x64 patcher stub |
| `bin\gentool-gui.exe` | `rustc` | native Win32 desktop studio |

Anything missing is skipped with a warning rather than failing the build, so you
can build just the shim on a machine with no .NET and no Rust.

### If the build cannot find a compiler

`gentool` searches for a C# compiler in this order, and stops at the first hit:

1. `GENTOOL_CSC` — full path, for pinning a specific compiler
2. `csc.exe` on `PATH`
3. `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`
4. `%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe`
5. Roslyn under Visual Studio or Build Tools
6. The .NET SDK's `csc.dll`, run through `dotnet exec`

So a machine with only the .NET SDK still builds. To pin one explicitly:

```powershell
$env:GENTOOL_CSC = "C:\Program Files\dotnet\sdk\9.0.100\Roslyn\bincore\csc.dll"
```

---

## Verifying the install

```powershell
python -m gentool_cli --version          # prints the version, exit 0
python -m gentool_cli scan .             # scans the current folder
python tools\check_repo.py               # repository self-checks (source installs)
python -m pytest tests -q                # 121 tests, 17 skipped off Windows
```

Expected on a healthy source install: the version prints, the scan runs, the
self-checks pass and the test suite is green.

---

## Uninstalling

Nothing is registered. To remove gentool:

```powershell
pip uninstall gentool          # if installed with pip
Remove-Item -Recurse C:\Tools\gentool   # if using the portable zip
```

No registry keys, no services, no scheduled tasks, no files outside the folder
you chose.

---

## Requirements

| | |
|---|---|
| OS | Windows 10 or Windows 11 (x86 or x64) for the full toolkit |
| Python | 3.10+ for the CLI |
| .NET Framework 4.x | only to compile the launcher and packager stubs |
| Rust | only to compile the desktop GUI |
| Runtime dependencies | `pefile` — that is the whole list |

No administrator rights are required to install or run gentool. Administrator
rights may be required to *modify* software installed under `Program Files`,
which is a property of Windows, not of this tool.
