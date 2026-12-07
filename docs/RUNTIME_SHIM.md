# 32-bit Runtime IAT Compatibility Shim (`wincompat32.dll`)

## Why Legacy Win7 Apps Freeze or Vanish on Windows 10/11

Many Windows 7 / XP 32-bit GUI applications (especially XVT, MFC 4.2, and VB6 software) exhibit three related UI failures under modern Desktop Window Manager (DWM) composition:

1. **Top-Level Modal Deadlocks (`EnableWindow(hwnd, FALSE)`)**: Legacy dialog dispatchers sometimes disable their main frame window and spawn a popup without properly re-enabling the owner or associating an accessible popup, leaving the user completely unable to click, move, or close the window on Windows 10/11.
2. **Off-Screen Sentinel Positions (`CreateWindowExA/W`, `MoveWindow`, `SetWindowPos`)**: Multi-monitor coordinate persistence or legacy XVT geometry bugs place child/popup windows at `X >= 3200` / `64000` / `10000` or `<= -3200`, making modal dialogs invisible off-screen while the main window waits for modal dismissal.
3. **Hidden-Owner Popup Loops (`GetLastActivePopup`)**: Calling `GetLastActivePopup` when the popup is hidden (`WS_VISIBLE == 0`) misroutes focus and freezes UI interaction.

## How `wincompat32.dll` Solves It

- **`WinCompatLaunch32.exe`** starts the 32-bit target executable in `CREATE_SUSPENDED` mode, allocates remote memory (`VirtualAllocEx`), writes the path to `wincompat32.dll`, creates a remote thread running `kernel32!LoadLibraryA`, waits for `DLL_PROCESS_ATTACH` to finish patching IAT slots, and then resumes the main thread.
- **`wincompat32.dll`** walks the Import Address Table (`IMAGE_DIRECTORY_ENTRY_IMPORT`) of:
  1. The host 32-bit executable (`GetModuleHandleW(NULL)`)
  2. `mfc42.dll` (ANSI MFC)
  3. `mfc42u.dll` (Unicode MFC)
- Six `USER32.dll` IAT entries are hooked atomically via `VirtualProtect`:
  - `EnableWindow`: Blocks attempts to disable top-level visible windows (`GetParent(hwnd) == NULL && !has WS_CHILD && IsWindowVisible(hwnd) && bEnable == FALSE`).
  - `CreateWindowExA` / `CreateWindowExW`: Clamps `X` and `Y` into visible screen bounds if `>= 3200` or `<= -3200`.
  - `MoveWindow` / `SetWindowPos`: Clamps `X` and `Y` when repositioning windows off-screen (`>= 3200` or `<= -3200`).
  - `GetLastActivePopup`: Checks `IsWindowVisible(popup)`; if hidden, returns the owner window instead of a hidden popup.

## Opt-in DPI, Windows 7 & Registry Hooks

These additional hooks are built into `wincompat32.dll` but **disabled by default**, so
applications that do not need them keep their native Windows 10/11 behaviour. Set the
matching environment variable in the injected process (any value other than empty or `0`
enables it):

| Environment variable | Hook | Effect |
|---|---|---|
| `GENTOOL_SHIM_SPOOF_WIN7` | `GetVersion`, `GetVersionExA` | Reports Windows 7 **6.1.7601** (GetVersion returns `0x17710601`) |
| `GENTOOL_SHIM_DPI` | `SetProcessDPIAware` | Returns `TRUE` without registering DPI awareness, keeping legacy bitmap scaling |
| `GENTOOL_SHIM_METRICS` | `GetSystemMetrics` | Reports `SM_CXSCREEN=1024`, `SM_CYSCREEN=768`, `SM_CXVSCROLL=16`, `SM_CYVSCROLL=32` |
| `GENTOOL_SHIM_HKCU` | `RegCreateKeyExA/W`, `RegOpenKeyExA/W` | Redirects `HKLM\Software\...` keys to `HKCU\Software\...` so per-machine installers/settings work without UAC |

```powershell
# Spoof Windows 7 for an app that refuses to start on Windows 10/11
$env:GENTOOL_SHIM_SPOOF_WIN7 = "1"
bin\WinCompatLaunch32.exe --dll bin\wincompat32.dll C:\LegacyApp\app.exe

# Let an installer write HKLM\Software settings without elevation
$env:GENTOOL_SHIM_HKCU = "1"
bin\WinCompatLaunch32.exe --dll bin\wincompat32.dll C:\LegacySetup\setup.exe
```

The registry redirect covers `RegCreateKeyExA/W` and `RegOpenKeyExA/W` only. It rewrites
the `hKey` argument from `HKEY_LOCAL_MACHINE` to `HKEY_CURRENT_USER` when `lpSubKey`
begins with `Software\` (letters compared case-insensitively), then forwards every
other argument unchanged. Handles returned to the app are ordinary `HKCU` handles, so
subsequent `RegSetValueEx`/`RegQueryValueEx` calls need no hook. Keys outside
`HKLM\Software` are never touched, and the redirect stays off unless
`GENTOOL_SHIM_HKCU` is set.

The flags are read once during `DLL_PROCESS_ATTACH`; changing them later has no effect on
the running process.

## Modular Hook Toggles (`GENTOOL_SHIM_FLAGS` / `wincompat.ini`)

Every hook can also be switched through one config string or an INI file, so a single
shim build can be tuned per application without rebuilding the DLL:

```ini
; wincompat.ini, placed next to the target .exe
[shim]
FixEnableWindow=0
FixOffscreenCoords=1
FixHiddenOwner=1
SpoofWin7=1
DpiAware=0
ScreenMetrics=0
RegistryHKCU=0
```

The same pairs can be supplied in `GENTOOL_SHIM_FLAGS`, comma- or whitespace-separated:

```powershell
$env:GENTOOL_SHIM_FLAGS = "FixEnableWindow=0,SpoofWin7=1"
```

| Name | Default | Controls |
|---|---|---|
| `FixEnableWindow` | on | Top-level modal-disable guard (`EnableWindow`) |
| `FixOffscreenCoords` | on | Off-screen clamping (`CreateWindowExA/W`, `MoveWindow`, `SetWindowPos`) |
| `FixHiddenOwner` | on | Hidden-owner popup fallback (`GetLastActivePopup`) |
| `FixPopupZOrder` | off | Adds `SWP_NOACTIVATE` when a `#32770` panel is repositioned |
| `FixModelessEsc` | off | Swallows Esc in modeless `#32770` dialogs whose owner is still enabled |
| `Telemetry` | off | Appends one JSONL record per interception (see below) |
| `SpoofWin7` | off | `GetVersion`/`GetVersionExA` report 6.1.7601 |
| `DpiAware` | off | `SetProcessDPIAware` returns TRUE without opting in |
| `ScreenMetrics` | off | Legacy 1024x768 screen metrics |
| `RegistryHKCU` | off | `HKLM\Software` to `HKCU\Software` redirect |

`FixPopupZOrder` hooks the existing `SetWindowPos` slot, so it is installed when either
it or `FixOffscreenCoords` is enabled. `FixModelessEsc` hooks `IsDialogMessageA` and only
consumes `WM_KEYDOWN`/`VK_ESCAPE` for dialog-class windows whose owner/parent is still
enabled; modal dialogs (disabled owner) keep their normal Esc behaviour.

Check a file before deploying it — the DLL cannot tell you about a typo:

```powershell
python -m gentool_cli shim-ini C:\LegacyApp\wincompat.ini
python -m gentool_cli shim-ini C:\LegacyApp\wincompat.ini --render
```

It reports unknown keys, values that are not flags, and lines that are not pairs,
then prints the effective flag set the shim will actually use.

Parsing is case-insensitive, accepts `1/t/T/y/Y` as on and `0/f/F/n/N` as off, ignores
blank lines and whole-line `;`/`#` comments, and accepts an optional `[section]` header.
The INI file is read after `GENTOOL_SHIM_FLAGS`, so the file wins on conflicts. The
individual `GENTOOL_SHIM_*` variables listed above are applied last and therefore
always win. All sources are read once at `DLL_PROCESS_ATTACH`.

## JSONL Telemetry

For reproducible bug reports the shim can record every interception it performs. The
feature is off unless `Telemetry=1` is set in `wincompat.ini`/`GENTOOL_SHIM_FLAGS`, or
`GENTOOL_SHIM_TELEMETRY` is set in the injected process:

| Variable | Purpose |
|---|---|
| `GENTOOL_SHIM_TELEMETRY` | Enables the writer (same on/off parsing as the other flags) |
| `GENTOOL_SHIM_LOG` | Absolute log path; defaults to `wincompat32.jsonl` beside the host EXE |

Each intercepted call appends one line, flushed immediately through a single
`FILE_APPEND_DATA` handle:

```json
{"t":48213,"p":7312,"e":"clamp_create","a":100,"b":100}
```

`t` is `GetTickCount`, `p` the process ID, and `a`/`b` are event specific: screen
coordinates for `clamp_create`/`move_window`/`set_window_pos`, the window handle for
`enable_window`/`popup_zorder`/`modeless_esc`, `6`/`7601` for `spoof_win7`, and the
wide/ANSI flag for `reg_hkcu`. An `attach` record is written once when the hook set
installs, which proves the shim loaded even if no fix was needed.

Logging is best-effort: if the file cannot be opened, telemetry is disabled for that
process and the application is unaffected. The writer never truncates or rotates the
file, so delete or archive it between sessions. Summarize a log with:

```powershell
python src\gentool_cli.py shim-log C:\LegacyApp\wincompat32.jsonl
python src\gentool_cli.py shim-log C:\LegacyApp\wincompat32.jsonl --json
```

## Usage

```powershell
# Rebuild bin/wincompat32.dll from Python source
python src\gentool_cli.py build-shim --out bin\wincompat32.dll

# Launch any 32-bit executable with the shim injected
bin\WinCompatLaunch32.exe --dll bin\wincompat32.dll C:\LegacyApp\app.exe

# Verify windows after launch
python src\gentool_cli.py verify-ui C:\LegacyApp\app.exe --launcher bin\WinCompatLaunch32.exe --wait 3.5 --json
```
