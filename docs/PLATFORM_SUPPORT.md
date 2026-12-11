# Platform support

**gentool is a Windows toolkit.** Its purpose is to diagnose and repair legacy
Windows software, and every artifact it produces is a Windows artifact. This page
records exactly what runs where, because "Windows only" is not quite the whole
story and the difference matters if you are on Linux, macOS or WSL.

---

## Measured, not assumed

Every claim on this page was executed on Linux (Python 3.12) against a real 5.5 MB Windows
PE on 2026-12-11, because the page previously described behaviour the code did not have.

| Command | What it did on Linux |
|---|---|
| `inspect-pe` | arch, DLL flag, ASLR, NX, relocations and the full import list |
| `find-caves` | found 64 executable caves |
| `build-shim` | **built a working 32-bit DLL** — `inspect-pe` confirms `"arch": "x86", "is_dll": true` |
| `detect-archive`, `synthesize-manifest`, `scan`, `scan-diff` | as documented |
| `verify-ui`, `trace-ui` | now exit **3** with one sentence. Before this, both escaped as tracebacks — and `trace-ui` reported "Permission denied", sending a reader after a file-permission problem that did not exist |
| `inspect-pe` on a non-PE, `is6-list` on a non-disk1 | now one sentence and exit 2. Before, both raised out of `main()` |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | A finding (`scan --strict`, `audit-deps`) |
| 2 | Bad input or usage |
| 3 | The command needs Windows |

## Summary

| | |
|---|---|
| **Target platform** | Windows 10 / Windows 11, x86 and x64 |
| **Published builds** | Windows x64 only |
| **Commands that need Windows** | 5 of 32 |
| **Commands that run anywhere** | 27 of 32 |
| **Desktop GUI** | Windows only (native Win32) |
| **Produced artifacts** | Always Windows binaries, whatever the host |

The engine is pure Python byte manipulation. It reads and writes Windows PE
files, InstallShield cabinets and INI files without calling the Windows API, so
most of it is not tied to the host. Only the parts that *talk to a running
Windows desktop* need Windows.

---

## Runs on any platform (27 commands)

These need no Windows API and no Windows-only dependency. They work on Linux,
macOS, WSL and in containers:

| Group | Commands |
|---|---|
| **Diagnose** | `scan`, `scan-diff`, `inspect-pe`, `audit-deps`, `triage-dmp` |
| **Patch** | `patch-pe`, `patch-dialog`, `inject-cave`, `find-caves`, `diff-pe` |
| **Manifest** | `synthesize-manifest`, `sxs-manifest` |
| **INI** | `sanitize-ini` |
| **Unpack** | `is6-list`, `is6-extract`, `is5-list`, `detect-archive`, `extract-sfx`, `msi-list` |
| **Recipes** | `list-recipes`, `match-recipe`, `apply-recipe`, `apply-profile` |
| **Build** | `build-shim`, `shim-log` |
| **Shim config** | `shim-ini` |

`build-shim` deserves a note: it emits `wincompat32.dll` from hand-assembled x86
machine code in pure Python. Built on Linux, the result is **byte-for-byte
identical** (same MD5) to the one built on Windows, because no Windows toolchain
is involved.

`apply-profile` is portable unless the profile contains a `shortcut` section,
which creates a Windows `.lnk` and therefore needs Windows.

---

## Requires Windows (5 commands)

These call the Windows API or a Windows-only toolchain:

| Command | Why |
|---|---|
| `verify-ui` | Launches the app and enumerates its windows via `user32!EnumWindows` |
| `trace-ui` | Same, polled over time |
| `create-shim-shortcut` | Builds a `.lnk` through `IShellLinkW` COM |
| `build-installer` | Compiles the x64 Setup stub with a Windows C# compiler |
| `build-patcher` | Compiles the x64 Patch stub the same way |

Off Windows they fail immediately with a message naming what does work, rather
than a traceback:

```text
RuntimeError: loading user32.dll requires Windows; this process is running on
linux. Portable commands that need no Windows API: scan, inspect-pe, is6-list,
is6-extract, diff-pe, detect-archive, msi-list, triage-dmp, list-recipes,
match-recipe.
```

---

## The desktop GUI

`bin/gentool-gui.exe` is a native Win32 application written in Rust against the
Win32 API directly. It is Windows only and always will be; there is no portable
build and no plan for one. It is compiled with `rustc` and links no runtime.

---

## What a non-Windows host can and cannot do

**Can:** inspect a Windows application folder, produce a full compatibility
report (text, JSON, SARIF, Markdown, HTML), compare two reports, unpack an
InstallShield 6 cabinet set, generate a SHA-locked PE patch spec, apply it,
synthesize a manifest, build the runtime shim, and validate a recipe hub. In
practice that is the whole diagnostic and offline-remediation workflow — useful
on a build server or in CI, where no Windows desktop exists.

**Cannot:** run the app and observe its windows, create a shortcut, or compile a
new Setup.exe/Patch.exe. Those need a Windows machine, because they need a
Windows desktop or a Windows C# compiler.

---

## Release artifacts

Every release is built on `windows-latest` and contains only Windows artifacts:

| Artifact | Platform |
|---|---|
| `gentool-<version>-windows-x64.zip` | Windows x64 portable bundle |
| `gentool-<version>-py3-none-any.whl` | Windows (the package declares Windows classifiers) |
| `gentool-<version>.tar.gz` | sdist |

There is no Linux, macOS or ARM build, and no cross-platform release is planned.

---

## How this page is kept honest

The Windows-only commands are guarded by `gentool._win32.require_windows()`, and
`tests/test_pure.py` asserts on every platform that the guard fires with the
message above and that the other 27 commands still import, parse and run. The
matrix on this page is the same one that test enforces.
