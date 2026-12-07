# gentool — CLI reference

Every subcommand, argument and default, read from the argparse tree in
`src/gentool_cli.py` at version **1.4.0**. Run `python src/gentool_cli.py <cmd> --help`
for the same text at the terminal.

> A generator (`tools/gen_cli_docs.py`) that rebuilds this file and fails a test
> when it is stale is tracked as **E50** in [ENHANCEMENTS.md](ENHANCEMENTS.md).

> Rows marked **no help in source** are arguments that carry no `help=` string in
> `gentool_cli.py`. They are listed rather than hidden; closing the gap is tracked
> as **E68** in [ENHANCEMENTS.md](ENHANCEMENTS.md).

---

## Global

```console
gentool --version
gentool <command> [options]
```

`--version` prints `gentool 1.4.0`. Every other invocation needs a subcommand.

---

## Commands

### `apply-profile`

Run a declarative JSON compatibility profile

**Positional**

| Argument | Meaning |
|---|---|
| `profile` | *(no help in source)* |
| `target_dir` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--dry-run` | *(no help in source)* |
| `--json` | *(no help in source)* |


### `apply-recipe`

Apply a recipe's shim toggles and INI clamp to an app

**Positional**

| Argument | Meaning |
|---|---|
| `recipe` | *(no help in source)* |
| `target_dir` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--exe` PATH | Executable override (defaults to the recipe's target file) |
| `--force` | Apply even if the SHA-256 does not match |
| `--dry-run` | *(no help in source)* |


### `audit-deps`

Report missing legacy runtimes (VB6/MFC/OCX) for an app

**Positional**

| Argument | Meaning |
|---|---|
| `target` | EXE or app directory |

**Options**

| Option | Meaning |
|---|---|
| `--extra-path` PATH | Additional DLL search directory (repeatable) |
| `--json` | *(no help in source)* |


### `build-installer`

Build standalone x64 Setup.exe from config

**Options**

| Option | Meaning |
|---|---|
| `--config` PATH | *(no help in source)* |
| `--out` PATH | *(no help in source)* |


### `build-patcher`

Build standalone x64 Patch.exe from config

**Options**

| Option | Meaning |
|---|---|
| `--config` PATH | *(no help in source)* |
| `--out` PATH | *(no help in source)* |


### `build-shim`

Build native 32-bit wincompat32.dll IAT shim

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH · default `bin/wincompat32.dll` | *(no help in source)* |


### `create-shim-shortcut`

Create a .lnk that launches an app via the shim

**Positional**

| Argument | Meaning |
|---|---|
| `exe` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH | *(no help in source)* |
| `--launcher` PATH | *(no help in source)* |
| `--dll` PATH | *(no help in source)* |
| `--icon` PATH | *(no help in source)* |
| `--args` ARGS | Extra arguments passed to the target application |
| `--description` DESCRIPTION | *(no help in source)* |


### `detect-archive`

Identify IS5/IS6, ZIP-SFX, MSI or Wise containers

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |


### `diff-pe`

Generate a SHA-256-locked patch spec from two binaries

**Positional**

| Argument | Meaning |
|---|---|
| `old` | *(no help in source)* |
| `new` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH | *(no help in source)* |
| `--name` NAME | Relative target name recorded in the spec |


### `extract-sfx`

Extract a ZIP or PKZIP self-extracting payload

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH | *(no help in source)* |
| `--list` | *(no help in source)* |


### `find-caves`

List executable zero/INT3 padding usable as code caves

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--min-size` INT · default `16` | *(no help in source)* |
| `--json` | *(no help in source)* |


### `inject-cave`

Write a PIC stub or hex bytes into an existing code cave

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--hex` HEX | Machine-code bytes as hex (overrides --pic-stub) |
| `--pic-stub` PIC_STUB | one of `eax`, `ecx`, `edx`, `ebx`, `ebp`, `esi`, `edi` · default `eax` — Emit call $+5; pop <reg> |
| `--out` PATH | *(no help in source)* |
| `--min-size` INT · default `16` | *(no help in source)* |


### `inspect-pe`

Inspect PE32/PE64 flags, ASLR, and imports

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--json` | *(no help in source)* |


### `is5-list`

List InstallShield 5/6 ISc( files (IS5 is experimental)

**Positional**

| Argument | Meaning |
|---|---|
| `disk1_dir` | *(no help in source)* |


### `is6-extract`

Extract & MD5-verify InstallShield 6 CABs

**Positional**

| Argument | Meaning |
|---|---|
| `disk1_dir` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH | *(no help in source)* |
| `--backup` | *(no help in source)* |
| `--dry-run` | Verify entries and show the plan |
| `--apply` | Actually extract (without this, the plan is printed and the exit code is 1) |


### `is6-list`

List entries inside InstallShield 6 data1.hdr

**Positional**

| Argument | Meaning |
|---|---|
| `disk1_dir` | *(no help in source)* |


### `list-recipes`

Validate and list a community compatibility recipe hub

**Positional**

| Argument | Meaning |
|---|---|
| `hub_dir` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--json` | *(no help in source)* |


### `match-recipe`

Find recipes whose PE SHA-256 matches an executable

**Positional**

| Argument | Meaning |
|---|---|
| `exe` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--hub` PATH · default `profiles` | *(no help in source)* |
| `--json` | *(no help in source)* |


### `msi-list`

List MSI tables and Property rows

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |


### `patch-dialog`

Convert RT_DIALOG WS_POPUP templates to WS_CHILD

**Positional**

| Argument | Meaning |
|---|---|
| `file` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--resource` RESOURCE | Dialog resource name or numeric ID |
| `--out` PATH | *(no help in source)* |
| `--list` | Only list dialog templates |


### `patch-pe`

Apply or restore a JSON PE patch spec

**Positional**

| Argument | Meaning |
|---|---|
| `target_dir` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--spec` PATH | *(no help in source)* |
| `--dry-run` | Show the plan and exit 0 |
| `--apply` | Actually write the patched bytes (without this, the plan is printed and the exit code is 1) |
| `--no-backup` | *(no help in source)* |
| `--restore` | *(no help in source)* |


### `sanitize-ini`

Clamp offscreen coords & repair INI files

**Positional**

| Argument | Meaning |
|---|---|
| `ini_file` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--threshold` INT · default `3200` | *(no help in source)* |
| `--clamp-x` INT · default `40` | *(no help in source)* |
| `--clamp-y` INT · default `80` | *(no help in source)* |
| `--replace` REPLACE | OLD=NEW path rewrite |
| `--key` NAME=x|y | Extra coordinate key to treat as horizontal (x) or vertical (y); repeatable |
| `--no-backup` | *(no help in source)* |
| `--dry-run` | *(no help in source)* |


### `scan`

Scan a legacy app directory for Win10/11 risks

**Positional**

| Argument | Meaning |
|---|---|
| `target` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--threshold` INT · default `3200` | *(no help in source)* |
| `--format` FORMAT | one of `text`, `json`, `sarif`, `md`, `html` — Output format (sarif emits SARIF v2.1.0 for GitHub Code Scanning) |
| `--json` | Alias for --format json |
| `--baseline` PATH | Existing SARIF log; matching findings are marked unchanged (new ones only) |
| `--strict` | Exit 1 when the scan finds anything, including files it could not read |


### `scan-diff`

Compare two scan JSON reports: fixed, remaining, added

**Positional**

| Argument | Meaning |
|---|---|
| `before` | *(no help in source)* |
| `after` | *(no help in source)* |


### `shim-log`

Summarize a wincompat32.dll JSONL telemetry log

**Positional**

| Argument | Meaning |
|---|---|
| `log` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--json` | *(no help in source)* |
| `--samples` INT · default `10` | Clamped-coordinate samples to print (default 10) |


### `sxs-manifest`

Write a registration-free COM manifest for .ocx/.dll servers

**Positional**

| Argument | Meaning |
|---|---|
| `app_exe` | *(no help in source)* |
| `servers` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH | *(no help in source)* |
| `--description` DESCRIPTION | *(no help in source)* |
| `--clsid` FILE=GUID | Explicit CLSID for a server file (repeatable) |
| `--discover` | Also treat GUIDs found in the server as classes (heuristic) |
| `--force` | *(no help in source)* |
| `--dry-run` | *(no help in source)* |


### `synthesize-manifest`

Write an external <app>.exe.manifest without touching the EXE

**Positional**

| Argument | Meaning |
|---|---|
| `exe` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--out` PATH | *(no help in source)* |
| `--level` LEVEL | one of `asInvoker`, `highestAvailable`, `requireAdministrator` · default `asInvoker` |
| `--dpi` DPI | one of `none`, `true`, `per-monitor` · default `per-monitor` |
| `--os` OS_LIST · default `7,8,8.1,10` | Comma-separated supportedOS entries from 7,8,8.1,10 |
| `--ui-access` | *(no help in source)* |
| `--no-long-paths` | *(no help in source)* |
| `--spoof-win7` | Advertise only Windows 7 (6.1.7601) so GetVersionEx sees 6.1 |
| `--force` | *(no help in source)* |
| `--dry-run` | *(no help in source)* |


### `trace-ui`

Poll the window tree over time; flag hung/flashing/Z-order anomalies

**Positional**

| Argument | Meaning |
|---|---|
| `exe` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--duration` FLOAT · default `5.0` | *(no help in source)* |
| `--interval` FLOAT · default `0.25` | *(no help in source)* |
| `--launcher` PATH | *(no help in source)* |
| `--json` | *(no help in source)* |


### `triage-dmp`

Triage a Windows minidump: faulting module, exception, fixes

**Positional**

| Argument | Meaning |
|---|---|
| `dump` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--json` | *(no help in source)* |
| `--max-modules` INT · default `20` | Modules to print in text output (0 = all) |


### `verify-ui`

Launch app and inspect Win32 windows/anomalies

**Positional**

| Argument | Meaning |
|---|---|
| `exe` | *(no help in source)* |

**Options**

| Option | Meaning |
|---|---|
| `--wait` FLOAT · default `3.5` | *(no help in source)* |
| `--launcher` PATH | Optional WinCompatLaunch32.exe path |
| `--json` | *(no help in source)* |


