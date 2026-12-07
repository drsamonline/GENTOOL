# Privacy

**gentool does not collect, transmit or upload anything.** There is no network
code in the tool. This page states exactly what it touches on disk, so the claim
is checkable rather than a promise.

---

## Summary

| Question | Answer |
|---|---|
| Does it phone home? | No. Zero network imports in `src/` — no `urllib`, `requests`, `socket`, `http`, `ftplib`, `smtplib` |
| Does it have analytics? | No |
| Does it have crash reporting? | No |
| Does it create an account or identifier? | No |
| Does it read files outside the folder you point it at? | No, except the paths below |
| Can it write a log? | Yes — a **local** JSONL file, off by default |

---

## Verification

```console
$ grep -rn "^import \|^from " src/gentool/*.py src/gentool_cli.py \
    | grep -E "urllib|requests|socket|http|ftplib|smtplib|aiohttp|httpx"
(no output)
```

The only third-party runtime dependency is `pefile`, a PE parser that reads local
files and opens no sockets.

The `https://` strings in `dep_resolver.py` are **documentation links printed to
your terminal** so you can find a missing redistributable. They are never fetched.

---

## What it reads

| Reads | Why |
|---|---|
| Files under the folder or file you name | Scanning, inspecting, patching |
| `%WINDIR%\SysWOW64` and `System32` | `audit-deps` checks whether a required runtime is installed |
| `GENTOOL_SHIM_LOG`, `GENTOOL_SHIM_TELEMETRY`, `GENTOOL_SHIM_FLAGS`, `GENTOOL_CSC` | Optional configuration, if you set them |

It does not read your documents, browser data, credentials, or anything outside
the paths above.

---

## What it writes

Everything is written to a path you chose, or beside the file you named.

| Written | By | Undo |
|---|---|---|
| The INI file, plus `app.ini.bak_<ts>` | `sanitize-ini` | copy the backup back |
| The patched binary, plus `_gentool_backup_<ts>/` | `patch-pe` | `patch-pe --restore` |
| Extracted files, plus `_is6_backup_<ts>/` if overwriting | `is6-extract` | copy the backup back |
| `app.exe.manifest` | `synthesize-manifest`, `sxs-manifest` | delete it |
| A `.lnk` | `create-shim-shortcut` | delete it |
| An `.exe` or `.dll` at the path you named | `build-installer`, `build-patcher`, `build-shim` | delete it |

Writes are atomic: a temporary file in the same folder is fsynced and renamed
into place, so an interrupted run cannot leave a truncated file.

---

## The one optional log

`wincompat32.dll` can append one JSON object per intercepted call to a **local**
file. It is **off by default** and nothing enables it implicitly.

Enable it with any of:

```powershell
$env:GENTOOL_SHIM_TELEMETRY = "1"                    # environment variable
$env:GENTOOL_SHIM_FLAGS = "Telemetry=1"              # shim flags
# or Telemetry=1 in wincompat.ini beside the host EXE
```

Choose where it goes:

```powershell
$env:GENTOOL_SHIM_LOG = "C:\Logs\app.jsonl"
# default when unset: wincompat32.jsonl beside the host EXE
```

Each record looks like:

```json
{"t":1234567,"p":4242,"e":"clamp_create","a":100,"b":100}
```

A tick, a process id, an event name, and up to two integers describing the
interception. **No paths, no window titles, no user names, no document content,
no machine identifier.** If the file cannot be opened the shim silently disables
logging and carries on.

Read one back with:

```powershell
python -m gentool_cli shim-log C:\Logs\app.jsonl
```

Delete the file to remove the data. Nothing else references it.

---

## What is not collected, at all

- No usage statistics, feature counts or session data
- No crash reports or dumps
- No telemetry identifiers or installation ids
- No file names, paths or hashes leave your machine
- No update check, no licence check, no activation

---

## Network activity in the ecosystem around it

The tool itself makes no requests. Two things outside it can:

- `pip install` downloads the package and `pefile` from PyPI.
- GitHub Actions, if you use the repository's workflows, is subject to GitHub's
  own terms. The release workflow publishes artifacts to GitHub Releases.

Neither is invoked by the CLI.

---

## Data you might paste into an issue

`scan --format json` output includes **file paths** from the scanned folder. If
those paths reveal a client name or a username, redact them before posting an
issue. The compatibility report template asks for the app and version, your
Windows version and the symptom — not your filesystem layout.

---

## Changes to this policy

If a future version ever adds network behaviour, this file changes first and the
change appears in [CHANGELOG.md](../CHANGELOG.md) under **Changed**. As of version
1.4.0 there is none.
