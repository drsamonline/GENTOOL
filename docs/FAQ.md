# FAQ

---

### Is this a cracking tool?

No. gentool fixes compatibility regressions in software you already have the
right to run: a dialog that deadlocks on Windows 11, a window that reopens
off-screen, an installer that will not start, an app that refuses to believe it is
running on anything newer than Windows 7.

It contains **no** licence check, activation, DRM, serial, trial-reset or
protection-removal logic, and the documented workflows do not touch those
mechanisms. It does contain a general PE byte-patcher (`patch-pe`), because
patching an instruction is sometimes the smallest fix for a compatibility bug —
and a byte-patcher is a tool, not a verdict.

What you may legally modify is your call, and depends on the licence of the
software you are modifying. Modifying a binary you are licensed to run, to make it
run, is a normal maintenance activity. Defeating a licence is not, and this tool
does not do it.

---

### Will it work on Linux or macOS?

Partly, and the split is documented precisely in
[PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md).

- **27 of 32 commands** are pure Python byte manipulation and run anywhere:
  scanning, patching, unpacking InstallShield cabinets, building a patch spec,
  building the runtime shim, validating recipes.
- **5 commands** need Windows: `verify-ui`, `trace-ui`, `create-shim-shortcut`,
  `build-installer`, `build-patcher`.
- **The GUI** is native Win32 and is Windows only.

Releases are Windows x64 only, deliberately.

---

### Does it send anything anywhere?

No. There is no network code in the tool, and nothing is transmitted. The only
telemetry that exists is the optional shim log, which writes a **local** JSONL
file and is off unless you turn it on. Details: [PRIVACY.md](PRIVACY.md).

---

### Can it break my application?

It can, and that is why every mutating command plans first.

- `patch-pe` and `is6-extract` **refuse to write** without `--apply`.
- `patch-pe` validates every file and region, then writes; if anything fails,
  nothing is written.
- Every write goes to a temporary file that is renamed into place, so an
  interrupted run cannot leave a truncated binary.
- Backups are written by default: `_gentool_backup_<ts>/` for patched files,
  `app.ini.bak_<ts>` for INI files, `_is6_backup_<ts>/` for overwritten
  extraction targets.

Start with `--dry-run` on anything you have not done before.

---

### Why is the shim a DLL instead of a patched EXE?

Because it is reversible and it does not touch the vendor's file. The shim is
loaded into the process and intercepts the import at load time; stop launching
through it and the app is exactly as shipped. A patched EXE cannot be un-patched
by the vendor's next update, and it fails signature checks.

---

### Do I need administrator rights?

To install and run: no. To modify software installed under `Program Files`: yes,
because that folder is protected by Windows. `scan` reports this as the
"UAC Program Files risk" flag. Installing to a user-writable folder avoids the
problem entirely.

---

### Why does my antivirus flag a patched EXE?

Because changing bytes invalidates the Authenticode signature, and heuristic
scanners treat an unsigned or modified executable as suspicious. That is accurate:
the file *was* modified.

Preferred fix: do not patch — use `synthesize-manifest` or the shim, both of which
leave the binary untouched. If you must patch, re-sign the result with your own
certificate. See
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#antivirus-flags-a-patched-executable).

---

### What is a "recipe"?

Metadata only — never code. A recipe records a SHA-256 of one specific build plus
the INI keys and patch regions that fix it. `match-recipe` will only match the
exact build it was written for, so a recipe cannot be silently applied to a
different version.

---

### Why does `scan` exit 0 when it found problems?

For compatibility with existing scripts. Add `--strict` to get exit `1` when
anything is found or any file could not be read:

| Code | Meaning |
|---|---|
| `0` | Ran; with `--strict`, nothing found |
| `1` | With `--strict`: findings, or an unreadable file |
| `2` | Usage error, missing path, bad config |

---

### How do I know a fix actually worked?

Compare scans:

```powershell
python -m gentool_cli scan C:\LegacyApp --format json > before.json
# apply the fix
python -m gentool_cli scan C:\LegacyApp --format json > after.json
python -m gentool_cli scan-diff before.json after.json
```

Every finding is classified `fixed`, `remaining` or `added`.

---

### Can I use it in CI?

Yes, and that is a good fit for the 25 portable commands. On a Linux runner you
can scan a Windows application folder, fail the build with `--strict`, upload
SARIF to GitHub Code Scanning, and compare against a baseline so only new findings
break the build.

```yaml
- run: python -m gentool_cli scan ./app --format sarif --baseline baseline.sarif > out.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: out.sarif
```

---

### What is it not good at?

- It does not judge visual appearance or layout — only specific Win32 states.
- It does not decompile or disassemble; it reads headers, imports and resources.
- It cannot fix a missing hardware driver, a 16-bit binary, or software that
  needs a kernel component Windows 11 no longer has.
- It does not handle every installer format — InstallShield 5/6, ZIP-SFX, MSI and
  Wise only. Inno and NSIS are tracked, not implemented.

---

### Why is the licence noncommercial?

PolyForm Noncommercial 1.0.0 keeps it free for personal, research, educational
and internal noncommercial use, and asks commercial users to get in touch. See
[LICENSE](../LICENSE).

---

### How do I report a legacy app that does not work?

Use the
[app compatibility report](https://github.com/drsamonline/GENTOOL/issues/new?template=app_compatibility_report.md)
template. It asks for the four things needed to reproduce a legacy failure: the
app and version, the Windows version, the exact symptom, and the `scan` output.
