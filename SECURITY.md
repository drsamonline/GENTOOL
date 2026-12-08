# Security Policy

## Scope & Safety Design

**gentool** inspects and remediates legacy Windows 32-bit executables, INI files, and InstallShield 6 archives locally on the user's machine. It makes zero outbound network connections.

Security protections built into the toolkit:
- **Path-traversal / Zip-Slip guards** on both `is6_cab.py` CAB extraction and the x64 C# packager stubs (`GenericSetupStub.cs`, `GenericPatchStub.cs`).
- **Atomic / backed-up file writes**: INI sanitization and binary PE patching create backups by default before modifying target files, and support `--dry-run` previewing and `--restore`.
- **Clean-room PE/IAT hooking**: `wincompat32.dll` modifies only in-memory Import Address Table slots inside the launched child process and writes no persistent hooks or kernel drivers.

## Threat model

The assets, trust boundaries, threats and their controls are documented in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Read that before reporting: it says
which classes of bug are security bugs here, and which are out of scope.

A crash, a hang, a path escape or a non-atomic write on malformed input **is** a
security bug in this project.

## Supported Versions

Only the latest `1.x` release line on `main` receives fixes.

## Reporting a Vulnerability

If you discover a path-traversal bug, privilege-escalation vector in the stubs/launcher, or unsafe binary parsing issue:

1. **Do not** open a public issue with exploit details.
2. Open a **GitHub Security Advisory** (private vulnerability report) in the repository's **Security** tab.
3. Include affected component, reproduction steps, and minimal test input where possible.
