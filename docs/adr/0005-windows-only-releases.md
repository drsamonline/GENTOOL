# 0005 — Releases are Windows x64 only

**Status:** Accepted · 2026-12-08

## Context

After the platform work, 27 of 32 commands run on any operating system. The
natural next step is to publish a platform-neutral wheel on PyPI and let Linux and
macOS users install it.

## Decision

Releases are Windows x64 only. The release workflow refuses a non-Windows runner,
and PyPI publishing is disabled.

## Why

A tool advertised on PyPI is advertised to everyone. A Linux user who installs it
and finds `verify-ui`, `trace-ui`, `create-shim-shortcut`, `build-installer` and
`build-patcher` unusable has been misled by the packaging, not by the code.

The portable zip is the honest artifact: it is a Windows toolkit, packaged as
one.

## Cost

- A build server that could genuinely use the 27 portable commands must install
  from source or the zip rather than from PyPI.
- No `pip install gentool` for anyone, including Windows users, unless the wheel
  is taken from the GitHub release.
- Distribution is narrower than it needs to be.

## Consequences

[../PLATFORM_SUPPORT.md](../PLATFORM_SUPPORT.md) states the split precisely, and a
test asserts the classification is complete. If this decision is revisited, the
step to restore is commented out in the release workflow with the reason attached.
