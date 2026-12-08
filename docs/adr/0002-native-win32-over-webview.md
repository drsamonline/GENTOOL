# 0002 — Native Win32 GUI, not a webview

**Status:** Accepted · 2026-12-08

## Context

The desktop studio needs to look like something from this decade. The obvious
route is a webview shell — Tauri, WebView2, Electron — where the UI is HTML and
CSS.

## Decision

The GUI is written against the Win32 API directly, in Rust, compiled by `rustc`
into one ~5 MB executable with no runtime and no installer.

## Why

The users are running gentool on a machine that is already broken. That machine
may have no WebView2 runtime, an ancient .NET, and an IT policy that blocks
installs. "It needs the WebView2 Evergreen runtime" is a failure mode this tool
cannot afford, because the tool exists to fix machines in exactly that state.

A single executable copied onto a USB stick always works.

## Cost

- Every control is custom-drawn. A button is a `CreateWindowExW` plus a paint
  handler, not a `<button>`.
- Layout is arithmetic, not flexbox. The current layout is fixed-pixel and scaled
  by one DPI factor.
- The design surface is much smaller: no CSS, no transitions worth the code.
- It cannot be styled by anyone who knows CSS but not Win32.

## Consequences

The visual ceiling is lower and the effort per screen is higher. The UI design
system in [../UI-DESIGN.md](../UI-DESIGN.md) exists partly to compensate: tokens
and spacing rules substitute for the framework that is not there.
