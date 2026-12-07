# gentool — UI Design Specification

The design system for the native Win32 GUI (`src/gentool_gui/`), restyled in
place. The shell stays one `rustc`-buildable binary with no runtime, no webview
and no installer — the constraint that makes `gentool-gui.exe` a 5 MB file you
can copy onto a USB stick.

Visual reference: [`assets/ui-mockup.svg`](assets/ui-mockup.svg) — a hand-drawn
vector mockup of the main window at 100% scale, dark theme.

---

## 1. Why restyle rather than replace

The GUI is 1,990 lines of hand-written Win32 with owner-drawn controls. That is
not a liability; it is the reason the binary has no dependencies.

| Option | Verdict |
|---|---|
| Restyle the existing Win32 shell | **Chosen.** Keeps the single binary, the zero-dependency promise and the existing worker/thread plumbing. |
| Webview shell (Tauri-style) | Rejected. Adds a runtime, multiplies binary size, and the tool must run on machines where you are fixing legacy software — often locked-down and offline. |
| egui / iced | Rejected for now. A large rewrite of a working window layer, for a look that still needs the same design work. |

The restyle is therefore additive: a token module, a scaling layer, a navigation
shell, and real result views — over the same `wnd_proc`.

---

## 2. Design tokens

Tokens live in a new `src/gentool_gui/theme.rs`. Nothing in `main.rs` may
contain a raw colour or a raw pixel size after Batch 3.1; a lint test greps for
`0x00[0-9A-Fa-f]{6}` outside `theme.rs` and fails the build.

### 2.1 Colour

Two themes, plus *System* which follows the OS. Accent is read from
`DwmGetColorizationColor` so the app matches the user's Windows accent.

| Token | Dark | Light | Used for |
|---|---|---|---|
| `bg` | `#0F1319` | `#F6F8FA` | Window background |
| `surface` | `#161C24` | `#FFFFFF` | Cards, panels, list background |
| `surface_2` | `#1D252F` | `#F0F3F6` | Hover rows, inputs, sidebar |
| `border` | `#263141` | `#D8DEE6` | 1 px hairlines, card edges |
| `border_strong` | `#33414F` | `#C2CBD6` | Focused input, selected card |
| `text` | `#E6EDF3` | `#1F2328` | Primary text |
| `text_dim` | `#9AA8B8` | `#57606A` | Secondary text, labels |
| `text_muted` | `#6B7A8D` | `#8C959F` | Disabled, timestamps |
| `accent` | `#4C8DFF` | `#0969DA` | Primary button, active nav, links |
| `accent_hover` | `#6BA1FF` | `#1F7AE0` | Hover state |
| `accent_soft` | `#16233A` | `#DDEAFE` | Selected row background, nav pill |
| `ok` | `#3FB950` | `#1A7F37` | Clean result, "safe" |
| `warn` | `#D29922` | `#9A6700` | Moderate finding |
| `danger` | `#F85149` | `#CF222E` | Blocking finding, destructive button |
| `info` | `#58A6FF` | `#0969DA` | Informational finding |
| `log_bg` | `#0B0F14` | `#FBFCFD` | Log pane |
| `log_text` | `#C9D5E3` | `#24292F` | Log text |

Severity → colour is a fixed mapping, used identically in the list, the pills and
the exported HTML report:

| Severity | Token | Pill |
|---|---|---|
| Blocking | `danger` | filled, `danger` at 18% alpha, `danger` text |
| Major | `warn` | filled, `warn` at 18% alpha, `warn` text |
| Moderate | `info` | filled, `info` at 18% alpha, `info` text |
| Minor | `text_dim` | outline only, `text_dim` text |

### 2.2 Type

Segoe UI Variable on Windows 11, Segoe UI on Windows 10, with the existing
Georgia book face kept for the header subtitle only (it is part of the current
identity). Mono is Cascadia Mono, falling back to Consolas.

Sizes are given at 100% scale; multiply by `scale()`.

| Token | Size / line | Weight | Used for |
|---|---|---|---|
| `display` | 28 / 34 | 600 | Page title |
| `title` | 20 / 26 | 600 | Section title, dialog title |
| `heading` | 15 / 20 | 600 | Card heading, column header |
| `body` | 13 / 19 | 400 | Default text, list rows |
| `body_strong` | 13 / 19 | 600 | Emphasised row text, buttons |
| `small` | 11 / 15 | 400 | Labels, help text, status bar |
| `mono` | 12 / 18 | 400 | Log pane, paths, hashes |

Fonts are created once per theme per DPI and cached; `WM_DPICHANGED` recreates
them. `Drop for Theme` calls `DeleteObject` on every `HFONT` and `HBRUSH`
(closes audit finding C9).

### 2.3 Space, radius, elevation

- **Space scale (4 px base):** 4, 8, 12, 16, 24, 32, 48. Nothing else.
- **Radius:** 6 for controls, 10 for cards and panels, 999 for pills.
- **Elevation:** no drop shadows. Depth comes from a 1 px `border` plus a
  one-step surface lift (`bg` → `surface` → `surface_2`). This is what keeps the
  owner-drawn painting cheap and the result crisp at every DPI.
- **Focus ring:** 2 px `accent` inset, never removed, always visible on keyboard
  focus.

---

## 3. Layout

```
┌──────────────────────────────────────────────────────────────────┐
│  ⬛ gentool        Scan  Inspect  Patch  Package  Recipes    ⚙  ◐ │  header 56
├────────────┬─────────────────────────────────────────────────────┤
│  SIDEBAR   │  CONTENT                                            │
│  208 px    │  padding 24                                         │
│            │  ┌───────────────────────────────────────────────┐  │
│  Target    │  │  Scan a legacy application                    │  │
│  ────────  │  │  Find Win10/11 risks before you touch a byte  │  │
│  Folder    │  │                                               │  │
│  Options   │  │  [ C:\LegacyApp                     ] [Browse]│  │
│  Output    │  │  ☑ Dry run   ☑ Backup   Threshold [3200   ]   │  │
│            │  │                                               │  │
│  ────────  │  │  [ Scan ]   [ Export ▾ ]        ⟳ 0 of 148    │  │
│  Recent    │  └───────────────────────────────────────────────┘  │
│  C:\App1   │                                                     │
│  C:\App2   │  ┌── Results ────────────────────── 12 findings ──┐  │
│            │  │ ⛔ Blocking   app.exe   WS_POPUP off-screen    │  │
│            │  │ ⚠  Major      ui.dll    EnableWindow deadlock │  │
│            │  │ ℹ  Moderate   app.ini   Left=64000             │  │
│            │  │                                               │  │
│            │  └───────────────────────────────────────────────┘  │
├────────────┴─────────────────────────────────────────────────────┤
│  Ready · 148 binaries · 12 findings · 2.1 s          [ Log ]     │  status 26
└──────────────────────────────────────────────────────────────────┘
```

- **Minimum window:** 1000 × 680 logical px. Default 1180 × 760.
- **Header:** 56 px. Product mark, five nav items, settings and theme toggle
  right-aligned. Nav items are owner-drawn with a 3 px accent bar on the active
  item, drawn on the bottom edge.
- **Sidebar:** 208 px, collapsible to 56 px icon rail below 1100 px width.
  Sections: *Target*, *Options*, *Output*, then *Recent* (last five targets,
  persisted next to the config).
- **Content:** 24 px padding, cards stack with 16 px gaps.
- **Status bar:** 26 px, permanent. Left: state. Right: the `Log` toggle.

Each of the five nav pages is a task, not a form:

| Page | Contents |
|---|---|
| **Scan** | Target folder, threshold, dry-run/backup, format, Scan, Export |
| **Inspect** | A single PE or directory; arch, ASLR, NX, imports, risk APIs, dialogs |
| **Patch** | Patch spec picker, per-file diff preview, validate → apply, restore |
| **Package** | Installer/patcher tab, config picker, output path, signing block |
| **Recipes** | Hub list, match by SHA-256, apply, dry-run |

---

## 4. Components

### Button

| Variant | Background | Text | Border |
|---|---|---|---|
| Primary | `accent` | white | none |
| Secondary | `surface_2` | `text` | 1 px `border` |
| Ghost | transparent | `text_dim` | none |
| Destructive | `danger` at 14% | `danger` | 1 px `danger` at 40% |

Height 32 (28 compact), radius 6, horizontal padding 16 (12 compact). States:
default, hover (`accent_hover` or `surface_2` lightened 4%), pressed (2% darker,
1 px translate), focused (2 px `accent` ring), disabled (`text_muted`, 40%
opacity, no hover). A button with a running action shows an inline 12 px spinner
and keeps its width.

### Severity pill

Radius 999, height 20, padding 0 8, `small` type, weight 600. Filled variants at
18% alpha of the severity colour with the severity colour as text. The Minor
variant is outline-only. Pills never carry meaning by colour alone — each has a
drawn vector mark (filled circle with a bar for Blocking, filled triangle for
Major, outlined circle for Moderate, small dot for Minor) plus the severity word.
The marks are drawn, not font glyphs, so they survive a missing emoji font and
high-contrast mode.

### Results list

Owner-drawn `ListView` in report mode. Columns: Severity (96), File (flex),
Finding (flex 2), Line/Offset (88, right-aligned). Row height 34. Zebra striping
via `surface` / `surface` + 2%. Hover `surface_2`. Selected `accent_soft` with a
2 px `accent` left bar. Sorting by any column, default severity then file.
Double-click opens the detail pane.

### Detail pane

Slides in from the right, 360 px, `surface`, 1 px `border` left. Contents:
severity pill and title, the file with a copy button, the raw evidence
(offset, expected/actual bytes, dialog coordinates), a one-paragraph explanation
of *why it breaks*, and the exact CLI command that fixes it with a copy button.
The CLI text is the point: the GUI teaches the CLI.

### Input and select

Height 32, radius 6, `surface_2` fill, 1 px `border`, 1 px `border_strong` on
focus plus the 2 px accent ring. Placeholder `text_muted`. Cue banner via
`EM_SETCUEBANNER` (already used). Validation error: 1 px `danger` border and a
`small` `danger` message below, 4 px gap.

### Log pane

`log_bg` fill, `mono` type, 12 px padding. Level-coloured prefixes: `info`
`text_dim`, `ok` `ok`, `warn` `warn`, `error` `danger`. Timestamps in `text_muted`
at 40% width alignment. `Ctrl+C` copies selection; "Copy all" and "Save as…" in
the pane's own 28 px toolbar; a `JSON` toggle shows the last operation's raw
result.

### Progress

Determinate 4 px bar under the card header when a total is known, marquee
otherwise. Cancel is a ghost button to its right, wired to the existing
`cancel_running_job()`. The window stays interactive; the running page's inputs
disable rather than the whole window.

---

## 5. Interaction

| Key | Action |
|---|---|
| `Ctrl+K` | Command palette — every action and subcommand, with its CLI equivalent |
| `Ctrl+O` | Open target |
| `F5` | Re-run the last operation |
| `Esc` | Cancel the running job, else close the palette |
| `Ctrl+C` | Copy the selected result or log selection |
| `Ctrl+E` | Export the current result |
| `Ctrl+1…5` | Jump to a nav page |
| `Tab` / `Shift+Tab` | Traverse in visual order; focus ring always visible |

**Drag and drop.** `DragAcceptFiles` on the main window. A folder starts a Scan;
an `.exe`/`.dll` opens Inspect; a `.json` opens Patch as a spec. The drop
overlay is a 2 px `accent` inset border with the target type named in the centre.

**Empty states.** Every page has one, with the primary action in it. The Scan
page with no target shows the drop hint rather than an empty table.

**Destructive confirmation.** Patch and Package are the only pages that mutate
files. The primary button reads `Validate` until validation passes, then
`Apply`. Applying shows a modal listing exactly which files change, with their
before/after SHA-256 prefixes, and requires an explicit click. Dry-run is on by
default on first run.

---

## 6. DPI and accessibility

- **Per-monitor-v2** awareness via the application manifest
  (`dpiAwareness = PerMonitorV2`). `scale(cx) = MulDiv(cx, dpi, 96)`.
- Every metric in this document is a logical pixel; nothing is drawn at a raw
  value.
- Recreate fonts and brushes on `WM_DPICHANGED`; resize the layout, do not
  bitmap-stretch it.
- Honour `SPI_GETHIGHCONTRAST`: switch to a system-colour theme that uses
  `COLOR_WINDOW`, `COLOR_WINDOWTEXT` and `COLOR_HIGHLIGHT` rather than the
  palette above.
- Minimum contrast: 4.5:1 for body text, 3:1 for large text and UI borders.
  The `text_dim` values above are chosen to clear 4.5:1 on their own surface.
- Never encode state in colour alone: severity pills carry a glyph and a word;
  focus is a ring, not a tint.
- All controls reachable by keyboard; the focus order follows the visual order;
  no custom control may swallow `Tab`.

---

## 7. Build plan

| Batch | Work | Proof |
|---|---|---|
| 3.1 | `theme.rs` tokens, `scale()`, DPI manifest, `Drop for Theme` | Screenshot at 150% with sharp text; GDI handle count flat over 200 theme switches |
| 3.2 | Sidebar shell, five pages, results ListView, detail pane, progress | Full scan of the fixture app driven from the GUI; Cancel stops within 1 s |
| 3.3 | Palette, drag-and-drop, log export, high contrast | `Ctrl+K` reaches every action; drop starts a scan; log saves to file |
| 3.4 | Screenshots at 100% and 150%, wired into README and landing page | Images render in the README and on the Pages site |

A grep-based test enforces the rule that no colour or pixel literal appears
outside `theme.rs`.

---

## 8. What does not change

- One binary, no runtime, no installer, no telemetry.
- The worker-thread model and `WM_APP_LOG` / `WM_APP_DONE` message plumbing.
- The CLI remains the source of truth: every GUI action maps to a subcommand, and
  the GUI shows that subcommand before it runs it.
- The Georgia header subtitle, which is the one piece of the current visual
  identity worth keeping.
