# Architecture decision records

One file per decision that would otherwise be re-argued. Each records the
context, the decision, and what it costs — because a decision without a stated
cost is a preference.

| # | Decision | Status |
|---|---|---|
| [0001](0001-zero-runtime-dependencies.md) | One runtime dependency, `pefile` | Accepted |
| [0002](0002-native-win32-over-webview.md) | Native Win32 GUI, not a webview | Accepted |
| [0003](0003-metadata-only-recipes.md) | Recipes carry metadata, never code | Accepted |
| [0004](0004-polyform-noncommercial.md) | PolyForm Noncommercial 1.0.0 | Accepted |
| [0005](0005-windows-only-releases.md) | Releases are Windows x64 only | Accepted |
| [0006](0006-two-phase-patching.md) | Patching validates everything, then writes | Accepted |

## Adding one

Copy the shape of an existing record. Keep it under a page. The "Cost" section is
not optional: if a decision has no downside worth writing down, it did not need a
record.
