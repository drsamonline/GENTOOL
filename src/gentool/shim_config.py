"""Validate a `wincompat.ini` before the shim DLL has to parse it.

The shim reads this file from inside the injected process, in hand-written
machine code, at `DLL_PROCESS_ATTACH`. It cannot report a problem to anyone: an
unrecognised key is ignored, a bad value falls back to the default, and the app
just behaves unexpectedly.

This module applies the same rules the shim applies, in Python, so a typo can be
found before deployment instead of being debugged through a misbehaving legacy
application.
"""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Tuple

#: Every key the shim understands, with its default and what it controls.
#: Order matches docs/RUNTIME_SHIM.md.
SHIM_KEYS: Dict[str, Tuple[bool, str]] = {
    "FixEnableWindow": (True, "Top-level modal-disable guard (EnableWindow)"),
    "FixOffscreenCoords": (True, "Off-screen clamping (CreateWindowEx, MoveWindow, SetWindowPos)"),
    "FixHiddenOwner": (True, "Hidden-owner popup fallback (GetLastActivePopup)"),
    "FixPopupZOrder": (False, "Adds SWP_NOACTIVATE when a #32770 panel is repositioned"),
    "FixModelessEsc": (False, "Swallows Esc in modeless #32770 dialogs whose owner is still enabled"),
    "Telemetry": (False, "Appends one JSONL record per interception"),
    "SpoofWin7": (False, "GetVersion/GetVersionEx report 6.1.7601"),
    "DpiAware": (False, "SetProcessDPIAware returns TRUE without opting in"),
    "ScreenMetrics": (False, "Legacy 1024x768 screen metrics"),
    "RegistryHKCU": (False, "HKLM\\Software to HKCU\\Software redirect"),
}

#: Lower-case lookup, because the shim's parser is case-insensitive.
_KEYS_LOWER = {name.lower(): name for name in SHIM_KEYS}

_TRUE = {"1", "t", "true", "y", "yes", "on"}
_FALSE = {"0", "f", "false", "n", "no", "off"}

_PAIR_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(\S+)\s*$")
_SECTION_RE = re.compile(r"^\s*\[[^\]]*\]\s*$")


def parse_bool(value: str) -> Optional[bool]:
    """Interpret a shim flag value the way the DLL does, or ``None`` if invalid."""
    lowered = value.strip().lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    return None


def parse_shim_ini(text: str) -> Dict[str, object]:
    """Parse and validate a `wincompat.ini` body.

    Returns ``{values, unknown, invalid, errors}``:

    - ``values``  — every recognised key mapped to its effective boolean
    - ``unknown`` — ``(line, key)`` pairs the shim would silently ignore
    - ``invalid`` — ``(line, key, value)`` triples whose value is not a flag
    - ``errors``  — lines that are neither blank, a comment, a section nor a pair
    """
    values: Dict[str, bool] = {}
    unknown: List[Tuple[int, str]] = []
    invalid: List[Tuple[int, str, str]] = []
    errors: List[str] = []

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        if _SECTION_RE.match(line):
            continue

        match = _PAIR_RE.match(raw)
        if not match:
            errors.append(f"line {number}: not a Key=Value pair: {raw.strip()!r}")
            continue

        key, value = match.group(1), match.group(2)
        canonical = _KEYS_LOWER.get(key.lower())
        if canonical is None:
            unknown.append((number, key))
            continue

        parsed = parse_bool(value)
        if parsed is None:
            invalid.append((number, canonical, value))
            continue
        values[canonical] = parsed

    return {"values": values, "unknown": unknown, "invalid": invalid, "errors": errors}


def effective_flags(parsed: Dict[str, object]) -> Dict[str, bool]:
    """The full flag set after defaults, in documented order."""
    values = parsed.get("values") or {}
    return {name: bool(values.get(name, default)) for name, (default, _) in SHIM_KEYS.items()}


def validate_shim_ini(path: pathlib.Path) -> Dict[str, object]:
    """Validate a `wincompat.ini` on disk and report what the shim would do."""
    path = pathlib.Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"wincompat.ini not found: {path}")
    text = path.read_bytes().decode("latin-1", errors="replace")
    parsed = parse_shim_ini(text)
    problems = len(parsed["unknown"]) + len(parsed["invalid"]) + len(parsed["errors"])
    return {
        "file": str(path),
        "ok": problems == 0,
        "recognised": len(parsed["values"]),
        "unknown": [{"line": n, "key": k} for n, k in parsed["unknown"]],
        "invalid": [{"line": n, "key": k, "value": v} for n, k, v in parsed["invalid"]],
        "errors": parsed["errors"],
        "flags": effective_flags(parsed),
    }


def render_shim_ini(flags: Optional[Dict[str, bool]] = None, *, only_non_default: bool = True) -> str:
    """Render a commented `wincompat.ini` for the given flags."""
    resolved = {name: (flags or {}).get(name, default) for name, (default, _) in SHIM_KEYS.items()}
    lines = [
        "; wincompat.ini - place beside the target .exe",
        "; Read by wincompat32.dll at DLL_PROCESS_ATTACH.",
        "; Parsing is case-insensitive; 1/t/T/y/Y is on, 0/f/F/n/N is off.",
        "",
        "[shim]",
    ]
    for name, (default, description) in SHIM_KEYS.items():
        value = resolved[name]
        if only_non_default and value == default:
            continue
        lines.append(f"; {description}")
        lines.append(f"{name}={1 if value else 0}")
    if len(lines) == 5:
        lines.append("; every key is at its default")
    return "\n".join(lines) + "\n"


__all__ = [
    "SHIM_KEYS",
    "effective_flags",
    "parse_bool",
    "parse_shim_ini",
    "render_shim_ini",
    "validate_shim_ini",
]
