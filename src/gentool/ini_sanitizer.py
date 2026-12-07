"""Sanitize legacy INI files (off-screen coordinates, stale paths, blank lines).

The editor is deliberately conservative: it is line-based, so comments, key
order, spacing around `=`, section order and line endings all survive untouched.
Only a line whose value actually changes is rewritten, and a file with nothing to
fix is not written at all.
"""

import pathlib
import re
import shutil
import time
from typing import Dict, List, Optional, Sequence, Tuple

from .fsutil import atomic_write, make_writable
from .ini_keys import COORD_RE, axis_for, build_matcher

_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


def _detect_newline(text: str) -> str:
    """Return the file's dominant line ending, defaulting to CRLF for INI files.

    Legacy Windows INI files are CRLF, but a file that a modern editor saved as
    LF must not silently become CRLF — that shows up as a whole-file diff in the
    user's source control.
    """
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    if crlf == 0 and lf > 0:
        return "\n"
    if lf > crlf:
        return "\n"
    return "\r\n"


def sanitize_ini_file(
    ini_path: pathlib.Path,
    threshold: int = 3200,
    clamp_x: int = 40,
    clamp_y: int = 80,
    strip_blank_lines: bool = False,
    path_replacements: List[Tuple[str, str]] | None = None,
    extra_keys: Dict[str, str] | None = None,
    sections: Optional[Sequence[str]] = None,
    backup: bool = True,
    dry_run: bool = False,
) -> Dict[str, object]:
    """Repair off-screen window coordinates and stale paths in an INI file.

    ``sections`` restricts coordinate clamping to the named sections. A legacy app
    often has several `[Window]`-like blocks — main window, dialogs, toolbars —
    and clamping `Left` in a section that means something else corrupts it. Path
    replacements are not section-restricted, because a stale path is stale
    wherever it appears.
    """
    if not ini_path.is_file():
        raise FileNotFoundError(f"INI file not found: {ini_path}")

    if extra_keys:
        pattern, lookup = build_matcher(extra_keys)
    else:
        pattern, lookup = COORD_RE, axis_for

    # read_bytes, not read_text: read_text opens in universal-newline mode and
    # translates CRLF to LF before we can see it, which is exactly the state we
    # are trying to preserve.
    raw = ini_path.read_bytes().decode("latin-1", errors="replace")
    newline = _detect_newline(raw)
    had_trailing_newline = raw.endswith(("\n", "\r"))
    raw_lines = raw.splitlines()

    wanted_sections = {s.strip().lower() for s in sections} if sections else None
    out_lines: List[str] = []
    changes: List[str] = []
    current_section: Optional[str] = None

    for ln in raw_lines:
        section_match = _SECTION_RE.match(ln)
        if section_match:
            current_section = section_match.group(1).strip()
            out_lines.append(ln)
            continue

        if strip_blank_lines and not ln.strip():
            changes.append("Removed blank line")
            continue

        updated = ln
        if path_replacements:
            for old_s, new_s in path_replacements:
                if old_s and old_s.lower() in updated.lower():
                    idx = updated.lower().index(old_s.lower())
                    updated = updated[:idx] + new_s + updated[idx + len(old_s) :]
                    changes.append(f"Rewrote path '{old_s}' -> '{new_s}'")

        if wanted_sections is None or (
            current_section is not None and current_section.lower() in wanted_sections
        ):
            m = pattern.match(updated.strip())
            if m:
                key, val = m.group(1), int(m.group(2))
                if abs(val) >= threshold:
                    axis = lookup(key)
                    new_val = clamp_y if axis == "y" else clamp_x
                    where = f" in [{current_section}]" if current_section else ""
                    updated = f"{key}={new_val}"
                    changes.append(f"Clamped {key}={val} -> {new_val}{where}")

        out_lines.append(updated)

    backup_path = None
    if changes and not dry_run:
        if backup:
            stamp = time.strftime("%Y%m%d_%H%M%S")
            backup_path = ini_path.with_name(f"{ini_path.name}.bak_{stamp}")
            shutil.copy2(ini_path, backup_path)
        body = newline.join(out_lines)
        if had_trailing_newline:
            body += newline
        # Legacy installers ship read-only INI files, and os.replace() fails on
        # Windows when the target is read-only. The pre-atomic implementation did
        # a chmod here; this restores that behaviour.
        make_writable(ini_path)
        atomic_write(ini_path, body.encode("latin-1"))

    return {
        "file": str(ini_path),
        "changed": bool(changes),
        "change_count": len(changes),
        "changes": changes,
        "backup": str(backup_path) if backup_path else None,
        "dry_run": dry_run,
        "newline": "CRLF" if newline == "\r\n" else "LF",
    }
