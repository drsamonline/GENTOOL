"""Sanitize legacy INI files (off-screen coordinates, blank lines, and stale paths)."""

import os
import pathlib
import re
import shutil
import time
from typing import Dict, List, Tuple
from .fsutil import atomic_write

COORD_RE = re.compile(
    r"^([A-Za-z0-9_.\-]*(?:Hor|Vert|Left|Top|PosX|PosY|X|Y))\s*=\s*(-?\d+)\s*$",
    re.IGNORECASE,
)


def sanitize_ini_file(
    ini_path: pathlib.Path,
    threshold: int = 3200,
    clamp_x: int = 40,
    clamp_y: int = 80,
    strip_blank_lines: bool = True,
    path_replacements: List[Tuple[str, str]] | None = None,
    backup: bool = True,
    dry_run: bool = False,
) -> Dict[str, object]:
    """Repair off-screen window coordinates and stale paths in an INI file."""
    if not ini_path.is_file():
        raise FileNotFoundError(f"INI file not found: {ini_path}")

    raw_lines = ini_path.read_text(encoding="latin-1", errors="replace").splitlines()
    out_lines: List[str] = []
    changes: List[str] = []

    for ln in raw_lines:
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

        m = COORD_RE.match(updated.strip())
        if m:
            key, val = m.group(1), int(m.group(2))
            if abs(val) >= threshold:
                is_vert = key.lower().endswith(("vert", "top", "posy", "y"))
                new_val = clamp_y if is_vert else clamp_x
                updated = f"{key}={new_val}"
                changes.append(f"Clamped {key}={val} -> {new_val}")

        out_lines.append(updated)

    backup_path = None
    if changes and not dry_run:
        if backup:
            stamp = time.strftime("%Y%m%d_%H%M%S")
            backup_path = ini_path.with_name(f"{ini_path.name}.bak_{stamp}")
            shutil.copy2(ini_path, backup_path)
        try:
            os.chmod(ini_path, 0o666)
        except OSError:
            pass
        atomic_write(ini_path, ("\r\n".join(out_lines) + "\r\n").encode("latin-1"))

    return {
        "file": str(ini_path),
        "changed": bool(changes),
        "change_count": len(changes),
        "changes": changes,
        "backup": str(backup_path) if backup_path else None,
        "dry_run": dry_run,
    }
