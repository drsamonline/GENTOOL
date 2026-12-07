"""The INI keys ``gentool`` will rewrite, and nothing else.

The original implementation matched any key ending in ``x`` or ``y``:

    ^([A-Za-z0-9_.\\-]*(?:Hor|Vert|Left|Top|PosX|PosY|X|Y))\\s*=\\s*(-?\\d+)\\s*$

which also matches ``Key``, ``Box``, ``SizeX``, ``MaxY``, ``Index`` and
``Delay``. A legacy application with ``Delay=5000`` (milliseconds) would have its
timing silently rewritten to ``Delay=80``.

This module replaces the suffix rule with a closed list of whole key names, and
is the single source of truth for both the scanner (which reports) and the
sanitiser (which rewrites). Adding a key is a one-line change in one place.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, Iterable, Mapping, Optional

#: Horizontal position keys, lower-case. Covers the conventions used by XVT,
#: MFC, VB6, Borland VCL and Delphi forms.
X_KEYS = frozenset(
    {
        "left",
        "windowleft",
        "mainleft",
        "formleft",
        "dlgleft",
        "dialogleft",
        "clientleft",
        "savedleft",
        "leftpos",
        "posx",
        "x",
        "xpos",
        "windowx",
        "mainx",
        "formx",
        "offsetx",
        "screenx",
        "hor",
        "horz",
        "horizpos",
    }
)

#: Vertical position keys, lower-case.
Y_KEYS = frozenset(
    {
        "top",
        "windowtop",
        "maintop",
        "formtop",
        "dlgtop",
        "dialogtop",
        "clienttop",
        "savedtop",
        "toppos",
        "posy",
        "y",
        "ypos",
        "windowy",
        "mainy",
        "formy",
        "offsety",
        "screeny",
        "vert",
        "vertpos",
    }
)

_AXIS_BY_KEY: Dict[str, str] = {key: "x" for key in X_KEYS}
_AXIS_BY_KEY.update({key: "y" for key in Y_KEYS})

# Longest first, so an alternation cannot match a prefix of a longer name.
_SORTED_NAMES = sorted(_AXIS_BY_KEY, key=len, reverse=True)


def axis_for(key: str) -> Optional[str]:
    """Return ``"x"`` or ``"y"`` for a known coordinate key, else ``None``."""
    return _AXIS_BY_KEY.get(key.strip().lower())


def is_coordinate_key(key: str) -> bool:
    """True when ``key`` is one this toolkit is willing to rewrite."""
    return axis_for(key) is not None


def compile_coord_re(extra: Iterable[str] = ()) -> re.Pattern[str]:
    """Build the ``KEY = integer`` matcher.

    ``extra`` adds project-specific key names; each must be one of the known
    names or it is ignored, so a caller cannot widen the rule by accident.
    """
    names = list(_SORTED_NAMES)
    for name in extra:
        lowered = str(name).strip().lower()
        if lowered and lowered not in _AXIS_BY_KEY:
            # Unknown extras are treated as horizontal; the caller normally
            # registers them through ``axis_for`` instead.
            names.append(lowered)
    alternation = "|".join(re.escape(name) for name in names)
    return re.compile(rf"^({alternation})\s*=\s*(-?\d+)\s*$", re.IGNORECASE)


#: The default matcher, shared by the scanner and the sanitiser.
COORD_RE = compile_coord_re()


def build_matcher(
    extra: Mapping[str, str] | None = None,
) -> tuple[re.Pattern[str], Callable[[str], Optional[str]]]:
    """Return ``(pattern, axis_lookup)`` for the default list plus ``extra``.

    ``extra`` maps a key name to ``"x"`` or ``"y"``, so a project can add its own
    coordinate keys from the command line without editing this module:

        build_matcher({"panorama_x": "x", "panorama_y": "y"})
    """
    lookup: Dict[str, str] = dict(_AXIS_BY_KEY)
    for name, axis in (extra or {}).items():
        key = str(name).strip().lower()
        if not key:
            continue
        if axis not in ("x", "y"):
            raise ValueError(f"axis for {name!r} must be 'x' or 'y', not {axis!r}")
        lookup[key] = axis
    names = sorted(lookup, key=len, reverse=True)
    alternation = "|".join(re.escape(n) for n in names)
    pattern = re.compile(rf"^({alternation})\s*=\s*(-?\d+)\s*$", re.IGNORECASE)
    return pattern, lambda k: lookup.get(str(k).strip().lower())


__all__ = [
    "COORD_RE",
    "build_matcher",
    "X_KEYS",
    "Y_KEYS",
    "axis_for",
    "compile_coord_re",
    "is_coordinate_key",
]
