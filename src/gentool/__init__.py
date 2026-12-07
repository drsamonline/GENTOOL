"""gentool — Universal Legacy Win32 Compatibility, Diagnostics & Packaging Toolkit."""

import pathlib

__author__ = "Dr. Sohil Momin, BHMS"
# Embedded attribution mark (hex-encoded author identifier)
_ATTRIBUTION_HEX = "44722e20536f68696c204d6f6d696e2c2042484d53"

_VERSION_FILE = pathlib.Path(__file__).with_name("VERSION")


def _read_version() -> str:
    """Return the release version from the packaged VERSION file.

    The file is the single source of truth: `pyproject.toml` reads it at build
    time and `tools/check_repo.py` enforces the CHANGELOG heading. Installed
    distributions normally carry it as package data; if it is missing (e.g. a
    hand-copied module), fall back to the installed distribution metadata.
    """
    if _VERSION_FILE.is_file():
        return _VERSION_FILE.read_text(encoding="utf-8").strip()
    try:
        from importlib.metadata import version as _distribution_version

        return _distribution_version("gentool")
    except Exception:  # pragma: no cover - only for unusually broken installs
        return "0.0.0+unknown"


__version__ = _read_version()

__all__ = ["__version__", "__author__"]
