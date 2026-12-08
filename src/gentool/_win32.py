"""Lazy Windows API access.

Importing this module is safe on every platform. Windows DLLs are resolved the
first time they are actually used, so ``import gentool``, ``gentool --version``
and the pure-Python PE / cabinet / INI commands all work on Linux, macOS and in
containers, while a Windows-only code path still fails with a clear message
instead of an ``AttributeError`` from ``ctypes``.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import sys
from typing import Any

IS_WINDOWS = sys.platform == "win32"

#: Commands that need nothing from Windows and are therefore safe to advertise
#: everywhere. Every one of these is pure Python byte manipulation.
PORTABLE_COMMANDS = (
    "apply-profile",
    "apply-recipe",
    "audit-deps",
    "build-shim",
    "detect-archive",
    "diff-pe",
    "extract-sfx",
    "find-caves",
    "inject-cave",
    "inspect-pe",
    "is5-list",
    "is6-extract",
    "is6-list",
    "list-recipes",
    "match-recipe",
    "msi-list",
    "patch-dialog",
    "patch-pe",
    "sanitize-ini",
    "scan",
    "scan-diff",
    "shim-ini",
    "shim-log",
    "sxs-manifest",
    "synthesize-manifest",
    "triage-dmp",
    "undo",
)

#: Commands that call the Windows API or a Windows-only toolchain. Off Windows
#: they raise :func:`require_windows` instead of failing with a traceback.
WINDOWS_ONLY_COMMANDS = (
    "build-installer",   # needs a Windows C# compiler
    "build-patcher",     # needs a Windows C# compiler
    "create-shim-shortcut",  # IShellLinkW COM
    "trace-ui",          # user32!EnumWindows, polled
    "verify-ui",         # user32!EnumWindows
)


def require_windows(what: str) -> None:
    """Raise a clear, actionable error when a Windows-only path is entered."""
    if IS_WINDOWS:
        return
    raise RuntimeError(
        f"{what} requires Windows; this process is running on {sys.platform}. "
        "Portable commands that need no Windows API: "
        + ", ".join(PORTABLE_COMMANDS)
        + "."
    )


class LazyDLL:
    """A ``ctypes.WinDLL`` handle that is loaded on first attribute access."""

    __slots__ = ("_name", "_use_last_error", "_handle")

    def __init__(self, name: str, use_last_error: bool = False) -> None:
        self._name = name
        self._use_last_error = use_last_error
        self._handle: Any = None

    def _resolve(self) -> Any:
        if self._handle is None:
            require_windows(f"loading {self._name}.dll")
            self._handle = ctypes.WinDLL(self._name, use_last_error=self._use_last_error)
        return self._handle

    def __getattr__(self, item: str) -> Any:
        # __slots__ covers the private names, so anything else is a DLL export.
        return getattr(self._resolve(), item)

    def __bool__(self) -> bool:
        return True

    def __repr__(self) -> str:
        return f"LazyDLL({self._name!r})"


class LazyFuncType:
    """``ctypes.WINFUNCTYPE(...)``, deferred until a callback is actually built.

    ``ctypes.WINFUNCTYPE`` does not exist off Windows, so it cannot be evaluated
    at import time. Call sites keep the familiar ``WNDENUMPROC(callback)`` shape.
    """

    __slots__ = ("_argtypes",)

    def __init__(self, *argtypes: Any) -> None:
        self._argtypes = argtypes

    def __call__(self, *args: Any) -> Any:
        require_windows("registering a Win32 callback")
        proto = ctypes.WINFUNCTYPE(*self._argtypes)
        return proto(*args)

    def __repr__(self) -> str:
        return "LazyFuncType()"


#: Shared, lazily-resolved handles. Cheap to import, loaded once on first use.
USER32 = LazyDLL("user32")
KERNEL32 = LazyDLL("kernel32")
OLE32 = LazyDLL("ole32", use_last_error=True)
SHELL32 = LazyDLL("shell32")

__all__ = [
    "IS_WINDOWS",
    "PORTABLE_COMMANDS",
    "WINDOWS_ONLY_COMMANDS",
    "KERNEL32",
    "LazyDLL",
    "LazyFuncType",
    "OLE32",
    "SHELL32",
    "USER32",
    "require_windows",
    "wt",
]
