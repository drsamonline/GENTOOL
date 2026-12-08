"""Validation for the packager configuration files.

A missing key used to surface as ``KeyError: 'source_dir'`` from inside a
library, which reads like a crash rather than "your config is wrong". Everything
here raises :class:`ConfigError` with the file, the key and the expectation.
"""

from __future__ import annotations

import json
import pathlib
from typing import Any, Dict, Iterable


class ConfigError(ValueError):
    """A packaging configuration file is missing or malformed."""


SETUP_REQUIRED = ("app_name", "version", "default_dir", "main_exe", "source_dir")
PATCH_REQUIRED = ("app_name", "default_dir", "marker_exe", "layers")
LAYER_REQUIRED = ("source_dir",)
LAYER_POLICIES = ("update_always", "create_if_missing", "overwrite_if_newer", "never")


def _load(path: pathlib.Path, what: str) -> Dict[str, Any]:
    path = pathlib.Path(path)
    if not path.is_file():
        raise ConfigError(f"{what} not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{what} {path} is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{what} {path} must contain a JSON object")
    return data


def _require(data: Dict[str, Any], keys: Iterable[str], path: pathlib.Path, what: str) -> None:
    missing = [key for key in keys if key not in data]
    if missing:
        raise ConfigError(
            f"{what} {path} is missing required key(s): {', '.join(sorted(missing))}. "
            f"Expected at least: {', '.join(sorted(keys))}."
        )


def _require_str(data: Dict[str, Any], key: str, path: pathlib.Path, what: str) -> str:
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{what} {path}: '{key}' must be a non-empty string, got {type(value).__name__}")
    return value


def load_setup_config(path: pathlib.Path) -> Dict[str, Any]:
    """Load and validate an installer configuration."""
    path = pathlib.Path(path)
    data = _load(path, "setup config")
    _require(data, SETUP_REQUIRED, path, "setup config")
    for key in SETUP_REQUIRED:
        _require_str(data, key, path, "setup config")

    excludes = data.get("exclude_patterns", ["*.bak*", "*.orig", "*.tmp"])
    if not isinstance(excludes, list) or not all(isinstance(p, str) for p in excludes):
        raise ConfigError(
            f"setup config {path}: 'exclude_patterns' must be a list of strings"
        )
    data["exclude_patterns"] = excludes

    # Validate the architecture here rather than at compile time, so a bad value
    # is a config error before anything is built.
    arch = str(data.get("arch", "x64")).strip().lower()
    if arch in ("amd64", "x86_64"):
        arch = "x64"
    if arch in ("i386", "i686", "win32"):
        arch = "x86"
    if arch == "arm64":
        raise ConfigError(
            f"setup config {path}: 'arch' cannot be arm64 - the stubs are .NET Framework "
            f"4.x WinForms and there is no ARM64 build of .NET Framework. Use x64; ARM64 "
            f"Windows runs x64 code under emulation."
        )
    if arch not in ("x64", "x86"):
        raise ConfigError(f"setup config {path}: 'arch' must be 'x64' or 'x86', got {arch!r}")
    data["arch"] = arch

    per_machine = data.get("per_machine", False)
    if not isinstance(per_machine, bool):
        raise ConfigError(
            f"setup config {path}: 'per_machine' must be true or false, got {per_machine!r}"
        )
    data["per_machine"] = per_machine

    split = data.get("split_size")
    if split is not None:
        try:
            split = int(split)
        except (TypeError, ValueError):
            raise ConfigError(f"setup config {path}: 'split_size' must be an integer") from None
        if split < 1024:
            raise ConfigError(f"setup config {path}: 'split_size' must be at least 1024 bytes")
        data["split_size"] = split

    signing = data.get("signing")
    if signing is not None and not isinstance(signing, dict):
        raise ConfigError(f"setup config {path}: 'signing' must be an object")
    return data


def load_patch_config(path: pathlib.Path) -> Dict[str, Any]:
    """Load and validate an in-place patcher configuration."""
    path = pathlib.Path(path)
    data = _load(path, "patch config")
    _require(data, PATCH_REQUIRED, path, "patch config")
    for key in ("app_name", "default_dir", "marker_exe"):
        _require_str(data, key, path, "patch config")

    layers = data["layers"]
    if not isinstance(layers, list) or not layers:
        raise ConfigError(f"patch config {path}: 'layers' must be a non-empty list")
    for index, layer in enumerate(layers):
        if not isinstance(layer, dict):
            raise ConfigError(f"patch config {path}: layers[{index}] must be an object")
        missing = [k for k in LAYER_REQUIRED if k not in layer]
        if missing:
            raise ConfigError(
                f"patch config {path}: layers[{index}] is missing {', '.join(missing)}"
            )
        if not isinstance(layer["source_dir"], str) or not layer["source_dir"].strip():
            raise ConfigError(f"patch config {path}: layers[{index}].source_dir must be a string")
        policy = layer.get("policy", "update_always")
        if policy not in LAYER_POLICIES:
            raise ConfigError(
                f"patch config {path}: layers[{index}].policy must be one of "
                f"{', '.join(LAYER_POLICIES)}; got {policy!r}"
            )

    signing = data.get("signing")
    if signing is not None and not isinstance(signing, dict):
        raise ConfigError(f"patch config {path}: 'signing' must be an object")
    return data


def resolve_dir(base: pathlib.Path, value: str) -> pathlib.Path:
    """Resolve a config path against the config file's own directory."""
    candidate = pathlib.Path(value)
    return candidate if candidate.is_absolute() else (pathlib.Path(base) / candidate).resolve()


__all__ = [
    "ConfigError",
    "LAYER_POLICIES",
    "PATCH_REQUIRED",
    "SETUP_REQUIRED",
    "load_patch_config",
    "load_setup_config",
    "resolve_dir",
]
