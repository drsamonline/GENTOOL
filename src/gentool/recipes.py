"""Metadata-only application compatibility recipe hub.

A recipe describes how to rehabilitate one *known* legacy application build. It is
pure metadata - PE SHA-256 fingerprints, shim toggle values and INI clamp settings -
so a hub of recipes can be reviewed, versioned and shared without redistributing
proprietary binaries, absolute paths or machine-specific state.

The validator is the security boundary for a community hub: it rejects absolute
paths, parent-directory traversal, embedded base64/PE payloads and oversized
metadata strings, so a hosted recipe cannot smuggle a binary or point a tool at a
path outside the user's chosen target directory.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from .fsutil import atomic_write, make_writable
import re
from typing import Any, Dict, Iterable, List

from . import ini_sanitizer

RECIPE_SCHEMA_VERSION = 1

# Every toggle understood by `wincompat32.dll` (see docs/RUNTIME_SHIM.md).
SHIM_FLAGS = (
    "FixEnableWindow",
    "FixOffscreenCoords",
    "FixHiddenOwner",
    "FixPopupZOrder",
    "FixModelessEsc",
    "SpoofWin7",
    "DpiAware",
    "ScreenMetrics",
    "RegistryHKCU",
)

REQUIRED_KEYS = {"schema", "id", "name", "targets", "remediation"}
OPTIONAL_KEYS = {
    "description",
    "vendor",
    "product",
    "version",
    "references",
    "license",
    "notes",
}
KNOWN_KEYS = REQUIRED_KEYS | OPTIONAL_KEYS

TARGET_KEYS = {"file", "sha256", "size", "machine"}
REMEDIATION_KEYS = {"shim", "ini"}
INI_KEYS = {"pattern", "threshold", "clamp_x", "clamp_y"}
MACHINES = ("x86", "x64")

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]{1,2})")
_TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)

# Keys that only make sense for an embedded binary blob.
_PAYLOAD_KEYS = {"payload", "binary", "binaries", "blob", "blobs", "base64", "bytes", "data"}
_MAX_METADATA_STRING = 4096


def _walk(obj: Any, location: str = "$") -> Iterable[tuple[str, str | None, Any]]:
    """Yield (location, dict key or None, value) for every node in the document."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{location}.{key}"
            yield child, str(key), value
            yield from _walk(value, child)
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            child = f"{location}[{index}]"
            yield child, None, value
            yield from _walk(value, child)


def _is_relative_file(value: str) -> bool:
    if not value or _ABS_PATH_RE.match(value) or _TRAVERSAL_RE.search(value):
        return False
    return True


def validate_recipe(data: Any) -> Dict[str, Any]:
    """Return {"ok": bool, "errors": [...], "warnings": [...]} for a parsed recipe."""
    errors: List[str] = []
    warnings: List[str] = []

    if not isinstance(data, dict):
        return {"ok": False, "errors": ["recipe must be a JSON object"], "warnings": []}

    for key in sorted(REQUIRED_KEYS - set(data)):
        errors.append(f"missing required key '{key}'")
    for key in sorted(set(data) - KNOWN_KEYS):
        warnings.append(f"unknown recipe key '{key}' (ignored)")

    schema = data.get("schema")
    if not isinstance(schema, int) or isinstance(schema, bool):
        errors.append("'schema' must be the integer 1")
    elif schema != RECIPE_SCHEMA_VERSION:
        errors.append(f"unsupported schema {schema}; this gentool understands {RECIPE_SCHEMA_VERSION}")

    recipe_id = data.get("id")
    if not isinstance(recipe_id, str) or not _ID_RE.match(recipe_id):
        errors.append("'id' must be a lowercase slug matching [a-z0-9][a-z0-9._-]{1,63}")

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("'name' must be a non-empty string")
    if "description" in data and not isinstance(data["description"], str):
        errors.append("'description' must be a string")

    # Targets: the PE fingerprints a recipe applies to.
    targets = data.get("targets")
    if not isinstance(targets, list) or not targets:
        errors.append("'targets' must be a non-empty list")
    else:
        digests = []
        for index, target in enumerate(targets):
            where = f"targets[{index}]"
            if not isinstance(target, dict):
                errors.append(f"{where} must be an object")
                continue
            for key in sorted(set(target) - TARGET_KEYS):
                warnings.append(f"{where}: unknown key '{key}' (ignored)")
            digest = target.get("sha256")
            if not isinstance(digest, str) or not _SHA256_RE.match(digest):
                errors.append(f"{where}.sha256 must be 64 lowercase hex characters")
            else:
                digests.append(digest)
            if "file" in target:
                file_name = target["file"]
                if not isinstance(file_name, str) or not _is_relative_file(file_name):
                    errors.append(f"{where}.file must be a relative path inside the target directory")
            if "size" in target and (not isinstance(target["size"], int) or target["size"] < 0):
                errors.append(f"{where}.size must be a non-negative integer")
            machine = target.get("machine")
            if machine is not None and machine not in MACHINES:
                errors.append(f"{where}.machine must be one of {list(MACHINES)}")
        if len(digests) != len(set(digests)):
            warnings.append("duplicate sha256 entries in 'targets'")

    # Remediation: shim toggles and optional INI clamp.
    remediation = data.get("remediation")
    if not isinstance(remediation, dict):
        errors.append("'remediation' must be an object")
    else:
        for key in sorted(set(remediation) - REMEDIATION_KEYS):
            warnings.append(f"remediation: unknown key '{key}' (ignored)")
        shim = remediation.get("shim")
        if shim is not None:
            if not isinstance(shim, dict) or not shim:
                errors.append("remediation.shim must be a non-empty object of boolean flags")
            else:
                for flag, value in shim.items():
                    if flag not in SHIM_FLAGS:
                        errors.append(
                            f"remediation.shim.{flag} is not a shim flag; known: {list(SHIM_FLAGS)}"
                        )
                    elif not isinstance(value, bool):
                        errors.append(f"remediation.shim.{flag} must be true or false")
        ini = remediation.get("ini")
        if ini is not None:
            if not isinstance(ini, dict):
                errors.append("remediation.ini must be an object")
            else:
                for key in sorted(set(ini) - INI_KEYS):
                    warnings.append(f"remediation.ini: unknown key '{key}' (ignored)")
                pattern = ini.get("pattern", "*.ini")
                if not isinstance(pattern, str) or not pattern or _ABS_PATH_RE.match(pattern) \
                        or _TRAVERSAL_RE.search(pattern):
                    errors.append("remediation.ini.pattern must be a relative glob")
                for key in ("threshold", "clamp_x", "clamp_y"):
                    if key in ini and (not isinstance(ini[key], int) or isinstance(ini[key], bool)):
                        errors.append(f"remediation.ini.{key} must be an integer")
        if shim is None and ini is None:
            warnings.append("remediation declares neither 'shim' nor 'ini'")

    references = data.get("references")
    if references is not None:
        if not isinstance(references, list) or not all(isinstance(r, str) for r in references):
            errors.append("'references' must be a list of strings")
        else:
            for ref in references:
                if not _URL_RE.match(ref):
                    errors.append(f"reference '{ref}' must be an http(s) URL")

    # Whole-document safety scan: no absolute paths, traversal or embedded binaries.
    for location, key, value in _walk(data):
        if key is not None:
            if key.lower() in _PAYLOAD_KEYS:
                errors.append(f"{location}: recipes must not embed binary payloads ('{key}')")
            if key.lower() != "sha256" and isinstance(value, str) and _ABS_PATH_RE.match(value):
                errors.append(f"{location}: absolute paths are not allowed ('{value}')")
        if isinstance(value, str):
            if _ABS_PATH_RE.match(value):
                errors.append(f"{location}: absolute paths are not allowed ('{value}')")
            if _TRAVERSAL_RE.search(value):
                errors.append(f"{location}: parent-directory traversal ('..') is not allowed")
            if len(value) > _MAX_METADATA_STRING:
                errors.append(f"{location}: string is too long for metadata (possible embedded payload)")
            elif value.startswith("MZ") and len(value) > 64:
                errors.append(f"{location}: looks like an embedded PE binary; recipes carry metadata only")
            elif value.startswith("TVqQ"):
                errors.append(f"{location}: looks like base64-encoded PE data; recipes carry metadata only")

    # De-duplicate while keeping order (multiple checks can flag the same node).
    seen = set()
    unique_errors = [e for e in errors if not (e in seen or seen.add(e))]
    return {"ok": not unique_errors, "errors": unique_errors, "warnings": warnings}


def load_recipe(recipe_path: pathlib.Path) -> Dict[str, Any]:
    """Load a recipe file and fail loudly if it does not validate."""
    recipe_path = pathlib.Path(recipe_path)
    try:
        data = json.loads(recipe_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"Recipe not found: {recipe_path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in recipe {recipe_path}: {exc}") from None
    report = validate_recipe(data)
    if not report["ok"]:
        raise ValueError(f"Invalid recipe {recipe_path}: " + "; ".join(report["errors"]))
    return data


def file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with pathlib.Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def match_recipe(recipe: Dict[str, Any], exe_path: pathlib.Path) -> Dict[str, Any]:
    """Compare an executable's SHA-256 against every fingerprint in a recipe."""
    exe_path = pathlib.Path(exe_path)
    if not exe_path.is_file():
        raise FileNotFoundError(f"executable not found: {exe_path}")
    digest = file_sha256(exe_path)
    matched = next((t for t in recipe.get("targets", []) if t.get("sha256") == digest), None)
    return {
        "exe": str(exe_path),
        "sha256": digest,
        "matched": matched is not None,
        "target_file": (matched or {}).get("file"),
        "target_machine": (matched or {}).get("machine"),
    }


def scan_hub(hub_dir: pathlib.Path) -> Dict[str, Any]:
    """Load, validate and summarise every recipe in a hub directory."""
    hub_dir = pathlib.Path(hub_dir)
    if not hub_dir.is_dir():
        raise NotADirectoryError(f"Recipe hub not found: {hub_dir}")

    rows: List[Dict[str, Any]] = []
    for path in sorted(hub_dir.rglob("*.json")):
        # schema.json documents the format; it is not itself a recipe.
        if path.name.startswith((".", "_")) or path.name == "schema.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            rows.append({"path": str(path), "ok": False, "errors": [str(exc)]})
            continue
        report = validate_recipe(data)
        rows.append(
            {
                "path": str(path),
                "file": path.name,
                "ok": report["ok"],
                "errors": report["errors"],
                "warnings": report["warnings"],
                "id": data.get("id") if isinstance(data, dict) else None,
                "name": data.get("name") if isinstance(data, dict) else None,
                "product": data.get("product") if isinstance(data, dict) else None,
                "targets": [
                    str(t.get("sha256", ""))[:16]
                    for t in (data.get("targets") or [])
                    if isinstance(t, dict)
                ],
            }
        )

    valid = sum(1 for r in rows if r.get("ok"))
    return {
        "hub": str(hub_dir),
        "recipes": rows,
        "counts": {"recipes": len(rows), "valid": valid, "invalid": len(rows) - valid},
        "ok": valid == len(rows),
    }


def shim_ini_text(flags: Dict[str, bool]) -> str:
    """Render a `wincompat.ini` body for the given toggle values."""
    ordered = [f for f in SHIM_FLAGS if f in flags]
    lines = ["; Generated by gentool apply-recipe", "[shim]"]
    lines += [f"{flag}={'1' if flags[flag] else '0'}" for flag in ordered]
    return "\n".join(lines) + "\n"


def apply_recipe(
    recipe_path: pathlib.Path,
    target_dir: pathlib.Path,
    *,
    exe: pathlib.Path | None = None,
    force: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Apply a recipe's shim toggles and INI clamp to one application directory.

    The recipe's SHA-256 fingerprint must match the target executable unless
    ``force`` is set, so a recipe for a different build is never applied by accident.
    """
    recipe = load_recipe(recipe_path)
    target_dir = pathlib.Path(target_dir).resolve()
    if not target_dir.is_dir():
        raise NotADirectoryError(f"Target directory not found: {target_dir}")

    if exe is not None:
        exe_path = pathlib.Path(exe).resolve()
    else:
        declared = [t.get("file") for t in recipe["targets"] if t.get("file")]
        if not declared:
            raise ValueError("recipe does not name a target file; pass the executable explicitly")
        exe_path = (target_dir / str(declared[0])).resolve()

    if not exe_path.is_file():
        raise FileNotFoundError(f"target executable not found: {exe_path}")
    if not exe_path.is_relative_to(target_dir):
        raise ValueError(f"target executable is outside {target_dir}: {exe_path}")

    match = match_recipe(recipe, exe_path)
    if not match["matched"] and not force:
        raise ValueError(
            f"SHA-256 mismatch for {exe_path.name}: recipe expects "
            + ", ".join(t["sha256"] for t in recipe["targets"])
            + f" but the file hashes to {match['sha256']} (use force to override)"
        )

    remediation = recipe.get("remediation", {})
    actions: List[Dict[str, Any]] = []
    warnings: List[str] = []

    shim = remediation.get("shim") or {}
    if shim:
        ini_path = exe_path.parent / "wincompat.ini"
        text = shim_ini_text(shim)
        if ini_path.exists() and not force:
            raise FileExistsError(f"{ini_path} already exists (use force to overwrite)")
        if not dry_run:
            make_writable(ini_path)
            atomic_write(ini_path, text.replace("\n", "\r\n").encode("utf-8"))
        actions.append(
            {
                "action": "shim-config",
                "status": "planned" if dry_run else "ok",
                "file": str(ini_path),
                "flags": dict(shim),
            }
        )

    ini_cfg = remediation.get("ini") or {}
    if ini_cfg:
        pattern = str(ini_cfg.get("pattern", "*.ini"))
        clamped = []
        for ini_file in sorted(target_dir.rglob(pattern)):
            if not ini_file.is_file() or ini_file.name == "wincompat.ini":
                continue
            try:
                clamped.append(
                    ini_sanitizer.sanitize_ini_file(
                        ini_file,
                        threshold=int(ini_cfg.get("threshold", 3200)),
                        clamp_x=int(ini_cfg.get("clamp_x", 40)),
                        clamp_y=int(ini_cfg.get("clamp_y", 80)),
                        backup=True,
                        dry_run=dry_run,
                    )
                )
            except OSError as exc:
                warnings.append(f"{ini_file}: {exc}")
        actions.append(
            {
                "action": "ini-clamp",
                "status": "planned" if dry_run else "ok",
                "files": len(clamped),
                "changed": sum(1 for r in clamped if r.get("changed")),
            }
        )

    return {
        "ok": True,
        "recipe": recipe.get("id"),
        "name": recipe.get("name"),
        "target": str(exe_path),
        "sha256": match["sha256"],
        "verified": match["matched"],
        "dry_run": dry_run,
        "actions": actions,
        "warnings": warnings,
    }
