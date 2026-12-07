"""Declarative compatibility profile runner: one recipe, many remediation steps.

A profile is a small JSON document (never a proprietary binary) that describes what to
scan, which INI files to clamp, which PE patch spec to apply, and which launcher shortcut
to create for a legacy application.
"""

import json
import pathlib
from typing import Any, Dict, List

from . import ini_sanitizer, pe_patcher, scanner, shortcut

PROFILE_KEYS = {"name", "description", "version", "scan", "ini", "patch", "shortcut"}


def load_profile(profile_path: pathlib.Path) -> Dict[str, Any]:
    """Load and structurally validate a JSON compatibility profile."""
    profile_path = pathlib.Path(profile_path)
    try:
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"Profile not found: {profile_path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in profile {profile_path}: {exc}") from None
    if not isinstance(profile, dict):
        raise ValueError(f"Profile {profile_path} must be a JSON object")
    for key in ("scan", "ini", "patch", "shortcut"):
        if key in profile and not isinstance(profile[key], dict):
            raise ValueError(f"Profile key '{key}' must be an object")
    unknown = sorted(set(profile) - PROFILE_KEYS)
    return {"profile": profile, "path": profile_path, "unknown_keys": unknown}


def _resolve(candidate: str | pathlib.Path, base_dir: pathlib.Path) -> pathlib.Path:
    p = pathlib.Path(candidate)
    return p if p.is_absolute() else (base_dir / p)


def apply_profile(
    profile_path: pathlib.Path,
    target_dir: pathlib.Path,
    repo_root: pathlib.Path | None = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Execute every step declared in a profile against target_dir and report outcomes."""
    profile_path = pathlib.Path(profile_path).resolve()
    target_dir = pathlib.Path(target_dir).resolve()
    if not target_dir.is_dir():
        raise NotADirectoryError(f"Target directory not found: {target_dir}")

    loaded = load_profile(profile_path)
    profile = loaded["profile"]
    profile_dir = profile_path.parent
    repo_root = pathlib.Path(repo_root).resolve() if repo_root else profile_dir

    result: Dict[str, Any] = {
        "profile": profile.get("name") or profile_path.stem,
        "profile_path": str(profile_path),
        "target": str(target_dir.resolve()),
        "dry_run": dry_run,
        "warnings": [f"Unknown profile key '{k}' (ignored)" for k in loaded["unknown_keys"]],
        "steps": [],
    }

    # 1) Diagnostics
    scan_cfg = profile.get("scan", {})
    if scan_cfg.get("enabled", True):
        threshold = int(scan_cfg.get("threshold", 3200))
        report = scanner.scan_directory(target_dir, offscreen_threshold=threshold)
        result["steps"].append(
            {
                "step": "scan",
                "status": "ok",
                "threshold": threshold,
                "counts": report["counts"],
                "offscreen_ini_keys": len(report["offscreen_ini_keys"]),
                "risk_binaries": sum(1 for pe in report["pe_binaries"] if pe["risk_imports"]),
                "legacy_dialogs": sum(
                    1 for pe in report["pe_binaries"] for dlg in pe["dialogs"] if dlg.get("findings")
                ),
            }
        )

    # 2) INI sanitisation
    ini_cfg = profile.get("ini", {})
    if ini_cfg.get("enabled", bool(ini_cfg)):
        pattern = str(ini_cfg.get("pattern", "*.ini"))
        replacements = ini_cfg.get("replace") or {}
        if isinstance(replacements, dict):
            replacements = list(replacements.items())
        ini_results: List[Dict[str, Any]] = []
        for ini_file in sorted(target_dir.rglob(pattern)):
            if not ini_file.is_file():
                continue
            try:
                ini_results.append(
                    ini_sanitizer.sanitize_ini_file(
                        ini_file,
                        threshold=int(ini_cfg.get("threshold", 3200)),
                        clamp_x=int(ini_cfg.get("clamp_x", 40)),
                        clamp_y=int(ini_cfg.get("clamp_y", 80)),
                        path_replacements=replacements or None,
                        backup=bool(ini_cfg.get("backup", True)),
                        dry_run=dry_run,
                    )
                )
            except OSError as exc:
                ini_results.append({"file": str(ini_file), "error": str(exc)})
        result["steps"].append(
            {
                "step": "sanitize-ini",
                "status": "error" if any("error" in r for r in ini_results) else "ok",
                "files": len(ini_results),
                "changed": sum(1 for r in ini_results if r.get("changed")),
                "results": ini_results,
            }
        )

    # 3) PE patches
    patch_cfg = profile.get("patch", {})
    if patch_cfg:
        spec = patch_cfg.get("spec")
        if not spec:
            result["steps"].append({"step": "patch-pe", "status": "error", "error": "patch.spec is required"})
        else:
            spec_path = _resolve(spec, profile_dir)
            try:
                patch_res = pe_patcher.apply_patch_spec(
                    target_dir,
                    spec_path,
                    backup=bool(patch_cfg.get("backup", True)),
                    dry_run=dry_run or bool(patch_cfg.get("dry_run", False)),
                )
                result["steps"].append(
                    {
                        "step": "patch-pe",
                        "status": "ok",
                        "spec": str(spec_path),
                        "results": patch_res.get("results", []),
                    }
                )
            except (OSError, ValueError) as exc:
                result["steps"].append({"step": "patch-pe", "status": "error", "error": str(exc)})

    # 4) Shim shortcut
    sc_cfg = profile.get("shortcut", {})
    if sc_cfg:
        exe_rel = sc_cfg.get("exe")
        if not exe_rel:
            result["steps"].append({"step": "shortcut", "status": "error", "error": "shortcut.exe is required"})
        else:
            exe_path = _resolve(exe_rel, target_dir)
            launcher = _resolve(sc_cfg.get("launcher", repo_root / "bin" / "WinCompatLaunch32.exe"), repo_root)
            dll = _resolve(sc_cfg.get("dll", repo_root / "bin" / "wincompat32.dll"), repo_root)
            name = sc_cfg.get("name") or f"{exe_path.stem} (Shim)"
            out_lnk = _resolve(sc_cfg["out"], target_dir) if sc_cfg.get("out") else exe_path.with_name(name + ".lnk")
            missing = [str(p) for p in (exe_path, launcher, dll) if not pathlib.Path(p).is_file()]
            if missing:
                result["steps"].append(
                    {"step": "shortcut", "status": "skipped", "error": "Missing: " + ", ".join(missing)}
                )
            elif dry_run:
                result["steps"].append(
                    {
                        "step": "shortcut",
                        "status": "planned",
                        "shortcut": str(out_lnk),
                        "launcher": str(launcher),
                        "target": str(exe_path),
                    }
                )
            else:
                try:
                    created = shortcut.create_shim_shortcut(
                        exe_path,
                        out_lnk=out_lnk,
                        launcher_exe=launcher,
                        shim_dll=dll,
                        app_args=str(sc_cfg.get("args", "")),
                        icon=_resolve(sc_cfg["icon"], target_dir) if sc_cfg.get("icon") else None,
                        description=str(sc_cfg.get("description", "")),
                    )
                    result["steps"].append({"step": "shortcut", "status": "ok", **created})
                except (OSError, FileNotFoundError) as exc:
                    result["steps"].append({"step": "shortcut", "status": "error", "error": str(exc)})

    result["ok"] = all(step["status"] not in ("error",) for step in result["steps"])
    return result
