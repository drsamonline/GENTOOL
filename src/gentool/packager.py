"""Config-driven standalone x64 Windows installer and patcher builder."""

import fnmatch
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import tempfile
import zipfile
from typing import Dict, List

from .signing import sign_executable
from .fsutil import atomic_write

CSC_X64 = pathlib.Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")


def compile_x64_stub(stub_cs: pathlib.Path, out_exe: pathlib.Path) -> bytes:
    """Compile a 64-bit WinForms C# stub so >2 GB payloads run without WoW64 hangs."""
    if not CSC_X64.is_file():
        raise FileNotFoundError(f"64-bit .NET Framework csc.exe not found at {CSC_X64}")
    out_exe.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(CSC_X64),
        "/nologo",
        "/target:winexe",
        "/platform:x64",
        "/optimize+",
        f"/out:{out_exe}",
        "/r:System.Windows.Forms.dll",
        "/r:System.Drawing.dll",
        "/r:System.IO.Compression.dll",
        "/r:System.IO.Compression.FileSystem.dll",
        str(stub_cs),
    ]
    rc = subprocess.call(cmd)
    if rc != 0:
        raise RuntimeError(f"csc.exe failed with exit code {rc}")
    return out_exe.read_bytes()


def _matches_any(rel_posix: str, patterns: List[str]) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    for pat in patterns:
        p = pat.lower()
        if fnmatch.fnmatch(low, p) or fnmatch.fnmatch(name, p):
            return True
    return False


def _write_volumes(payload: bytes, out_exe: pathlib.Path, split_size: int) -> List[str]:
    """Split ``payload`` into contiguous ``<stem>.gtpak.001`` spans next to the EXE."""
    base = out_exe.with_suffix("")
    volumes: List[str] = []
    for idx in range(0, len(payload), split_size):
        part = base.parent / f"{base.name}.gtpak.{idx // split_size + 1:03d}"
        atomic_write(part, payload[idx : idx + split_size])
        volumes.append(str(part))
    return volumes


def build_installer(
    config_path: pathlib.Path,
    out_exe: pathlib.Path,
    stub_cs: pathlib.Path,
    split_size: int | None = None,
) -> Dict[str, object]:
    """Bundle a config-driven standalone x64 Setup.exe from a source directory."""
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    src_dir = (config_path.parent / cfg["source_dir"]).resolve() if not pathlib.Path(cfg["source_dir"]).is_absolute() else pathlib.Path(cfg["source_dir"])
    if not src_dir.is_dir():
        raise NotADirectoryError(f"Source directory not found: {src_dir}")

    excludes = cfg.get("exclude_patterns", ["*.bak*", "*.orig", "*.tmp"])
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = pathlib.Path(tmp)
        stub_exe = tmp_p / "GenericSetupStub.exe"
        stub_bytes = compile_x64_stub(stub_cs, stub_exe)
        sign_result = None
        if cfg.get("signing"):
            # Sign the stub *before* the payload overlay is appended: Authenticode
            # covers headers/sections, so the signature stays valid afterwards.
            sign_result = sign_executable(stub_exe, cfg["signing"])
            stub_bytes = stub_exe.read_bytes()
        zip_path = tmp_p / "payload.zip"

        count = 0
        uncomp = 0
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
            zf.writestr("__gentool_setup__.json", json.dumps(cfg, indent=2))
            for p in sorted(src_dir.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(src_dir).as_posix()
                if _matches_any(rel, excludes):
                    continue
                zf.write(p, f"payload/{rel}")
                uncomp += p.stat().st_size
                count += 1

        zip_sz = zip_path.stat().st_size
        configured_split = split_size if split_size is not None else cfg.get("split_size")
        if configured_split is not None:
            configured_split = int(configured_split)
            if configured_split < 1024:
                raise ValueError("split_size must be at least 1024 bytes")
        if configured_split is None and len(stub_bytes) + zip_sz + 16 >= 0xFFFFFFFF:
            configured_split = 1024 * 1024 * 1024  # auto: 1 GiB spans below the PE limit

        out_exe.parent.mkdir(parents=True, exist_ok=True)
        payload = zip_path.read_bytes()
        volumes: List[str] = []
        if configured_split is not None and len(payload) > configured_split:
            # Keep only the config entry in the EXE so uninstall can read it after
            # the installer and its sidecars are deleted.
            config_zip = tmp_p / "config.zip"
            with zipfile.ZipFile(config_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("__gentool_setup__.json", json.dumps(cfg, indent=2))
            config_bytes = config_zip.read_bytes()
            volumes = _write_volumes(payload, out_exe, configured_split)
            with out_exe.open("wb") as fout:
                fout.write(stub_bytes)
                fout.write(config_bytes)
                fout.write(struct.pack("<Q", len(stub_bytes)) + b"GTSP2026")
        else:
            if len(stub_bytes) + len(payload) + 16 >= 0xFFFFFFFF:
                raise ValueError(
                    "Total single-PE size exceeds 4 GiB PE overlay limit; set split_size"
                )
            with out_exe.open("wb") as fout:
                fout.write(stub_bytes)
                fout.write(payload)
                fout.write(struct.pack("<Q", len(stub_bytes)) + b"GTSK2026")

    result = {"out_exe": str(out_exe), "files": count, "uncompressed_bytes": uncomp, "exe_bytes": out_exe.stat().st_size}
    if volumes:
        result["volumes"] = volumes
        result["split_bytes"] = configured_split
    if sign_result is not None:
        result["signing"] = sign_result
    return result


def build_patcher(config_path: pathlib.Path, out_exe: pathlib.Path, stub_cs: pathlib.Path) -> Dict[str, object]:
    """Bundle a config-driven standalone x64 Patch.exe with manifest and backup policies."""
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    base_dir = config_path.parent
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = pathlib.Path(tmp)
        stub_exe = tmp_p / "GenericPatchStub.exe"
        stub_bytes = compile_x64_stub(stub_cs, stub_exe)
        sign_result = None
        if cfg.get("signing"):
            sign_result = sign_executable(stub_exe, cfg["signing"])
            stub_bytes = stub_exe.read_bytes()
        zip_path = tmp_p / "patch_payload.zip"

        manifest_lines = ["# rel_path|zip_entry|policy|size|sha256"]
        count = 0
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
            zf.writestr("__gentool_patch__.json", json.dumps(cfg, indent=2))
            for layer in cfg.get("layers", []):
                layer_dir = (base_dir / layer["source_dir"]).resolve() if not pathlib.Path(layer["source_dir"]).is_absolute() else pathlib.Path(layer["source_dir"])
                policy = layer.get("policy", "update_always")
                if not layer_dir.is_dir():
                    raise NotADirectoryError(f"Patch layer dir not found: {layer_dir}")
                for p in sorted(layer_dir.rglob("*")):
                    if not p.is_file():
                        continue
                    rel = p.relative_to(layer_dir).as_posix()
                    data = p.read_bytes()
                    sha = hashlib.sha256(data).hexdigest()
                    z_ent = f"files/{rel}"
                    zf.writestr(z_ent, data)
                    manifest_lines.append(f"{rel}|{z_ent}|{policy}|{len(data)}|{sha}")
                    count += 1
            zf.writestr("manifest.txt", "\n".join(manifest_lines) + "\n")

        out_exe.parent.mkdir(parents=True, exist_ok=True)
        with out_exe.open("wb") as fout:
            fout.write(stub_bytes)
            with zip_path.open("rb") as zin:
                shutil.copyfileobj(zin, fout, length=4 * 1024 * 1024)
            fout.write(struct.pack("<Q", len(stub_bytes)) + b"GTPK2026")

    result = {"out_exe": str(out_exe), "files": count, "exe_bytes": out_exe.stat().st_size}
    if sign_result is not None:
        result["signing"] = sign_result
    return result
