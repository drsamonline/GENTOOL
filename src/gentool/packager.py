"""Config-driven standalone x64 Windows installer and patcher builder."""

import fnmatch
import glob
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import zipfile
from typing import Dict, List, Optional

from .config import ConfigError, load_patch_config, load_setup_config, resolve_dir
from .fsutil import atomic_write
from .signing import sign_executable

#: The classic .NET Framework x64 compiler location. Kept as a module attribute
#: because it is the first candidate and because callers and tests reference it,
#: but nothing depends on it existing any more — see :func:`find_csc`.
CSC_X64 = pathlib.Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")

_REFERENCES = (
    "/r:System.Windows.Forms.dll",
    "/r:System.Drawing.dll",
    "/r:System.IO.Compression.dll",
    "/r:System.IO.Compression.FileSystem.dll",
)


def _windows_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows")


def _csc_candidates() -> List[List[str]]:
    """Every way we know of to reach a C# compiler, best first.

    Returning a *command prefix* rather than a path means the .NET SDK's Roslyn
    (``dotnet exec csc.dll``) and a plain ``csc.exe`` are handled by the same
    code, so a machine with only the SDK installed still builds.
    """
    candidates: List[List[str]] = []

    override = os.environ.get("GENTOOL_CSC")
    if override:
        candidates.append([override])

    for name in ("csc.exe", "csc"):
        found = shutil.which(name)
        if found:
            candidates.append([found])

    win = _windows_dir()
    candidates.append([str(win / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe")])
    candidates.append([str(win / "Microsoft.NET" / "Framework" / "v4.0.30319" / "csc.exe")])

    program_files = [
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]
    for base in program_files:
        if not base:
            continue
        for pattern in (
            "Microsoft Visual Studio/*/*/MSBuild/Current/Bin/Roslyn/csc.exe",
            "Microsoft Visual Studio/*/*/MSBuild/*/Bin/Roslyn/csc.exe",
        ):
            for hit in sorted(glob.glob(os.path.join(base, pattern)), reverse=True):
                candidates.append([hit])

    # .NET SDK only: Roslyn ships as a managed csc.dll run by the dotnet host.
    dotnet_root = os.environ.get("DOTNET_ROOT") or r"C:\Program Files\dotnet"
    dotnet_exe = shutil.which("dotnet")
    for hit in sorted(
        glob.glob(os.path.join(dotnet_root, "sdk", "*", "Roslyn", "bincore", "csc.dll")),
        reverse=True,
    ):
        if dotnet_exe:
            candidates.append([dotnet_exe, "exec", hit])
    return candidates


def find_csc() -> Optional[List[str]]:
    """Return a runnable C# compiler command prefix, or ``None``.

    Search order: ``GENTOOL_CSC``, ``PATH``, the .NET Framework x64 and x86
    compilers, the Roslyn compiler inside Visual Studio / Build Tools, then the
    Roslyn ``csc.dll`` inside the .NET SDK run through the ``dotnet`` host.
    """
    for candidate in _csc_candidates():
        exe = pathlib.Path(candidate[0])
        if len(candidate) == 1 and not exe.is_file():
            continue
        if len(candidate) > 1 and not pathlib.Path(candidate[-1]).is_file():
            continue
        return candidate
    return None


def _no_compiler_error() -> FileNotFoundError:
    searched = _csc_candidates()
    listed = "\n".join(f"  - {' '.join(c)}" for c in searched) or "  (no candidates)"
    return FileNotFoundError(
        "No C# compiler found. Searched:\n"
        f"{listed}\n"
        "Install the .NET Framework 4.x runtime, the .NET SDK, or Visual Studio "
        "Build Tools; or set GENTOOL_CSC to the full path of csc.exe."
    )


#: Architectures the stubs can be compiled for.
#:
#: ARM64 is deliberately absent. The stubs are .NET Framework 4.x WinForms, and
#: there is no ARM64 build of .NET Framework — ARM64 Windows runs x64 and x86
#: code under emulation, so an x64 stub is the correct artifact on an ARM64
#: machine and a separate build would be both impossible and unnecessary.
STUB_ARCHITECTURES = ("x64", "x86")

_DEFAULT_ARCH = "x64"


def _validate_arch(arch: str) -> str:
    arch = (arch or _DEFAULT_ARCH).strip().lower()
    if arch in ("amd64", "x86_64"):
        arch = "x64"
    if arch in ("i386", "i686", "win32"):
        arch = "x86"
    if arch == "arm64":
        raise ValueError(
            "arm64 stubs are not supported: the stubs are .NET Framework 4.x WinForms, "
            "and there is no ARM64 build of .NET Framework. ARM64 Windows runs x64 code "
            "under emulation, so build x64."
        )
    if arch not in STUB_ARCHITECTURES:
        raise ValueError(
            f"arch must be one of {STUB_ARCHITECTURES} (or arm64 for the error message), "
            f"got {arch!r}"
        )
    return arch


def compile_stub(
    stub_cs: pathlib.Path,
    out_exe: pathlib.Path,
    csc: Optional[List[str]] = None,
    arch: str = _DEFAULT_ARCH,
) -> bytes:
    """Compile a WinForms C# stub for ``arch`` so large payloads avoid WoW64 hangs."""
    stub_cs = pathlib.Path(stub_cs)
    if not stub_cs.is_file():
        raise FileNotFoundError(f"Stub source not found: {stub_cs}")
    arch = _validate_arch(arch)

    command = list(csc) if csc else find_csc()
    if not command:
        raise _no_compiler_error()

    out_exe.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        *command,
        "/nologo",
        "/target:winexe",
        f"/platform:{arch}",
        "/optimize+",
        f"/out:{out_exe}",
        *_REFERENCES,
        str(stub_cs),
    ]
    # Capture the compiler's output: on failure the diagnostics are the only
    # useful thing the user has, and they used to be thrown away.
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stdout or "") + (proc.stderr or "")
        tail = [line for line in detail.strip().splitlines() if line.strip()][-20:]
        raise RuntimeError(
            f"C# compilation failed (exit {proc.returncode}) using {' '.join(command)}:\n"
            + ("\n".join(tail) if tail else "(compiler produced no output)")
        )
    if not out_exe.is_file():
        raise RuntimeError(f"Compiler reported success but produced no file: {out_exe}")
    return out_exe.read_bytes()


def compile_x64_stub(stub_cs, out_exe, csc=None):
    """Backwards-compatible alias for ``compile_stub(..., arch="x64")``."""
    return compile_stub(stub_cs, out_exe, csc=csc, arch="x64")


def _matches_any(rel_posix: str, patterns: List[str]) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    for pat in patterns:
        p = pat.lower()
        if fnmatch.fnmatch(low, p) or fnmatch.fnmatch(name, p):
            return True
    return False


def _volume_paths(out_exe: pathlib.Path) -> List[pathlib.Path]:
    base = out_exe.with_suffix("")
    return sorted(base.parent.glob(f"{base.name}.gtpak.*"))


def _clean_volumes(out_exe: pathlib.Path) -> List[str]:
    """Delete span files from a previous build of the same installer."""
    removed: List[str] = []
    for stale in _volume_paths(out_exe):
        try:
            stale.unlink()
            removed.append(str(stale))
        except OSError:
            pass
    return removed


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
    arch: str | None = None,
) -> Dict[str, object]:
    """Bundle a config-driven standalone Setup.exe from a source directory."""
    config_path = pathlib.Path(config_path)
    cfg = load_setup_config(config_path)
    src_dir = resolve_dir(config_path.parent, cfg["source_dir"])
    if not src_dir.is_dir():
        raise NotADirectoryError(f"Source directory not found: {src_dir}")

    excludes = cfg["exclude_patterns"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = pathlib.Path(tmp)
        stub_exe = tmp_p / "GenericSetupStub.exe"
        stub_bytes = compile_stub(stub_cs, stub_exe, arch=arch or cfg.get("arch", _DEFAULT_ARCH))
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
        removed = _clean_volumes(out_exe)
        if configured_split is not None and len(payload) > configured_split:
            # Keep only the config entry in the EXE so uninstall can read it after
            # the installer and its sidecars are deleted.
            config_zip = tmp_p / "config.zip"
            with zipfile.ZipFile(config_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("__gentool_setup__.json", json.dumps(cfg, indent=2))
            config_bytes = config_zip.read_bytes()
            volumes = _write_volumes(payload, out_exe, configured_split)
            atomic_write(
                out_exe,
                stub_bytes + config_bytes + struct.pack("<Q", len(stub_bytes)) + b"GTSP2026",
            )
        else:
            if len(stub_bytes) + len(payload) + 16 >= 0xFFFFFFFF:
                raise ValueError(
                    "Total single-PE size exceeds 4 GiB PE overlay limit; set split_size"
                )
            atomic_write(
                out_exe,
                stub_bytes + payload + struct.pack("<Q", len(stub_bytes)) + b"GTSK2026",
            )

    result: Dict[str, object] = {
        "out_exe": str(out_exe),
        "files": count,
        "uncompressed_bytes": uncomp,
        "exe_bytes": out_exe.stat().st_size,
    }
    if volumes:
        result["volumes"] = volumes
        result["split_bytes"] = configured_split
    if removed:
        result["removed_stale_volumes"] = removed
    if sign_result is not None:
        result["signing"] = sign_result
    return result


def build_patcher(
    config_path: pathlib.Path,
    out_exe: pathlib.Path,
    stub_cs: pathlib.Path,
    arch: str | None = None,
) -> Dict[str, object]:
    """Bundle a config-driven standalone Patch.exe with manifest and backup policies."""
    config_path = pathlib.Path(config_path)
    cfg = load_patch_config(config_path)
    base_dir = config_path.parent
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = pathlib.Path(tmp)
        stub_exe = tmp_p / "GenericPatchStub.exe"
        stub_bytes = compile_stub(stub_cs, stub_exe, arch=arch or cfg.get("arch", _DEFAULT_ARCH))
        sign_result = None
        if cfg.get("signing"):
            sign_result = sign_executable(stub_exe, cfg["signing"])
            stub_bytes = stub_exe.read_bytes()
        zip_path = tmp_p / "patch_payload.zip"

        manifest_lines = ["# rel_path|zip_entry|policy|size|sha256"]
        count = 0
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
            zf.writestr("__gentool_patch__.json", json.dumps(cfg, indent=2))
            for layer in cfg["layers"]:
                layer_dir = resolve_dir(base_dir, layer["source_dir"])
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
        payload = zip_path.read_bytes()
        atomic_write(
            out_exe,
            stub_bytes + payload + struct.pack("<Q", len(stub_bytes)) + b"GTPK2026",
        )

    result: Dict[str, object] = {
        "out_exe": str(out_exe),
        "files": count,
        "exe_bytes": out_exe.stat().st_size,
    }
    if sign_result is not None:
        result["signing"] = sign_result
    return result


__all__ = [
    "STUB_ARCHITECTURES",
    "compile_stub",
    "CSC_X64",
    "ConfigError",
    "build_installer",
    "build_patcher",
    "compile_x64_stub",
    "find_csc",
]
