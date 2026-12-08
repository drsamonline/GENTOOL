"""Optional Authenticode signing hook for packaged installers and patchers.

Authenticode hashes the PE headers and sections, not the appended overlay, so the
signature survives when the ``GTSK2026``/``GTPK2026`` payload is written *after*
signing. The packager therefore compiles the stub, signs that stub, and only then
appends the ZIP payload - signing the final multi-gigabyte file would also mean
re-hashing the whole overlay for no benefit.

``signtool.exe`` ships with the Windows SDK. Nothing is bundled here; when signing is
requested and no tool can be found, the build fails loudly instead of emitting an
unsigned artifact that looks signed.
"""

from __future__ import annotations

import glob
import os
import pathlib
import shutil
import subprocess
from typing import Any, Dict, List, Optional

DEFAULT_TIMESTAMP_URL = "http://timestamp.digicert.com"
DIGESTS = ("sha1", "sha256", "sha384", "sha512")

_KIT_GLOBS = (
    r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe",
    r"C:\Program Files\Windows Kits\10\bin\*\x64\signtool.exe",
)


def find_signtool() -> pathlib.Path | None:
    """Locate signtool.exe on PATH, then in the Windows SDK install locations."""
    for name in ("signtool.exe", "signtool"):
        found = shutil.which(name)
        if found:
            return pathlib.Path(found)
    candidates: List[str] = []
    for pattern in _KIT_GLOBS:
        candidates.extend(glob.glob(pattern))
    if not candidates:
        return None
    # Version-sorted, newest SDK wins.
    return pathlib.Path(sorted(candidates)[-1])


def resolve_command(config: Dict[str, Any]) -> List[str]:
    """Return the command prefix used to run signtool.

    ``command`` (a list) is an escape hatch for tests and wrappers such as
    ``["powershell", "-File", "sign.ps1"]``; ``signtool`` pins an explicit path.
    """
    explicit = config.get("command")
    if explicit:
        return [str(part) for part in explicit] if not isinstance(explicit, str) else [explicit]
    tool = config.get("signtool")
    if tool:
        path = pathlib.Path(tool)
        if not path.is_file():
            raise FileNotFoundError(f"configured signtool not found: {path}")
        return [str(path)]
    found = find_signtool()
    if found is None:
        raise FileNotFoundError(
            "signtool.exe was not found; install the Windows SDK or set "
            "signing.signtool / signing.command"
        )
    return [str(found)]


def build_sign_command(
    command: List[str], target: pathlib.Path, config: Dict[str, Any]
) -> List[str]:
    """Build the signtool ``sign`` command line for ``target``."""
    digest = str(config.get("digest", "sha256")).lower()
    if digest not in DIGESTS:
        raise ValueError(f"signing.digest must be one of {list(DIGESTS)}, got {digest!r}")

    argv = list(command) + ["sign", "/fd", digest]
    if config.get("cert"):
        argv += ["/f", str(config["cert"])]
    password = config.get("password")
    if password is None and config.get("password_env"):
        env_name = str(config["password_env"])
        password = os.environ.get(env_name)
        if password is None:
            raise ValueError(
                f"signing.password_env names {env_name!r}, which is not set in the environment"
            )
    if password is not None:
        argv += ["/p", str(password)]
    if config.get("thumbprint"):
        argv += ["/sha1", str(config["thumbprint"])]
    if config.get("subject"):
        argv += ["/n", str(config["subject"])]
    extra = config.get("additional_args") or []
    if isinstance(extra, str) or not isinstance(extra, (list, tuple)):
        raise ValueError("signing.additional_args must be a list of strings")
    argv += [str(part) for part in extra]
    timestamp_url = config.get("timestamp_url", DEFAULT_TIMESTAMP_URL)
    if timestamp_url:
        argv += ["/tr", str(timestamp_url), "/td", digest]
    argv.append(str(target))
    return argv


def redacted(argv: List[str]) -> List[str]:
    """Hide the certificate password before a command line is logged or returned."""
    result: List[str] = []
    hide_next = False
    for part in argv:
        if hide_next:
            result.append("***")
            hide_next = False
            continue
        result.append(part)
        if part == "/p":
            hide_next = True
    return result


def password_exposure_warnings(config: Dict[str, Any]) -> List[str]:
    """Warn when the certificate password would be visible in the process table.

    ``signtool`` takes the password as ``/p <password>``, which any other local
    user can read from the process list while the command runs. That cannot be
    avoided when ``/p`` is used, so the only honest thing is to say so and point
    at the alternative.
    """
    if config.get("enabled", True) is False:
        return []
    if config.get("password") is None and config.get("password_env") is None:
        return []
    return [
        "certificate password is passed to signtool with /p, which is visible to "
        "other local users in the process table while it runs; prefer "
        "signing.thumbprint (/sha1) from the certificate store, or at least "
        "signing.password_env so it is not written in the config file"
    ]


def _run(argv: List[str], timeout: float) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"signing command not runnable: {exc}") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"signing timed out after {timeout}s") from None


def verify_signature(
    target: pathlib.Path,
    command: Optional[List[str]] = None,
    timeout: float = 120.0,
) -> Dict[str, Any]:
    """Check an Authenticode signature with ``signtool verify /pa``.

    ``/pa`` is the policy that matters: without it signtool will happily accept a
    signature chained to a root the machine does not trust. This is the check the
    release gate runs, and the one :func:`sign_executable` runs after signing when
    ``verify`` is enabled.

    Returns ``{signed, ok, tool, output}``. ``ok`` is false when signtool is
    absent, because "could not check" is not "verified".
    """
    target = pathlib.Path(target)
    if not target.is_file():
        raise FileNotFoundError(f"verification target not found: {target}")

    if command is None:
        tool = find_signtool()
        if tool is None:
            return {
                "signed": False,
                "ok": False,
                "tool": None,
                "output": "signtool not found; cannot verify",
            }
        command = [str(tool)]

    argv = list(command) + ["verify", "/pa", "/q", str(target)]
    proc = _run(argv, timeout)
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    return {
        "signed": proc.returncode == 0,
        "ok": proc.returncode == 0,
        "tool": command[0] if command else None,
        "output": output or ("verified" if proc.returncode == 0 else "no output"),
    }


def sign_executable(
    target: pathlib.Path,
    config: Dict[str, Any],
    *,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Sign ``target`` in place according to ``config`` and report what happened.

    Recognised keys: ``enabled`` (default true), ``command``/``signtool``, ``cert``,
    ``password``, ``thumbprint``, ``subject``, ``digest``, ``timestamp_url``,
    ``additional_args`` and ``verify`` (default false).
    """
    advisories = password_exposure_warnings(config)
    if not config.get("enabled", True):
        return {"signed": False, "reason": "disabled"}

    target = pathlib.Path(target)
    if not target.is_file():
        raise FileNotFoundError(f"signing target not found: {target}")

    command = resolve_command(config)
    argv = build_sign_command(command, target, config)
    planned = redacted(argv)

    if dry_run:
        return {"signed": False, "planned": True, "target": str(target), "command": planned}

    timeout = float(config.get("timeout", 180))
    proc = _run(argv, timeout)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        tail = " | ".join(detail[-3:]) if detail else "no output"
        raise RuntimeError(f"signtool sign failed (exit {proc.returncode}): {tail}")

    verified: bool | None = None
    # Verification is on by default. Signing without checking produced a build
    # that reported success while carrying a signature the machine would not
    # accept; the config can still turn it off, but it has to say so.
    if config.get("verify", True):
        verify_argv = list(command) + ["verify", "/pa", str(target)]
        verify_proc = _run(verify_argv, timeout)
        verified = verify_proc.returncode == 0
        if not verified:
            detail = (verify_proc.stderr or verify_proc.stdout or "").strip().splitlines()
            tail = " | ".join(detail[-3:]) if detail else "no output"
            raise RuntimeError(f"signtool verify failed (exit {verify_proc.returncode}): {tail}")

    result: Dict[str, Any] = {
        "signed": True,
        "target": str(target),
        "command": planned,
        "verified": verified,
        "bytes": target.stat().st_size,
    }
    if advisories:
        result["warnings"] = advisories
    return result
