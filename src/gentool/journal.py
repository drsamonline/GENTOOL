"""An append-only journal of every file gentool modifies, and an undo.

Every mutating verb writes a backup, but a backup is only useful if you remember
where it is. This records each change in one place — what was changed, from which
hash to which hash, and where the backup lives — so ``gentool undo`` can reverse
the last transaction without the user reconstructing anything from filenames.

Two rules make undo safe rather than destructive:

1. An entry is only reversed when the file still has the hash it had *after* the
   change. If something else has edited it since, undo refuses and says so —
   restoring the backup would silently discard that later work.
2. Nothing is deleted. Undo copies the backup back and records that it did.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import shutil
import sys
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = 1


def default_journal_path() -> pathlib.Path:
    """The journal location for this user, honouring XDG on POSIX."""
    override = os.environ.get("GENTOOL_JOURNAL")
    if override:
        return pathlib.Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return pathlib.Path(base) / "gentool" / "journal.jsonl"
        return pathlib.Path.home() / ".gentool" / "journal.jsonl"
    xdg = os.environ.get("XDG_DATA_HOME")
    base = pathlib.Path(xdg) if xdg else pathlib.Path.home() / ".local" / "share"
    return base / "gentool" / "journal.jsonl"


def sha256_of(path: pathlib.Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with pathlib.Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


class Journal:
    """An append-only JSONL record of file modifications."""

    def __init__(self, path: pathlib.Path | None = None) -> None:
        self.path = pathlib.Path(path) if path else default_journal_path()

    # -- writing ---------------------------------------------------------

    def record(
        self,
        *,
        tool: str,
        target: pathlib.Path,
        before_sha256: Optional[str],
        after_sha256: Optional[str],
        backup: Optional[pathlib.Path] = None,
        note: str = "",
    ) -> Dict[str, Any]:
        """Append one entry. Never raises because journalling must not break a fix."""
        entry = {
            "schema": SCHEMA_VERSION,
            "at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "tool": tool,
            "target": str(pathlib.Path(target).resolve()),
            "before_sha256": before_sha256,
            "after_sha256": after_sha256,
            "backup": str(pathlib.Path(backup).resolve()) if backup else None,
            "note": note,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\n")
        except OSError:
            # A read-only home directory must not abort a patch that is otherwise
            # fine. The caller's own backup still exists.
            pass
        return entry

    # -- reading ---------------------------------------------------------

    def entries(self) -> List[Dict[str, Any]]:
        if not self.path.is_file():
            return []
        out: List[Dict[str, Any]] = []
        for number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict):
                entry["_line"] = number
                out.append(entry)
        return out

    # -- reversing -------------------------------------------------------

    def undo(self, count: int = 1, *, dry_run: bool = False) -> Dict[str, Any]:
        """Reverse the most recent ``count`` entries, newest first."""
        entries = self.entries()
        results: List[Dict[str, Any]] = []

        # Group by transaction is unnecessary here: each entry carries its own
        # before/after pair and its own backup, so reversing them in order is
        # correct even when one tool wrote several files.
        for entry in reversed(entries[-count:] if count > 0 else entries):
            results.append(self._reverse(entry, dry_run=dry_run))

        return {
            "journal": str(self.path),
            "requested": count,
            "results": results,
            "restored": sum(1 for r in results if r["status"] == "restored"),
            "skipped": sum(1 for r in results if r["status"] != "restored"),
            "dry_run": dry_run,
        }

    def _reverse(self, entry: Dict[str, Any], *, dry_run: bool) -> Dict[str, Any]:
        target = pathlib.Path(entry.get("target") or "")
        backup = entry.get("backup")
        result: Dict[str, Any] = {
            "target": str(target),
            "tool": entry.get("tool"),
            "at": entry.get("at"),
            "status": "",
            "reason": "",
        }

        if not target.is_file():
            result["status"] = "skipped"
            result["reason"] = "target no longer exists"
            return result

        expected = entry.get("after_sha256")
        current = sha256_of(target)
        if expected and current != expected:
            result["status"] = "skipped"
            result["reason"] = (
                "the file has changed since this entry was written, so restoring the "
                "backup would discard that later work"
            )
            return result

        if not backup:
            result["status"] = "skipped"
            result["reason"] = "no backup was recorded for this change"
            return result

        backup_path = pathlib.Path(backup)
        if not backup_path.is_file():
            result["status"] = "skipped"
            result["reason"] = f"backup is missing: {backup_path}"
            return result

        if dry_run:
            result["status"] = "would-restore"
            result["reason"] = f"from {backup_path}"
            return result

        try:
            from .fsutil import make_writable

            make_writable(target)
            shutil.copy2(backup_path, target)
        except OSError as exc:
            result["status"] = "failed"
            result["reason"] = str(exc)
            return result

        restored_sha = sha256_of(target)
        if entry.get("before_sha256") and restored_sha != entry["before_sha256"]:
            result["status"] = "restored-unverified"
            result["reason"] = (
                "backup restored, but its hash does not match the recorded before-hash"
            )
            return result

        result["status"] = "restored"
        result["reason"] = f"from {backup_path}"
        self.record(
            tool="undo",
            target=target,
            before_sha256=current,
            after_sha256=restored_sha,
            note=f"restored {entry.get('tool')} from {entry.get('at')}",
        )
        return result


__all__ = ["Journal", "SCHEMA_VERSION", "default_journal_path", "sha256_of"]
