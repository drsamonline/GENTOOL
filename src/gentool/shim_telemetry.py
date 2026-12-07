"""Read and summarize the JSONL telemetry appended by `wincompat32.dll`.

The shim writes one object per intercepted call when `Telemetry=1` (or
`GENTOOL_SHIM_TELEMETRY=1`) is set, to `GENTOOL_SHIM_LOG` or `wincompat32.jsonl`
beside the host executable:

    {"t":123456,"p":4242,"e":"clamp_create","a":100,"b":100}

`a` and `b` are event specific: screen coordinates for the clamp hooks, the
window handle for `enable_window`/`popup_zorder`/`modeless_esc`, the spoofed
build number for `spoof_win7`, and the wide/ANSI flag for `reg_hkcu`.

Reading is deliberately forgiving: a log can be truncated by a crashed host, so
malformed or partial trailing lines are counted instead of raising.
"""

import collections
import json
import pathlib
from typing import Any, Dict, List

# Events whose a/b pair is an (x, y) coordinate.
COORD_EVENTS = ("clamp_create", "move_window", "set_window_pos")

# Events whose a field is a window handle.
HANDLE_EVENTS = ("enable_window", "popup_zorder", "modeless_esc")

KNOWN_EVENTS = COORD_EVENTS + HANDLE_EVENTS + ("attach", "spoof_win7", "reg_hkcu")


def read_jsonl(path: pathlib.Path) -> Dict[str, Any]:
    """Parse a telemetry log into normalized records."""
    text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    records: List[Dict[str, Any]] = []
    skipped = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(raw, dict) or not isinstance(raw.get("e"), str):
            skipped += 1
            continue
        try:
            record = {
                "tick": int(raw.get("t", 0)),
                "pid": int(raw.get("p", 0)),
                "event": raw["e"],
                "a": int(raw.get("a", 0)),
                "b": int(raw.get("b", 0)),
            }
        except (TypeError, ValueError):
            skipped += 1
            continue
        records.append(record)
    return {"path": str(path), "records": records, "skipped": skipped}


def summarize(path: pathlib.Path, sample_limit: int = 10) -> Dict[str, Any]:
    """Summarize a telemetry log: event counts, PIDs, duration, clamp samples."""
    parsed = read_jsonl(path)
    records = parsed["records"]
    counts = collections.Counter(rec["event"] for rec in records)
    ticks = [rec["tick"] for rec in records]
    spans = {
        "first_tick": min(ticks) if ticks else 0,
        "last_tick": max(ticks) if ticks else 0,
    }
    spans["duration_ms"] = spans["last_tick"] - spans["first_tick"]
    clamp_samples = [rec for rec in records if rec["event"] in COORD_EVENTS][:sample_limit]
    return {
        "path": parsed["path"],
        "records": len(records),
        "skipped": parsed["skipped"],
        "enabled": bool(records),
        "events": dict(sorted(counts.items())),
        "pids": sorted({rec["pid"] for rec in records if rec["pid"]}),
        "unknown_events": sorted(set(counts) - set(KNOWN_EVENTS)),
        "tick_span": spans,
        "clamp_samples": clamp_samples,
    }
