"""Self-contained HTML reports and before/after scan comparison.

The HTML report is one file with no external CSS, JS, font or image request, so
it can be emailed, attached to a ticket, or opened on the offline machine where
the legacy software actually lives.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Tuple

#: Severity order used everywhere in the report.
SEVERITY_ORDER = {"error": 0, "warning": 1, "note": 2}

_SEVERITY_LABEL = {"error": "Blocking", "warning": "Major", "note": "Minor"}


def _finding_key(rule_id: str, file_rel: str, message: str) -> Tuple[str, str, str]:
    return (rule_id, file_rel, message)


def collect_findings(report: Dict[str, Any]) -> List[Dict[str, str]]:
    """Flatten a scan report into ``{rule, file, message, severity}`` rows.

    The same shape is used by the HTML report and by the diff, so the two cannot
    disagree about what a finding is.
    """
    from .scanner import SARIF_RULES

    level = {r["id"]: r["defaultConfiguration"]["level"] for r in SARIF_RULES}
    name = {r["id"]: r["shortDescription"]["text"] for r in SARIF_RULES}
    rows: List[Dict[str, str]] = []

    def add(rule_id: str, file_rel: str, message: str) -> None:
        rows.append(
            {
                "rule": rule_id,
                "rule_name": name[rule_id],
                "file": file_rel,
                "message": message,
                "severity": level[rule_id],
            }
        )

    for item in report.get("offscreen_ini_keys", []):
        add("GENTOOL001", item["file"],
            f"{item['key']}={item['value']} places the window off-screen (line {item['line']})")
    for item in report.get("win16_or_dos_binaries", []):
        add("GENTOOL002", item["file"], f"{item['type']} binary cannot execute under WoW64")
    for drv in report.get("kernel_drivers", []):
        add("GENTOOL003", drv, "Legacy kernel driver (.sys/.vxd) present")
    for pe in report.get("pe_binaries", []):
        if pe.get("risk_imports"):
            add("GENTOOL004", pe["file"],
                "Imports legacy window APIs: " + ", ".join(pe["risk_imports"]))
        for dlg in pe.get("dialogs", []):
            if dlg.get("findings"):
                label = dlg.get("title") or dlg.get("resource") or "dialog"
                add("GENTOOL005", pe["file"], f"{label}: " + "; ".join(dlg["findings"]))
    for ro in report.get("readonly_binaries", []):
        add("GENTOOL006", ro, "Binary is read-only; in-place patching will fail")
    for cab in report.get("installshield_cabs", []):
        add("GENTOOL007", cab, "InstallShield 6 ISc( cabinet header")
    for item in report.get("unparsed", []):
        add("GENTOOL008", item["file"], f"Could not be analysed: {item['error']}")

    rows.sort(key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), r["file"], r["rule"]))
    return rows


def diff_reports(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two scan reports: what was fixed, what remains, what is new."""
    before_rows = {_finding_key(r["rule"], r["file"], r["message"]): r
                   for r in collect_findings(before)}
    after_rows = {_finding_key(r["rule"], r["file"], r["message"]): r
                  for r in collect_findings(after)}

    fixed = [before_rows[k] for k in before_rows.keys() - after_rows.keys()]
    added = [after_rows[k] for k in after_rows.keys() - before_rows.keys()]
    remaining = [after_rows[k] for k in after_rows.keys() & before_rows.keys()]

    def _sorted(rows: List[Dict[str, str]]) -> List[Dict[str, str]]:
        return sorted(rows, key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), r["file"], r["rule"]))

    return {
        "before": {"target": before.get("target", ""), "findings": len(before_rows)},
        "after": {"target": after.get("target", ""), "findings": len(after_rows)},
        "fixed": _sorted(fixed),
        "remaining": _sorted(remaining),
        "added": _sorted(added),
        "summary": {
            "fixed": len(fixed),
            "remaining": len(remaining),
            "added": len(added),
        },
    }


_CSS = """
:root{--bg:#0D1117;--surface:#141B24;--surface2:#1A2330;--border:#25313F;--text:#E6EDF3;
--dim:#9AA8B8;--mut:#6B7A8D;--accent:#4C8DFF;--ok:#3FB950;--warn:#D29922;--danger:#F85149;
--r:12px;--mono:"Cascadia Mono",Consolas,ui-monospace,monospace;
--sans:"Segoe UI Variable Text","Segoe UI",Inter,system-ui,sans-serif}
@media (prefers-color-scheme:light){:root{--bg:#F6F8FA;--surface:#fff;--surface2:#F0F3F6;
--border:#D8DEE6;--text:#1F2328;--dim:#57606A;--mut:#8C959F;--accent:#0969DA;--ok:#1A7F37;
--warn:#9A6700;--danger:#CF222E}}
*{box-sizing:border-box}
body{margin:0;padding:40px 24px 80px;background:var(--bg);color:var(--text);
font-family:var(--sans);line-height:1.6;-webkit-font-smoothing:antialiased}
.wrap{max-width:1040px;margin:0 auto}
h1{margin:0 0 6px;font-size:clamp(24px,4vw,32px);letter-spacing:-.8px}
.sub{color:var(--dim);font-size:14px;margin:0 0 28px}
.mono{font-family:var(--mono)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:28px}
.stat{border:1px solid var(--border);border-radius:var(--r);background:var(--surface);padding:16px 18px}
.stat b{display:block;font-size:26px;letter-spacing:-.8px;line-height:1.2}
.stat span{font-size:12px;color:var(--mut)}
h2{font-size:17px;margin:32px 0 12px;letter-spacing:-.2px}
table{width:100%;border-collapse:collapse;border:1px solid var(--border);border-radius:var(--r);overflow:hidden}
th,td{text-align:left;padding:10px 14px;font-size:13.5px;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--surface2);font-size:11.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--dim);font-weight:600}
tr:last-child td{border-bottom:none}
tbody tr:nth-child(even){background:var(--surface)}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:600;white-space:nowrap}
.p-error{background:rgba(248,81,73,.16);color:var(--danger)}
.p-warning{background:rgba(210,153,34,.16);color:var(--warn)}
.p-note{background:rgba(88,166,255,.14);color:var(--accent)}
.file{font-family:var(--mono);font-size:12.5px}
.empty{color:var(--mut);font-size:13.5px;padding:14px 0}
.warn{border:1px solid var(--border);border-left:3px solid var(--warn);border-radius:8px;
background:var(--surface);padding:12px 16px;font-size:13px;color:var(--dim);margin:18px 0}
footer{margin-top:44px;padding-top:18px;border-top:1px solid var(--border);font-size:12px;color:var(--mut)}
"""


def scan_to_html(report: Dict[str, Any]) -> str:
    """Render a scan report as one self-contained HTML page."""
    rows = collect_findings(report)
    counts = {"error": 0, "warning": 0, "note": 0}
    for row in rows:
        counts[row["severity"]] = counts.get(row["severity"], 0) + 1

    target = html.escape(report.get("target", ""))
    esc = html.escape

    def pill(severity: str) -> str:
        return (f'<span class="pill p-{severity}">'
                f'{esc(_SEVERITY_LABEL.get(severity, severity))}</span>')

    parts: List[str] = []
    parts.append('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f'<title>gentool report — {target}</title>')
    parts.append(f"<style>{_CSS}</style></head><body><div class=\"wrap\">")
    parts.append("<h1>gentool compatibility report</h1>")
    parts.append(f'<p class="sub mono">{target}</p>')

    parts.append('<div class="stats">')
    parts.append(f'<div class="stat"><b>{counts["error"]}</b><span>Blocking</span></div>')
    parts.append(f'<div class="stat"><b>{counts["warning"]}</b><span>Major</span></div>')
    parts.append(f'<div class="stat"><b>{counts["note"]}</b><span>Minor</span></div>')
    parts.append(f'<div class="stat"><b>{len(report.get("unparsed") or [])}</b>'
                 f'<span>Could not be read</span></div>')
    parts.append(f'<div class="stat"><b>{sum((report.get("counts") or {}).values())}</b>'
                 f'<span>Binaries classified</span></div>')
    parts.append("</div>")

    if report.get("unparsed"):
        parts.append('<div class="warn">Files under <strong>Could not be read</strong> were not '
                     "analysed. A low finding count does not cover them.</div>")

    if rows:
        parts.append("<h2>Findings</h2><table><thead><tr>"
                     "<th>Severity</th><th>Rule</th><th>File</th><th>Finding</th>"
                     "</tr></thead><tbody>")
        for row in rows:
            parts.append(
                "<tr>"
                f"<td>{pill(row['severity'])}</td>"
                f"<td class=\"mono\">{esc(row['rule'])}</td>"
                f"<td class=\"file\">{esc(row['file'])}</td>"
                f"<td>{esc(row['message'])}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
    else:
        parts.append('<h2>Findings</h2><p class="empty">No compatibility findings.</p>')

    parts.append("<h2>Inventory</h2><table><thead><tr><th>Metric</th><th>Value</th>"
                 "</tr></thead><tbody>")
    counts_map = report.get("counts") or {}
    for label, value in (
        ("PE32 binaries", counts_map.get("PE32", 0)),
        ("PE64 binaries", counts_map.get("PE64", 0)),
        ("16-bit / DOS binaries", counts_map.get("NE16", 0)),
        ("Legacy drivers", counts_map.get("drivers", 0)),
        ("InstallShield 6 CAB sets", counts_map.get("installshield_cabs", 0)),
        ("Off-screen INI keys", len(report.get("offscreen_ini_keys") or [])),
        ("Read-only binaries", len(report.get("readonly_binaries") or [])),
        ("Files that could not be read", len(report.get("unparsed") or [])),
        ("UAC Program Files risk", "yes" if report.get("uac_program_files_risk") else "no"),
    ):
        parts.append(f"<tr><td>{esc(str(label))}</td><td class=\"mono\">{esc(str(value))}</td></tr>")
    parts.append("</tbody></table>")

    parts.append('<footer>Generated by gentool '
                 f'{esc(str(report.get("schema_version", "")))} · '
                 "no external requests · <span class=\"mono\">gentool scan --format html</span>"
                 "</footer>")
    parts.append("</div></body></html>")
    return "\n".join(parts) + "\n"


def diff_to_json(diff: Dict[str, Any]) -> str:
    return json.dumps(diff, indent=2) + "\n"


__all__ = [
    "SEVERITY_ORDER",
    "collect_findings",
    "diff_reports",
    "diff_to_json",
    "scan_to_html",
]
