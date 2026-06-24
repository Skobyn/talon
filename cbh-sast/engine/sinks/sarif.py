"""sarif.py — SARIF 2.1.0 output sink for cbh-sast.

Public interface
----------------
    write_sarif(report, out_path)

        Write a valid SARIF 2.1.0 JSON file to ``out_path`` and a markdown
        ``report.md`` sibling in the same directory.

        ``report`` is the dict produced by Engine.run():
            {
                "surface":    int,
                "tested":     int,
                "confirmed":  list[finding],   # findings emitted to SARIF
                "new":        list[finding],
                "gate_failed": bool,
            }

        A finding dict has keys:
            file, line, vuln_class, rule, snippet, severity, evidence, fingerprint

Severity → SARIF level map
--------------------------
    critical / high  →  "error"
    medium           →  "warning"
    low / info       →  "note"
"""
from __future__ import annotations

import json
import pathlib
from typing import Any

# Module-level severity → SARIF level map (used by tests and callers).
SEVERITY_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SARIF_SCHEMA_URL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def _code_flows(flow: dict[str, Any]) -> list[dict[str, Any]]:
    """Build a SARIF codeFlows array from a finding's flow field."""
    source = flow.get("source", {})
    sink = flow.get("sink", {})

    def _line_for(path: str) -> int:
        if path == source.get("file"):
            return int(source.get("line") or 1)
        if path == sink.get("file"):
            return int(sink.get("line") or 1)
        return 1

    locations = [
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": _line_for(path)},
                }
            }
        }
        for path in flow.get("candidate_files", [])
    ]
    return [{"threadFlows": [{"locations": locations}]}]


def _esc(value: Any) -> str:
    """Escape a value for safe interpolation into a markdown table cell.

    A literal ``|`` in a cell value would otherwise be parsed as a column
    separator, breaking the table layout (and enabling table-injection).
    """
    return str(value).replace("|", "\\|")


def _finding_to_result(finding: dict[str, Any]) -> dict[str, Any]:
    """Convert a cbh-sast finding dict to a SARIF result object."""
    severity = (finding.get("severity") or "medium").lower()
    level = SEVERITY_LEVEL.get(severity, "warning")
    rule = finding.get("rule") or finding.get("vuln_class") or "unknown"
    evidence = finding.get("evidence") or ""
    message_text = f"[{rule}] {evidence}" if evidence else f"[{rule}] {severity} finding"

    result = {
        "ruleId": finding.get("vuln_class") or rule,
        "level": level,
        "message": {"text": message_text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": finding.get("file") or "",
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": int(finding.get("line") or 1),
                    },
                }
            }
        ],
        "fingerprints": {
            "cbh-sast/v1": finding.get("fingerprint") or "",
        },
    }
    if finding.get("flow"):
        result["codeFlows"] = _code_flows(finding["flow"])
    return result


def _build_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Build the SARIF 2.1.0 document from a report dict."""
    confirmed = report.get("confirmed") or []
    results = [_finding_to_result(f) for f in confirmed]

    return {
        "$schema": _SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cbh-sast",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/jetsupport/Claude-BugHunter",
                        "rules": [],
                    }
                },
                "results": results,
            }
        ],
    }


def _build_report_md(report: dict[str, Any]) -> str:
    """Build a markdown report string from the report dict."""
    confirmed = report.get("confirmed") or []
    new = report.get("new") or []
    gate = "FAIL" if report.get("gate_failed") else "PASS"

    lines: list[str] = [
        "# cbh-sast Security Report",
        "",
        f"**Findings:** {len(confirmed)} confirmed, {len(new)} new  |  **Gate:** {gate}",
        "",
    ]

    if confirmed:
        lines += [
            "## Confirmed Findings",
            "",
            "| Severity | Vuln Class | File:Line | Rule | Evidence |",
            "|----------|-----------|-----------|------|----------|",
        ]
        for f in confirmed:
            sev = _esc(f.get("severity", "unknown"))
            vc = _esc(f.get("vuln_class", ""))
            location = _esc(f"{f.get('file', '')}:{f.get('line', '')}")
            rule = _esc(f.get("rule", ""))
            evidence = _esc((f.get("evidence") or "")[:120])
            lines.append(f"| {sev} | {vc} | {location} | {rule} | {evidence} |")
        lines.append("")
    else:
        lines += ["## Confirmed Findings", "", "_No confirmed findings._", ""]

    return "\n".join(lines)


def write_sarif(report: dict[str, Any], out_path: str) -> None:
    """Write SARIF 2.1.0 JSON to ``out_path`` and a ``report.md`` sibling.

    Parameters
    ----------
    report:
        The dict produced by ``Engine.run()``.
    out_path:
        Destination file path for the ``.sarif`` / ``.json`` file.
        The ``report.md`` sibling is written in the same directory.
    """
    out = pathlib.Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    sarif_doc = _build_sarif(report)
    out.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    md_path = out.parent / "report.md"
    md_path.write_text(_build_report_md(report), encoding="utf-8")
