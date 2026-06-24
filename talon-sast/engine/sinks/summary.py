"""summary.py — Markdown summary sink for talon-sast.

Public interface
----------------
    write_summary(report, out_path)

        Write a markdown summary table to ``out_path``.

        Emitting ``##vso[task.uploadsummary]<path>`` is the caller's
        responsibility — this function only writes the file.

        ``report`` is the dict produced by Engine.run():
            {
                "surface":    int,
                "tested":     int,
                "confirmed":  list[finding],
                "new":        list[finding],
                "gate_failed": bool,
            }

        A finding dict has keys:
            file, line, vuln_class, rule, snippet, severity, evidence, fingerprint
"""
from __future__ import annotations

import pathlib
from typing import Any


def _esc(value: Any) -> str:
    """Escape a value for safe interpolation into a markdown table cell.

    A literal ``|`` in a cell value would otherwise be parsed as a column
    separator, breaking the table layout (and enabling table-injection).
    """
    return str(value).replace("|", "\\|")


def _build_summary(report: dict[str, Any]) -> str:
    """Return the full markdown summary string."""
    confirmed = report.get("confirmed") or []
    new = report.get("new") or []
    gate = "FAIL" if report.get("gate_failed") else "PASS"

    lines: list[str] = [
        "# talon-sast Summary",
        "",
        f"**{len(confirmed)} findings**, **{len(new)} new** — gate: **{gate}**",
        "",
        f"Surface: {report.get('surface', 0)}  |  Tested: {report.get('tested', 0)}",
        "",
    ]

    if confirmed:
        lines += [
            "## Findings",
            "",
            "| Severity | Vuln Class | File:Line | Rule |",
            "|----------|-----------|-----------|------|",
        ]
        for f in confirmed:
            sev = _esc(f.get("severity", "unknown"))
            vc = _esc(f.get("vuln_class", ""))
            location = _esc(f"{f.get('file', '')}:{f.get('line', '')}")
            rule = _esc(f.get("rule", ""))
            lines.append(f"| {sev} | {vc} | {location} | {rule} |")
        lines.append("")
    else:
        lines += ["## Findings", "", "_No confirmed findings._", ""]

    flows = [f for f in confirmed if f.get("flow")]
    if flows:
        lines += ["## Taint Flows", ""]
        for f in flows:
            flow = f["flow"]
            src = flow["source"]
            sink = flow["sink"]
            chain = " → ".join(_esc(p) for p in flow.get("candidate_files", []))
            lines.append(
                f"- **{_esc(f.get('vuln_class', ''))}** "
                f"`{_esc(src.get('kind', ''))}` "
                f"{_esc(src.get('file', ''))}:{_esc(src.get('line', ''))} "
                f"→ … → {_esc(sink.get('file', ''))}:{_esc(sink.get('line', ''))}  \n"
                f"  path: {chain}"
            )
        lines.append("")

    return "\n".join(lines)


def write_summary(report: dict[str, Any], out_path: str) -> None:
    """Write a markdown summary to ``out_path``.

    Parameters
    ----------
    report:
        The dict produced by ``Engine.run()``.
    out_path:
        Destination file path for the markdown summary.

    Note
    ----
    Callers that integrate with Azure Pipelines must emit
    ``##vso[task.uploadsummary]<out_path>`` themselves after this call.
    """
    out = pathlib.Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_build_summary(report), encoding="utf-8")
