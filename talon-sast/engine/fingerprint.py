"""
fingerprint.py — stable finding identity for dedup.

Formula: sha256(hex) of "{file}|{vuln_class}|{rule}|{normalized_snippet}"
Line number is deliberately excluded so line-drift does not create duplicates.
"""

import hashlib
import re


def _normalize_snippet(snippet: str) -> str:
    """Remove all whitespace so snippets differing only in spacing are equal.

    Example: "eval( x )" and "eval(x)" both normalize to "eval(x)".
    """
    return re.sub(r"\s+", "", snippet)


def fingerprint(finding: dict) -> str:
    """Return a stable sha256 hex digest for *finding*.

    Keys used: file, vuln_class, rule, snippet. All accessed with a default
    of "" so partial findings (e.g. a Task 4 WorkUnit with no ``rule`` key)
    never raise KeyError.
    The line field is intentionally ignored.
    """
    normalized = _normalize_snippet(finding.get("snippet", ""))
    raw = f"{finding.get('file', '')}|{finding.get('vuln_class', '')}|{finding.get('rule', '')}|{normalized}"
    return hashlib.sha256(raw.encode()).hexdigest()


def flow_fingerprint(flow: dict, rule: str) -> str:
    """Return a stable sha256 hex digest identifying a taint FLOW.

    Keyed on sink.file, vuln_class, rule, source.file and source.kind.
    Line numbers, candidate_files, and snippets are intentionally excluded so
    path/line drift across commits does not create duplicate findings.
    """
    src = flow.get("source", {})
    sink = flow.get("sink", {})
    raw = (
        f"{sink.get('file', '')}|{flow.get('vuln_class', '')}|{rule}|"
        f"{src.get('file', '')}|{src.get('kind', '')}"
    )
    return hashlib.sha256(raw.encode()).hexdigest()
