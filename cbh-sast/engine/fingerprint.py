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

    Keys used: file, vuln_class, rule, snippet.
    The line field is intentionally ignored.
    """
    normalized = _normalize_snippet(finding.get("snippet", ""))
    raw = f"{finding['file']}|{finding['vuln_class']}|{finding['rule']}|{normalized}"
    return hashlib.sha256(raw.encode()).hexdigest()
