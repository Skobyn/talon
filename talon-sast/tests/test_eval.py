"""Eval fixtures: surface-level RECALL and FALSE-POSITIVE tests for talon-sast.

Two fixture repos live under tests/fixtures/:
  vuln_repo/  -- deliberately-vulnerable code with one sink per core class.
  clean_repo/ -- safe equivalents using parameterised queries, safe loaders,
                 no shell execution, no hardcoded credentials.

RECALL test: enumerate_surface(vuln_repo) must surface every planted core class.
FP test:     enumerate_surface(clean_repo) must yield NO rce/sqli/deserialization hits.

Note: this is a *surface-level* (regex/ripgrep) FP check only.  The agent
hunt/validate layer is a separate manual/CI evaluation, not a unit test.
"""
from __future__ import annotations

import os
import pathlib

import pytest

from engine.code_surface import enumerate_surface
from engine.scope import PathScope

# ---------------------------------------------------------------------------
# Fixture paths
# ---------------------------------------------------------------------------

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
VULN_REPO = str(FIXTURES / "vuln_repo")
CLEAN_REPO = str(FIXTURES / "clean_repo")

_FULL_SCOPE = PathScope(["**"], [])

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _surface(repo: str) -> list[dict]:
    return enumerate_surface(repo, _FULL_SCOPE, log=lambda _: None)


# ---------------------------------------------------------------------------
# RECALL tests — vuln_repo must surface every planted core class
# ---------------------------------------------------------------------------

# Minimum required vuln classes that must be found (superset assertion).
# Also planted: xss, ssrf, lfi, ssti — all checked in test_vuln_repo_all_classes.
REQUIRED_CLASSES = {"rce", "sqli", "deserialization", "secret"}


def test_vuln_repo_recall_required_classes():
    """RECALL: enumerate_surface must find all four required core classes."""
    units = _surface(VULN_REPO)
    found = {u["vuln_class"] for u in units}
    missing = REQUIRED_CLASSES - found
    assert not missing, (
        f"Surface-level recall failed — planted classes not found: {missing}\n"
        f"Classes surfaced: {sorted(found)}"
    )


def test_vuln_repo_rce_python():
    """RECALL: rce — BOTH os.system and bare eval sinks in app.py are surfaced.

    Asserts two distinct rce snippets so a future break of either the
    `\\beval\\(` pattern or the `os\\.system\\(` pattern is caught here.
    """
    units = _surface(VULN_REPO)
    rce_app = [
        u for u in units
        if u["vuln_class"] == "rce" and os.path.basename(u["file"]) == "app.py"
    ]
    rce_files = {os.path.basename(u["file"]) for u in units if u["vuln_class"] == "rce"}
    assert "app.py" in rce_files, f"rce not found in app.py; rce files: {rce_files}"

    snippets = [u["snippet"] for u in rce_app]
    assert len(rce_app) >= 2, f"Expected >=2 rce hits in app.py; got: {snippets}"
    assert any("eval(" in s for s in snippets), (
        f"Expected a bare eval( rce hit in app.py; got: {snippets}"
    )
    assert any("os.system" in s for s in snippets), (
        f"Expected an os.system rce hit in app.py; got: {snippets}"
    )


def test_vuln_repo_rce_js():
    """RECALL: rce — child_process sink in server.js is surfaced."""
    units = _surface(VULN_REPO)
    rce_files = {os.path.basename(u["file"]) for u in units if u["vuln_class"] == "rce"}
    assert "server.js" in rce_files, f"rce not found in server.js; rce files: {rce_files}"


def test_vuln_repo_sqli_concat():
    """RECALL: sqli — string-concatenation SELECT is surfaced in app.py."""
    units = _surface(VULN_REPO)
    sqli = [u for u in units if u["vuln_class"] == "sqli" and os.path.basename(u["file"]) == "app.py"]
    assert sqli, "sqli not found in app.py"
    snippets = [u["snippet"] for u in sqli]
    # At least one hit should be the SELECT concat form
    assert any("SELECT" in s for s in snippets), (
        f"Expected a SELECT-based sqli hit; got: {snippets}"
    )


def test_vuln_repo_sqli_fstring():
    """RECALL: sqli — f-string execute() form is surfaced in app.py."""
    units = _surface(VULN_REPO)
    sqli = [u for u in units if u["vuln_class"] == "sqli" and os.path.basename(u["file"]) == "app.py"]
    snippets = [u["snippet"] for u in sqli]
    assert any('execute(f"' in s or "execute(f'" in s for s in snippets), (
        f"Expected an f-string execute() sqli hit; got: {snippets}"
    )


def test_vuln_repo_deserialization_pickle():
    """RECALL: deserialization — pickle.loads is surfaced in app.py."""
    units = _surface(VULN_REPO)
    deser = [u for u in units if u["vuln_class"] == "deserialization"]
    snippets = [u["snippet"] for u in deser]
    assert any("pickle.loads" in s for s in snippets), (
        f"Expected pickle.loads deserialization hit; got: {snippets}"
    )


def test_vuln_repo_deserialization_yaml():
    """RECALL: deserialization — yaml.load without SafeLoader is surfaced."""
    units = _surface(VULN_REPO)
    deser = [u for u in units if u["vuln_class"] == "deserialization"]
    snippets = [u["snippet"] for u in deser]
    assert any("yaml.load" in s for s in snippets), (
        f"Expected yaml.load deserialization hit; got: {snippets}"
    )


def test_vuln_repo_secret_connection_string():
    """RECALL: secret — hardcoded DB connection string with credentials is surfaced."""
    units = _surface(VULN_REPO)
    secrets = [u for u in units if u["vuln_class"] == "secret"]
    assert secrets, "No secret findings in vuln_repo"
    snippets = [u["snippet"] for u in secrets]
    assert any("postgresql://" in s or "://" in s for s in snippets), (
        f"Expected a connection-string secret hit; got: {snippets}"
    )


def test_vuln_repo_secret_aws_key():
    """RECALL: secret — hardcoded AWS access key ID (AKIA...) is surfaced.

    Exercises the AKIA[0-9A-Z]{16} pattern directly so a future break of it
    is caught here (the connection-string case alone would mask it).
    """
    units = _surface(VULN_REPO)
    secrets = [u for u in units if u["vuln_class"] == "secret"]
    snippets = [u["snippet"] for u in secrets]
    assert any("AKIA" in s for s in snippets), (
        f"Expected an AKIA AWS-key secret hit; got: {snippets}"
    )


def test_vuln_repo_all_classes():
    """RECALL: all planted classes (including xss, ssrf, lfi, ssti) are surfaced."""
    units = _surface(VULN_REPO)
    found = {u["vuln_class"] for u in units}
    expected = {"rce", "sqli", "deserialization", "secret", "xss", "ssrf", "lfi", "ssti"}
    missing = expected - found
    assert not missing, (
        f"Some planted classes missing from surface: {missing}\n"
        f"Found: {sorted(found)}"
    )


# ---------------------------------------------------------------------------
# FALSE-POSITIVE tests — clean_repo must not surface rce/sqli/deserialization
# ---------------------------------------------------------------------------

def test_clean_repo_no_rce():
    """FP: clean_repo must produce zero rce findings."""
    units = _surface(CLEAN_REPO)
    rce = [u for u in units if u["vuln_class"] == "rce"]
    assert not rce, (
        f"False-positive rce hits on clean_repo:\n"
        + "\n".join(f"  {os.path.basename(u['file'])}:{u['line']}  {u['snippet']}" for u in rce)
    )


def test_clean_repo_no_sqli():
    """FP: clean_repo must produce zero sqli findings."""
    units = _surface(CLEAN_REPO)
    sqli = [u for u in units if u["vuln_class"] == "sqli"]
    assert not sqli, (
        f"False-positive sqli hits on clean_repo:\n"
        + "\n".join(f"  {os.path.basename(u['file'])}:{u['line']}  {u['snippet']}" for u in sqli)
    )


def test_clean_repo_no_deserialization():
    """FP: clean_repo must produce zero deserialization findings."""
    units = _surface(CLEAN_REPO)
    deser = [u for u in units if u["vuln_class"] == "deserialization"]
    assert not deser, (
        f"False-positive deserialization hits on clean_repo:\n"
        + "\n".join(f"  {os.path.basename(u['file'])}:{u['line']}  {u['snippet']}" for u in deser)
    )


def test_clean_repo_fp_summary():
    """FP: combined gate — no rce/sqli/deserialization in clean_repo."""
    units = _surface(CLEAN_REPO)
    fp = [u for u in units if u["vuln_class"] in {"rce", "sqli", "deserialization"}]
    assert not fp, (
        f"Surface-level FP gate failed — {len(fp)} false-positive(s) on clean_repo:\n"
        + "\n".join(
            f"  [{u['vuln_class']}] {os.path.basename(u['file'])}:{u['line']}  {u['snippet']}"
            for u in fp
        )
    )
