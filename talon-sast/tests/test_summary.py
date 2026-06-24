"""test_summary.py — TDD tests for engine/sinks/summary.py

Step 1: write failing tests.
Step 4: after implementation these must all pass.
"""
from __future__ import annotations

import pathlib
import tempfile

import pytest

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FINDING_HIGH = {
    "file": "src/auth.py",
    "line": 88,
    "vuln_class": "auth-bypass",
    "rule": "auth/jwt-none",
    "snippet": "if alg == 'none': pass",
    "severity": "high",
    "evidence": "JWT algorithm 'none' accepted, signature not verified",
    "fingerprint": "aaa111",
}

FINDING_LOW = {
    "file": "src/utils.py",
    "line": 5,
    "vuln_class": "info-leak",
    "rule": "info-leak/stack-trace",
    "snippet": "return traceback.format_exc()",
    "severity": "low",
    "evidence": "Stack trace exposed to end user",
    "fingerprint": "bbb222",
}

FINDING_CRITICAL = {
    "file": "src/db.py",
    "line": 23,
    "vuln_class": "sqli",
    "rule": "sqli/string-concat",
    "snippet": "query = 'SELECT * FROM users WHERE id=' + user_id",
    "severity": "critical",
    "evidence": "User-controlled value concatenated directly into SQL",
    "fingerprint": "ccc333",
}

REPORT_MULTI = {
    "surface": 30,
    "tested": 20,
    "confirmed": [FINDING_HIGH, FINDING_LOW, FINDING_CRITICAL],
    "new": [FINDING_HIGH, FINDING_CRITICAL],
    "gate_failed": True,
}

REPORT_EMPTY = {
    "surface": 10,
    "tested": 10,
    "confirmed": [],
    "new": [],
    "gate_failed": False,
}

REPORT_SINGLE = {
    "surface": 5,
    "tested": 5,
    "confirmed": [FINDING_HIGH],
    "new": [],
    "gate_failed": False,
}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_write_summary_creates_file():
    """write_summary must create the output file."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        assert out_path.exists(), "summary.md was not created"


def test_write_summary_has_row_per_confirmed_finding():
    """Markdown must have one data row per confirmed finding."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text()
        # Each confirmed finding's rule should appear in the table
        for finding in REPORT_MULTI["confirmed"]:
            assert finding["rule"] in content, (
                f"Expected rule '{finding['rule']}' to appear in summary"
            )


def test_write_summary_count_header_confirmed():
    """Count header must reflect len(confirmed) via the exact header string."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text()
        assert "**3 findings**" in content, "Expected '**3 findings**' in header"


def test_write_summary_count_header_new():
    """Count header must reflect len(new) via the exact header string."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text()
        assert "**2 new**" in content, "Expected '**2 new**' in header"


def test_write_summary_gate_state_failed():
    """When gate_failed=True, 'fail' must appear in the summary."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text().lower()
        assert "fail" in content, "Expected 'fail' gate state in summary"


def test_write_summary_gate_state_pass():
    """When gate_failed=False, 'pass' must appear in the summary."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_SINGLE, str(out_path))
        content = out_path.read_text().lower()
        assert "pass" in content, "Expected 'pass' gate state in summary"


def test_write_summary_table_columns():
    """Table must have severity, vuln_class, file:line, and rule columns."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text().lower()
        assert "severity" in content
        assert "vuln_class" in content or "vuln" in content
        assert "rule" in content
        # file:line pattern — check that the file and line appear together
        assert "src/auth.py" in content
        assert "88" in content


def test_write_summary_each_finding_severity_present():
    """Each finding's severity value must appear in the table rows."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text().lower()
        for finding in REPORT_MULTI["confirmed"]:
            assert finding["severity"] in content, (
                f"Expected severity '{finding['severity']}' in summary"
            )


def test_write_summary_empty_report():
    """write_summary handles empty confirmed list gracefully."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_EMPTY, str(out_path))
        content = out_path.read_text()
        assert out_path.exists()
        assert "**0 findings**" in content  # 0 findings
        assert "pass" in content.lower()


def test_write_summary_no_vso_command_in_file():
    """write_summary must NOT emit the ##vso[] pipeline command — caller's job."""
    from engine.sinks.summary import write_summary

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(REPORT_MULTI, str(out_path))
        content = out_path.read_text()
        assert "##vso" not in content, (
            "The ##vso[] command must be emitted by the caller, not write_summary"
        )


def test_write_summary_escapes_pipe_in_cells():
    """A cell value containing a literal '|' must be escaped to '\\|' so the
    table row keeps its intended column count and is not broken/injected."""
    from engine.sinks.summary import write_summary

    finding = {
        "file": "src/a|b.py",
        "line": 7,
        "vuln_class": "sqli|orm",
        "rule": "rule|with|pipes",
        "snippet": "x",
        "severity": "high",
        "evidence": "ev",
        "fingerprint": "fp1",
    }
    report = {
        "surface": 1,
        "tested": 1,
        "confirmed": [finding],
        "new": [],
        "gate_failed": False,
    }

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "summary.md"
        write_summary(report, str(out_path))
        content = out_path.read_text()

        # The raw pipe must have been escaped.
        assert "sqli\\|orm" in content
        assert "rule\\|with\\|pipes" in content
        assert "src/a\\|b.py:7" in content

        # And the data row must have exactly 4 columns (5 unescaped pipes:
        # leading, 3 separators, trailing). Find the row and count.
        data_rows = [
            ln
            for ln in content.splitlines()
            if ln.startswith("|") and "sqli" in ln
        ]
        assert len(data_rows) == 1, "Expected exactly one matching data row"
        row = data_rows[0]
        # Count only unescaped pipes (column separators).
        unescaped = row.replace("\\|", "").count("|")
        assert unescaped == 5, (
            f"Expected 5 unescaped pipes (4 columns) but found {unescaped} in: {row}"
        )


def test_summary_renders_flow_chain():
    from engine.sinks.summary import _build_summary

    report = {
        "surface": 1, "tested": 0,
        "confirmed": [{
            "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
            "severity": "high",
            "flow": {
                "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
                "sink": {"file": "db.py", "line": 9},
                "candidate_files": ["handler.py", "util.py", "db.py"],
                "path_len": 2,
            },
        }],
        "new": [], "gate_failed": False,
    }
    md = _build_summary(report)
    assert "## Taint Flows" in md
    assert "handler.py:2" in md
    assert "→" in md
    assert "db.py:9" in md
