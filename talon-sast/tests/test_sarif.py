"""test_sarif.py — TDD tests for engine/sinks/sarif.py

Step 1: write failing tests.
Step 4: after implementation these must all pass.
"""
from __future__ import annotations

import json
import pathlib
import tempfile

import pytest

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FINDING_CRITICAL = {
    "file": "src/app.py",
    "line": 42,
    "vuln_class": "rce",
    "rule": "rce/eval",
    "snippet": "eval(user_input)",
    "severity": "critical",
    "evidence": "eval() on user-controlled data allows arbitrary code execution",
    "fingerprint": "abc123",
}

FINDING_MEDIUM = {
    "file": "src/views.py",
    "line": 10,
    "vuln_class": "xss",
    "rule": "xss/reflected",
    "snippet": "return render(request, template, {'val': user_input})",
    "severity": "medium",
    "evidence": "user_input reflected in response without escaping",
    "fingerprint": "def456",
}

REPORT = {
    "surface": 20,
    "tested": 15,
    "confirmed": [FINDING_CRITICAL, FINDING_MEDIUM],
    "new": [FINDING_CRITICAL],
    "gate_failed": True,
}


# ---------------------------------------------------------------------------
# Minimal SARIF 2.1.0 JSON Schema subset for jsonschema validation
# ---------------------------------------------------------------------------

SARIF_SCHEMA_SUBSET = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["$schema", "version", "runs"],
    "properties": {
        "$schema": {"type": "string"},
        "version": {"const": "2.1.0"},
        "runs": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["tool", "results"],
                "properties": {
                    "tool": {
                        "type": "object",
                        "required": ["driver"],
                        "properties": {
                            "driver": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {
                                    "name": {"const": "talon-sast"},
                                },
                            }
                        },
                    },
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["ruleId", "level", "message", "locations"],
                            "properties": {
                                "ruleId": {"type": "string"},
                                "level": {
                                    "type": "string",
                                    "enum": ["error", "warning", "note"],
                                },
                                "message": {
                                    "type": "object",
                                    "required": ["text"],
                                    "properties": {"text": {"type": "string"}},
                                },
                                "locations": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {
                                        "type": "object",
                                        "required": ["physicalLocation"],
                                        "properties": {
                                            "physicalLocation": {
                                                "type": "object",
                                                "required": ["artifactLocation", "region"],
                                                "properties": {
                                                    "artifactLocation": {
                                                        "type": "object",
                                                        "required": ["uri"],
                                                        "properties": {
                                                            "uri": {"type": "string"}
                                                        },
                                                    },
                                                    "region": {
                                                        "type": "object",
                                                        "required": ["startLine"],
                                                        "properties": {
                                                            "startLine": {"type": "integer"}
                                                        },
                                                    },
                                                },
                                            }
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
    },
}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_write_sarif_produces_valid_sarif_schema():
    """write_sarif writes a file that passes minimal SARIF 2.1.0 schema validation."""
    from jsonschema import Draft202012Validator

    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))

        assert out_path.exists(), "SARIF output file was not created"
        data = json.loads(out_path.read_text())

        validator = Draft202012Validator(SARIF_SCHEMA_SUBSET)
        errors = list(validator.iter_errors(data))
        assert not errors, f"SARIF schema validation failed:\n" + "\n".join(
            str(e) for e in errors
        )


def test_write_sarif_tool_driver_name():
    """runs[0].tool.driver.name must equal 'talon-sast'."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        data = json.loads(out_path.read_text())
        assert data["runs"][0]["tool"]["driver"]["name"] == "talon-sast"


def test_write_sarif_result_count_matches_confirmed():
    """runs[0].results must have one entry per confirmed finding."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        data = json.loads(out_path.read_text())
        results = data["runs"][0]["results"]
        assert len(results) == len(REPORT["confirmed"])


def test_write_sarif_level_mapping_critical_to_error():
    """critical severity must map to SARIF level 'error'."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        data = json.loads(out_path.read_text())
        results = data["runs"][0]["results"]
        # find the critical finding (ruleId == "rce")
        rce_results = [r for r in results if r["ruleId"] == "rce"]
        assert rce_results, "Expected a result with ruleId='rce'"
        assert rce_results[0]["level"] == "error"


def test_write_sarif_level_mapping_medium_to_warning():
    """medium severity must map to SARIF level 'warning'."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        data = json.loads(out_path.read_text())
        results = data["runs"][0]["results"]
        xss_results = [r for r in results if r["ruleId"] == "xss"]
        assert xss_results, "Expected a result with ruleId='xss'"
        assert xss_results[0]["level"] == "warning"


def test_write_sarif_locations_file_and_line():
    """Each result must have artifactLocation.uri and region.startLine."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        data = json.loads(out_path.read_text())
        results = data["runs"][0]["results"]
        for r in results:
            loc = r["locations"][0]["physicalLocation"]
            assert loc["artifactLocation"]["uri"]
            assert isinstance(loc["region"]["startLine"], int)
            assert loc["region"]["startLine"] > 0


def test_write_sarif_message_contains_rule_and_evidence():
    """message.text should contain the rule and evidence from the finding."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        data = json.loads(out_path.read_text())
        results = data["runs"][0]["results"]
        rce_results = [r for r in results if r["ruleId"] == "rce"]
        msg = rce_results[0]["message"]["text"]
        assert "rce/eval" in msg or "eval" in msg.lower()
        assert "arbitrary code" in msg.lower() or "eval" in msg.lower()


def test_write_sarif_sibling_report_md_exists():
    """write_sarif must also write a report.md sibling next to the SARIF file."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        sibling = pathlib.Path(td) / "report.md"
        assert sibling.exists(), "report.md sibling was not created"


def test_write_sarif_sibling_report_md_mentions_finding():
    """report.md sibling must mention at least one finding rule/vuln_class."""
    from engine.sinks.sarif import write_sarif

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(REPORT, str(out_path))
        sibling = pathlib.Path(td) / "report.md"
        content = sibling.read_text()
        # Should mention at least one of the vuln classes or rules
        assert "rce" in content.lower() or "xss" in content.lower()


def test_write_sarif_empty_report():
    """write_sarif handles an empty confirmed list without error."""
    from engine.sinks.sarif import write_sarif

    empty_report = {
        "surface": 5,
        "tested": 5,
        "confirmed": [],
        "new": [],
        "gate_failed": False,
    }

    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(empty_report, str(out_path))
        data = json.loads(out_path.read_text())
        assert data["runs"][0]["results"] == []


def test_write_sarif_report_md_escapes_pipe_in_cells():
    """A cell value containing a literal '|' must be escaped in the report.md
    table so the row keeps its column count and is not broken/injected."""
    from engine.sinks.sarif import write_sarif

    finding = {
        "file": "src/a|b.py",
        "line": 7,
        "vuln_class": "sqli|orm",
        "rule": "rule|with|pipes",
        "snippet": "x",
        "severity": "high",
        "evidence": "ev|idence",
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
        out_path = pathlib.Path(td) / "results.sarif"
        write_sarif(report, str(out_path))
        content = (pathlib.Path(td) / "report.md").read_text()

        # Every pipe-containing cell must be escaped.
        assert "sqli\\|orm" in content
        assert "rule\\|with\\|pipes" in content
        assert "src/a\\|b.py:7" in content
        assert "ev\\|idence" in content

        # The data row must have exactly 5 columns (6 unescaped pipes).
        data_rows = [
            ln
            for ln in content.splitlines()
            if ln.startswith("|") and "sqli" in ln
        ]
        assert len(data_rows) == 1, "Expected exactly one matching data row"
        row = data_rows[0]
        unescaped = row.replace("\\|", "").count("|")
        assert unescaped == 6, (
            f"Expected 6 unescaped pipes (5 columns) but found {unescaped} in: {row}"
        )


def test_finding_to_result_emits_codeflows_for_flow():
    """finding with a flow field should emit codeFlows."""
    from engine.sinks.sarif import _finding_to_result

    finding = {
        "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
        "severity": "high", "evidence": "taint -> execute", "fingerprint": "fp",
        "flow": {
            "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
            "sink": {"file": "db.py", "line": 9, "rule": "sqli/taint"},
            "candidate_files": ["handler.py", "db.py"],
            "path_len": 1,
        },
    }
    result = _finding_to_result(finding)
    flows = result["codeFlows"]
    locs = flows[0]["threadFlows"][0]["locations"]
    uris = [l["location"]["physicalLocation"]["artifactLocation"]["uri"] for l in locs]
    assert uris == ["handler.py", "db.py"]
    # the source endpoint keeps its real line number
    assert locs[0]["location"]["physicalLocation"]["region"]["startLine"] == 2


def test_finding_to_result_no_codeflows_without_flow():
    """finding without a flow field should not have codeFlows."""
    from engine.sinks.sarif import _finding_to_result

    result = _finding_to_result({"file": "x.py", "line": 1, "vuln_class": "rce"})
    assert "codeFlows" not in result
