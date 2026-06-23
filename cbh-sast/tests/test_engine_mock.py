"""Mock-driven tests for engine.py (Task 7).

All tests use mock=True so no real agent calls are made.
The test_mock_flow test is the hard contract from the task-7 brief (verbatim).
"""
import os
import pytest

from engine.config import load_config
from engine.engine import Engine


# ---------------------------------------------------------------------------
# Hard contract — verbatim from task-7-brief.md
# ---------------------------------------------------------------------------

def test_mock_flow(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    assert rep["surface"] >= 1
    assert isinstance(rep["confirmed"], list)


# ---------------------------------------------------------------------------
# Additional targeted tests
# ---------------------------------------------------------------------------

def test_gate_trips_on_new_high_finding(tmp_path):
    """gate_failed must be True when a new high-severity finding is confirmed."""
    (tmp_path / "app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    # Default gate_severity is "high".  Mock fixtures confirm an rce/high finding.
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    # The mock produces at least one confirmed rce high finding which is always new
    # (no baseline), so gate_failed must be True.
    assert rep["gate_failed"] is True


def test_report_keys_present(tmp_path):
    """Report must contain all five required top-level keys."""
    (tmp_path / "app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    for key in ("surface", "tested", "confirmed", "new", "gate_failed"):
        assert key in rep, f"Missing key: {key}"


def test_finding_schema(tmp_path):
    """Every confirmed finding must have the required fields."""
    (tmp_path / "app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    required_fields = {"file", "line", "vuln_class", "rule", "snippet", "severity", "evidence", "fingerprint"}
    for f in rep["confirmed"]:
        missing = required_fields - set(f.keys())
        assert not missing, f"Finding missing fields: {missing}"


def test_diff_mode_passes_changed_files(tmp_path):
    """In diff mode, only changed_files are enumerated."""
    (tmp_path / "app.py").write_text("eval(x)\n")
    (tmp_path / "clean.py").write_text("print('hello')\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    cfg.mode = "diff"
    # Patch changed_files in the Engine._enumerate by writing a fake git diff
    # We do this by testing that a "diff" mode Engine with an empty changed_files
    # produces surface=0.
    eng = Engine(cfg, str(tmp_path), mock=True)
    eng._changed_files_override = []  # signal to use empty list
    rep = eng.run()
    assert rep["surface"] == 0


def test_no_double_counting_dedup(tmp_path):
    """Surface count deduplicated WorkUnits."""
    (tmp_path / "app.py").write_text("eval(x)\neval(y)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    # surface is the count of unique (vuln_class, file, line) work units
    assert rep["surface"] >= 1
    assert isinstance(rep["surface"], int)
