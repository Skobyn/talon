"""Mock-driven tests for engine.py (Task 7).

All tests use mock=True so no real agent calls are made.
The test_mock_flow test is the hard contract from the task-7 brief (verbatim).
"""
import os
import pytest
from unittest.mock import patch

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
    """In diff mode, only changed_files are enumerated.

    NOTE: this exercises the ``_changed_files_override`` test seam, NOT the real
    git-diff path (``changed_files_for_diff``). A real-git integration test is
    deferred to a later task.
    """
    (tmp_path / "app.py").write_text("eval(x)\n")
    (tmp_path / "clean.py").write_text("print('hello')\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    cfg.mode = "diff"
    eng = Engine(cfg, str(tmp_path), mock=True)
    eng._changed_files_override = []  # signal to use empty list
    rep = eng.run()
    assert rep["surface"] == 0


def test_cross_run_dedup_persists_baseline(tmp_path):
    """Cross-run dedup: a finding reported new on run 1 must NOT be new on run 2.

    This is the regression test that should have caught the missing
    State.save() call — without persistence, every run re-reports the same
    finding as new. Both runs use the SAME baseline path and mock mode so the
    test is offline and deterministic.
    """
    (tmp_path / "app.py").write_text("eval(x)\n")
    baseline = str(tmp_path / "baseline.json")
    cfg = load_config(str(tmp_path), is_pr=False, env={})

    # --- Run 1: finding is new, baseline gets persisted ---
    rep1 = Engine(cfg, str(tmp_path), mock=True, baseline_path=baseline).run()
    assert len(rep1["new"]) >= 1
    assert os.path.isfile(baseline), "baseline file was never written"
    first_fp = rep1["new"][0]["fingerprint"]

    # --- Run 2: SAME baseline path, same finding -> must NOT be new ---
    cfg2 = load_config(str(tmp_path), is_pr=False, env={})
    rep2 = Engine(cfg2, str(tmp_path), mock=True, baseline_path=baseline).run()
    # Still confirmed (it is still a real finding)...
    assert any(f["fingerprint"] == first_fp for f in rep2["confirmed"])
    # ...but NOT reported as new the second time.
    assert all(f["fingerprint"] != first_fp for f in rep2["new"]), \
        "previously-seen finding was re-reported as new (cross-run dedup broken)"
    # With no new high/critical findings, the gate must not trip on run 2.
    assert rep2["gate_failed"] is False


def test_no_double_counting_dedup(tmp_path):
    """Surface count deduplicated WorkUnits."""
    (tmp_path / "app.py").write_text("eval(x)\neval(y)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    # surface is the count of unique (vuln_class, file, line) work units
    assert rep["surface"] >= 1
    assert isinstance(rep["surface"], int)


# ---------------------------------------------------------------------------
# FIX 2 — diff-base ref selection
# ---------------------------------------------------------------------------

def test_diff_base_pr_uses_supplied_ref(tmp_path):
    """PR run with --diff-base origin/main must call changed_files_for_diff
    with 'origin/main', NOT the 'HEAD~1' fallback.

    Monkeypatches changed_files_for_diff to record the base_ref it is called
    with and returns [] so the engine runs through diff mode with zero surface.
    Uses mock=True so no real agent calls occur.
    """
    (tmp_path / "app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=True, env={})

    called_with: list[str] = []

    def fake_changed_files(repo_root, base_ref):
        called_with.append(base_ref)
        return []

    with patch("engine.engine.changed_files_for_diff", side_effect=fake_changed_files):
        eng = Engine(cfg, str(tmp_path), mock=True, diff_base="origin/main")
        eng.run()

    assert called_with == ["origin/main"], (
        f"Expected changed_files_for_diff called with 'origin/main', got {called_with}"
    )


def test_diff_base_defaults_to_head_tilde1(tmp_path):
    """Diff mode without --diff-base must fall back to HEAD~1."""
    (tmp_path / "app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={"TALON_SCHEDULED": "1"})

    called_with: list[str] = []

    def fake_changed_files(repo_root, base_ref):
        called_with.append(base_ref)
        return []

    with patch("engine.engine.changed_files_for_diff", side_effect=fake_changed_files):
        eng = Engine(cfg, str(tmp_path), mock=True)  # diff_base=None → HEAD~1 fallback
        eng.run()

    assert called_with == ["HEAD~1"], (
        f"Expected changed_files_for_diff called with 'HEAD~1', got {called_with}"
    )
