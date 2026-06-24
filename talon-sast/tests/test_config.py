import os
import pytest
from engine.config import load_config, _parse_yaml_subset

def test_defaults_when_no_file(tmp_path):
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    assert cfg.gate_severity == "high"
    assert cfg.sinks["sarif"] is True and cfg.sinks["summary"] is True
    assert cfg.sinks["pr_comments"] is False
    assert cfg.mode == "full"

def test_pr_forces_diff_mode(tmp_path):
    cfg = load_config(str(tmp_path), is_pr=True, env={})
    assert cfg.mode == "diff"

def test_reads_yaml_subset(tmp_path):
    (tmp_path / ".talon-sast.yml").write_text(
        "gate_severity: critical\nsinks:\n  workitems: true\npaths_exclude:\n  - vendor/\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    assert cfg.gate_severity == "critical"
    assert cfg.sinks["workitems"] is True
    assert "vendor/" in cfg.paths_exclude

def test_scheduled_env_forces_diff_mode(tmp_path):
    cfg = load_config(str(tmp_path), is_pr=False, env={"TALON_SCHEDULED": "1"})
    assert cfg.mode == "diff"

def test_sarif_and_summary_always_forced_on(tmp_path):
    (tmp_path / ".talon-sast.yml").write_text(
        "sinks:\n  sarif: false\n  summary: false\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    assert cfg.sinks["sarif"] is True
    assert cfg.sinks["summary"] is True


def test_mixed_block_raises_value_error():
    """A block key with BOTH list items AND key: value children must raise ValueError.

    Regression guard for FIX 5: the guard in _parse_yaml_subset that prevents
    mixed-content blocks has no test, so a refactor could silently drop it.
    """
    mixed_yaml = (
        "bad_block:\n"
        "  - item_one\n"
        "  child_key: scalar_value\n"
    )
    with pytest.raises(ValueError, match="Mixed-content block"):
        _parse_yaml_subset(mixed_yaml)


def test_flow_config_defaults_and_overrides(tmp_path):
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    assert cfg.max_flows == 20
    assert cfg.flow_depth == 3
    assert cfg.enable_flows is True

    (tmp_path / ".talon-sast.yml").write_text(
        "max_flows: 5\nflow_depth: 2\nenable_flows: false\n", encoding="utf-8"
    )
    cfg2 = load_config(str(tmp_path), is_pr=False, env={})
    assert cfg2.max_flows == 5
    assert cfg2.flow_depth == 2
    assert cfg2.enable_flows is False
