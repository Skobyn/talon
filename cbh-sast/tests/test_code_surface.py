"""Tests for engine.code_surface — deterministic code-surface enumeration."""
from __future__ import annotations

import os
from engine.scope import PathScope
from engine.code_surface import enumerate_surface, detect_languages, changed_files_for_diff


# ---------------------------------------------------------------------------
# Brief's required contract tests (must match verbatim)
# ---------------------------------------------------------------------------

def test_finds_eval_sink(tmp_path):
    p = tmp_path / "app.py"
    p.write_text("import os\ndef f(x):\n    eval(x)\n")
    units = enumerate_surface(str(tmp_path), PathScope(["**"], []))
    classes = {u["vuln_class"] for u in units}
    assert "rce" in classes
    rce = [u for u in units if u["vuln_class"] == "rce"][0]
    assert rce["file"].endswith("app.py") and rce["line"] == 3


def test_diff_filters(tmp_path):
    (tmp_path / "a.py").write_text("eval(x)\n")
    (tmp_path / "b.py").write_text("eval(y)\n")
    units = enumerate_surface(str(tmp_path), PathScope(["**"], []), changed_files=["a.py"])
    assert all(u["file"].endswith("a.py") for u in units)


# ---------------------------------------------------------------------------
# Additional targeted tests
# ---------------------------------------------------------------------------

def test_scope_exclusion_honored(tmp_path):
    """Files excluded by scope are not returned."""
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "lib.py").write_text("eval(x)\n")
    (tmp_path / "src.py").write_text("eval(x)\n")
    scope = PathScope(["**"], ["vendor/**"])
    units = enumerate_surface(str(tmp_path), scope)
    for u in units:
        assert "vendor" not in u["file"], f"vendor file leaked: {u['file']}"


def test_workunit_fields(tmp_path):
    """Each WorkUnit has the required keys."""
    (tmp_path / "app.py").write_text("eval(x)\n")
    units = enumerate_surface(str(tmp_path), PathScope(["**"], []))
    assert units, "expected at least one work unit"
    for u in units:
        assert set(u.keys()) >= {"vuln_class", "file", "line", "source", "snippet"}


def test_dedup_same_file_line_class(tmp_path):
    """Identical (file, line, vuln_class) tuples appear only once."""
    (tmp_path / "app.py").write_text("eval(x)  # eval(\n")
    units = enumerate_surface(str(tmp_path), PathScope(["**"], []))
    rce_on_line1 = [u for u in units if u["vuln_class"] == "rce" and u["line"] == 1]
    # Both patterns may hit line 1 but same class → deduplicated to 1
    assert len(rce_on_line1) == 1


def test_no_rg_returns_empty(tmp_path, monkeypatch):
    """If rg is absent (FileNotFoundError), return [] without crashing."""
    import subprocess

    original_run = subprocess.run

    def fake_run(cmd, *args, **kwargs):
        if cmd and (cmd[0] == "rg" or (len(cmd) > 0 and "claude" in str(cmd[0]) and "ARGV0" not in str(kwargs.get("env", {})))):
            raise FileNotFoundError("rg not found")
        raise FileNotFoundError("rg not found")

    (tmp_path / "app.py").write_text("eval(x)\n")
    # Patch at the module level
    import engine.code_surface as cs
    monkeypatch.setattr(cs, "_RG_CMD", None)
    units = enumerate_surface(str(tmp_path), PathScope(["**"], []))
    assert units == []


def test_detect_languages_python(tmp_path):
    """Detects python from requirements.txt."""
    (tmp_path / "requirements.txt").write_text("flask==2.0\n")
    langs = detect_languages(str(tmp_path))
    assert "python" in langs


def test_detect_languages_javascript(tmp_path):
    """Detects javascript from package.json."""
    (tmp_path / "package.json").write_text('{"name":"app"}\n')
    langs = detect_languages(str(tmp_path))
    assert "javascript" in langs


def test_detect_languages_go(tmp_path):
    """Detects go from go.mod."""
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    langs = detect_languages(str(tmp_path))
    assert "go" in langs
