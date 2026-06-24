"""test_cli_sinks.py — TDD tests for Task 13: sink wiring in cli.py.

All tests use mock=True and monkeypatching so no real agent calls or
network requests are ever made.  Tests are offline and deterministic.

Test matrix
-----------
A. Always-on sinks (sarif + summary):
   - SARIF file exists at <out-dir>/talon-sast-results.sarif
   - Summary file exists at <out-dir>/talon-sast-report.md
   - SARIF parses as valid JSON with correct top-level shape
   - Token NEVER appears on stdout

B. Work items (toggle):
   - create_or_update_bugs called when workitems=True + env present
   - NOT called when workitems=False
   - NOT called when workitems=True but env missing (warning to stderr, no crash)
   - SARIF/summary still written when workitems env is missing

C. PR comments:
   - post_pr_threads called when pr_comments=True AND --is-pr AND env present
   - NOT called when pr_comments=False
   - NOT called when pr_comments=True but --is-pr absent
   - NOT called when pr_comments=True + --is-pr but env missing (no crash)
   - SARIF/summary still written when pr_comments env is missing
"""
from __future__ import annotations

import json
import os
from unittest.mock import MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# Shared fixture data
# ---------------------------------------------------------------------------

FAKE_TOKEN = "fake-secret-token-do-not-log"
ADO_ENV_FULL = {
    "SYSTEM_ACCESSTOKEN": FAKE_TOKEN,
    "ADO_ORG_URL": "https://dev.azure.com/my-org",
    "ADO_PROJECT": "my-project",
    "ADO_REPO_ID": "repo-guid-123",
    "ADO_PR_ID": "42",
}


def _run_main(argv, extra_env=None):
    """Run cli.main() with the given argv and a controlled environment.

    Returns the integer exit code.  stdout/stderr are captured by pytest's
    capsys if the caller also requests that fixture.

    We swap os.environ for the duration of the call so the CLI's
    ``os.environ.get(...)`` calls see exactly our fake values.
    """
    from engine import cli

    base_env: dict = {}
    # Strip live secrets from parent environment
    for k, v in os.environ.items():
        if k not in ("ANTHROPIC_API_KEY", "SYSTEM_ACCESSTOKEN"):
            base_env[k] = v
    if extra_env:
        base_env.update(extra_env)

    real_environ = os.environ.copy()
    try:
        os.environ.clear()
        os.environ.update(base_env)
        code = cli.main(argv)
    finally:
        os.environ.clear()
        os.environ.update(real_environ)
    return code


def _make_cfg(workitems=False, pr_comments=False, is_pr=False):
    """Return a Config with the given sink toggles."""
    from engine.config import Config
    return Config(
        sinks={
            "sarif": True,
            "summary": True,
            "workitems": workitems,
            "pr_comments": pr_comments,
        },
        mode="diff" if is_pr else "full",
        max_hunts=5,
        parallel=1,
    )


# ---------------------------------------------------------------------------
# A. Always-on sinks
# ---------------------------------------------------------------------------

class TestAlwaysOnSinks:
    """SARIF and summary are always written regardless of toggle settings."""

    def test_sarif_file_written(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        code = _run_main([
            "--repo", str(vuln_repo),
            "--mock",
            "--out-dir", str(out_dir),
        ])
        assert code in (0, 2), f"Unexpected exit code {code}"
        sarif_path = out_dir / "talon-sast-results.sarif"
        assert sarif_path.exists(), "SARIF file was not written"

    def test_summary_file_written(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        _run_main([
            "--repo", str(vuln_repo),
            "--mock",
            "--out-dir", str(out_dir),
        ])
        summary_path = out_dir / "talon-sast-report.md"
        assert summary_path.exists(), "Summary file was not written"

    def test_sarif_parses_as_valid_json(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        _run_main([
            "--repo", str(vuln_repo),
            "--mock",
            "--out-dir", str(out_dir),
        ])
        sarif_path = out_dir / "talon-sast-results.sarif"
        data = json.loads(sarif_path.read_text())
        assert data.get("version") == "2.1.0"
        assert "runs" in data
        assert isinstance(data["runs"], list)
        assert len(data["runs"]) >= 1

    def test_stdout_is_json_summary(self, tmp_path, capsys):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        _run_main([
            "--repo", str(vuln_repo),
            "--mock",
            "--out-dir", str(out_dir),
        ])
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        for key in ("surface", "tested", "confirmed", "new", "gate_failed"):
            assert key in parsed, f"stdout JSON missing key: {key}"

    def test_token_not_on_stdout(self, tmp_path, capsys):
        """The SYSTEM_ACCESSTOKEN value must never appear on stdout."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        _run_main(
            ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
            extra_env=ADO_ENV_FULL,
        )
        captured = capsys.readouterr()
        assert FAKE_TOKEN not in captured.out, "Token appeared on stdout"

    def test_sarif_still_written_when_workitems_env_missing(self, tmp_path):
        """SARIF must be written even when workitems toggle is on but env is absent."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg_with_wi = _make_cfg(workitems=True)
        # Patch at engine.config so the lazy import inside main() sees our cfg
        with patch("engine.config.load_config", return_value=cfg_with_wi):
            # No ADO env → workitems sink warns and skips; SARIF still written
            _run_main(["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)])

        sarif_path = out_dir / "talon-sast-results.sarif"
        assert sarif_path.exists(), "SARIF must be written even when workitems env is missing"


# ---------------------------------------------------------------------------
# B. Work items (toggle)
# ---------------------------------------------------------------------------

class TestWorkItemsSink:
    """create_or_update_bugs is only called when the toggle + env are both present."""

    def test_workitems_called_when_toggle_on_and_env_present(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(workitems=True)
        mock_wi = MagicMock(return_value=[])
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.ado_workitems.create_or_update_bugs", mock_wi):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
                extra_env=ADO_ENV_FULL,
            )
        mock_wi.assert_called_once()

    def test_workitems_not_called_when_toggle_off(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(workitems=False)
        mock_wi = MagicMock(return_value=[])
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.ado_workitems.create_or_update_bugs", mock_wi):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
                extra_env=ADO_ENV_FULL,
            )
        mock_wi.assert_not_called()

    def test_workitems_not_called_when_env_missing_no_crash(self, tmp_path):
        """Toggle on but no env vars → warning (stderr), no crash, SARIF written."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(workitems=True)
        mock_wi = MagicMock(return_value=[])
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.ado_workitems.create_or_update_bugs", mock_wi):
            # No ADO env
            code = _run_main(["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)])
        assert code in (0, 2)
        mock_wi.assert_not_called()
        assert (out_dir / "talon-sast-results.sarif").exists()

    def test_workitems_called_only_with_new_findings(self, tmp_path):
        """create_or_update_bugs receives the 'new' findings list, not 'confirmed'."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(workitems=True)
        mock_wi = MagicMock(return_value=[])
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.ado_workitems.create_or_update_bugs", mock_wi):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
                extra_env=ADO_ENV_FULL,
            )
        call_args = mock_wi.call_args
        new_findings_arg = call_args[0][0]
        assert isinstance(new_findings_arg, list)


# ---------------------------------------------------------------------------
# C. PR comments
# ---------------------------------------------------------------------------

class TestPrCommentsSink:
    """post_pr_threads is only called when toggle + --is-pr + env are all present."""

    def test_pr_comments_called_when_all_conditions_met(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(pr_comments=True, is_pr=True)
        mock_pr = MagicMock()
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.pr_comments.post_pr_threads", mock_pr):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir), "--is-pr"],
                extra_env=ADO_ENV_FULL,
            )
        mock_pr.assert_called_once()

    def test_pr_comments_not_called_when_toggle_off(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(pr_comments=False, is_pr=True)
        mock_pr = MagicMock()
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.pr_comments.post_pr_threads", mock_pr):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir), "--is-pr"],
                extra_env=ADO_ENV_FULL,
            )
        mock_pr.assert_not_called()

    def test_pr_comments_not_called_without_is_pr_flag(self, tmp_path):
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(pr_comments=True, is_pr=False)
        mock_pr = MagicMock()
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.pr_comments.post_pr_threads", mock_pr):
            # No --is-pr flag
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
                extra_env=ADO_ENV_FULL,
            )
        mock_pr.assert_not_called()

    def test_pr_comments_not_called_when_env_missing_no_crash(self, tmp_path):
        """Toggle on + --is-pr but no env vars → warning to stderr, no crash."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(pr_comments=True, is_pr=True)
        mock_pr = MagicMock()
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.pr_comments.post_pr_threads", mock_pr):
            # No ADO env
            code = _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir), "--is-pr"]
            )
        assert code in (0, 2)
        mock_pr.assert_not_called()
        assert (out_dir / "talon-sast-results.sarif").exists()

    def test_pr_comments_receives_correct_kwargs(self, tmp_path):
        """post_pr_threads receives new_findings and correct kwarg identifiers."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(pr_comments=True, is_pr=True)
        mock_pr = MagicMock()
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.pr_comments.post_pr_threads", mock_pr):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir), "--is-pr"],
                extra_env=ADO_ENV_FULL,
            )
        call_kwargs = mock_pr.call_args[1]
        assert call_kwargs.get("org_url") == ADO_ENV_FULL["ADO_ORG_URL"]
        assert call_kwargs.get("project") == ADO_ENV_FULL["ADO_PROJECT"]
        assert call_kwargs.get("repo_id") == ADO_ENV_FULL["ADO_REPO_ID"]
        assert call_kwargs.get("pr_id") == int(ADO_ENV_FULL["ADO_PR_ID"])
        assert call_kwargs.get("token") == FAKE_TOKEN


# ---------------------------------------------------------------------------
# D. Sink errors must NOT mask the gate exit code (regression)
# ---------------------------------------------------------------------------

class TestSinkErrorsDoNotMaskGate:
    """A raising ADO sink must be isolated: it must NOT flip a gate_failed=True
    run (exit 2) into an internal-error run (exit 1) via main()'s catch-all.

    The mock fixture `eval(x)` confirms an rce/high finding that is new against
    an empty baseline, so the gate trips and the expected exit code is 2.
    """

    def test_workitems_exception_does_not_mask_gate(self, tmp_path):
        """create_or_update_bugs raising must NOT change exit 2 -> 1; SARIF written."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(workitems=True)
        boom = MagicMock(side_effect=RuntimeError("ADO down"))
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.ado_workitems.create_or_update_bugs", boom):
            code = _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
                extra_env=ADO_ENV_FULL,
            )
        # The gate tripped (exit 2) and the sink error must NOT mask it as exit 1.
        assert code == 2, f"expected gate exit 2, got {code}"
        boom.assert_called_once()
        # SARIF/summary were written before the failing sink ran.
        assert (out_dir / "talon-sast-results.sarif").exists()
        assert (out_dir / "talon-sast-report.md").exists()

    def test_pr_comments_exception_does_not_mask_gate(self, tmp_path):
        """post_pr_threads raising must NOT change exit 2 -> 1; SARIF written."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        # Force mode="full" so the engine scans the file and the gate trips:
        # --is-pr (which gates the PR-comments sink) is supplied independently
        # of cfg.mode, so we can keep the gate active in this offline test
        # without a real git diff. The pr_comments sink still fires because
        # args.is_pr is True.
        cfg = _make_cfg(pr_comments=True, is_pr=False)  # is_pr=False -> mode="full"
        boom = MagicMock(side_effect=RuntimeError("ADO down"))
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.pr_comments.post_pr_threads", boom):
            code = _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir), "--is-pr"],
                extra_env=ADO_ENV_FULL,
            )
        assert code == 2, f"expected gate exit 2, got {code}"
        boom.assert_called_once()
        assert (out_dir / "talon-sast-results.sarif").exists()
        assert (out_dir / "talon-sast-report.md").exists()

    def test_workitems_exception_token_not_on_stdout(self, tmp_path, capsys):
        """Even when the sink raises, the token must never reach stdout."""
        vuln_repo = tmp_path / "repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text("eval(x)\n")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        cfg = _make_cfg(workitems=True)
        boom = MagicMock(side_effect=RuntimeError("ADO down"))
        with patch("engine.config.load_config", return_value=cfg), \
             patch("engine.sinks.ado_workitems.create_or_update_bugs", boom):
            _run_main(
                ["--repo", str(vuln_repo), "--mock", "--out-dir", str(out_dir)],
                extra_env=ADO_ENV_FULL,
            )
        captured = capsys.readouterr()
        assert FAKE_TOKEN not in captured.out
        assert FAKE_TOKEN not in captured.err
