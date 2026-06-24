"""cli.py — talon-sast command-line entry point.

Usage:
    python -m engine.cli --repo /path/to/repo [options]

Exit codes:
    0  — scan complete, gate passed (or no new high/critical findings)
    1  — internal error
    2  — gate_failed (new high/critical finding(s) detected)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys

logger = logging.getLogger(__name__)


def _dispatch_sinks(report, cfg, args, out_dir: str) -> None:
    """Write all enabled sinks.

    Always-on: SARIF (talon-sast-results.sarif) + summary (talon-sast-report.md).
    Gated: workitems (toggle + env), pr_comments (toggle + --is-pr + env).

    Warnings go to stderr via logging; stdout stays JSON-only.
    Env vars are never logged.
    """
    sarif_path = os.path.join(out_dir, "talon-sast-results.sarif")
    summary_path = os.path.join(out_dir, "talon-sast-report.md")

    # -------------------------------------------------------------------------
    # Always-on: SARIF + summary
    # -------------------------------------------------------------------------
    from engine.sinks.sarif import write_sarif
    write_sarif(report, sarif_path)

    from engine.sinks.summary import write_summary
    write_summary(report, summary_path)

    # -------------------------------------------------------------------------
    # Work items (gated by toggle + env)
    # -------------------------------------------------------------------------
    if cfg.sinks.get("workitems"):
        org_url = os.environ.get("ADO_ORG_URL", "")
        project = os.environ.get("ADO_PROJECT", "")
        token = os.environ.get("SYSTEM_ACCESSTOKEN", "")
        if org_url and project and token:
            from engine.sinks.ado_workitems import create_or_update_bugs
            # Isolate sink errors: a network/auth/parse failure here must NOT
            # propagate to main()'s catch-all (which would return exit 1 and
            # mask a gate_failed=True run that should return 2). Only `exc` is
            # interpolated — the token is never part of the message.
            try:
                create_or_update_bugs(
                    report["new"],
                    org_url=org_url,
                    project=project,
                    token=token,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("talon-sast: workitems sink error — skipping: %s", exc)
        else:
            logger.warning(
                "talon-sast: workitems sink enabled but ADO_ORG_URL, ADO_PROJECT, "
                "or SYSTEM_ACCESSTOKEN is missing — skipping work-item creation"
            )

    # -------------------------------------------------------------------------
    # PR comments (gated by toggle + --is-pr + env)
    # -------------------------------------------------------------------------
    if cfg.sinks.get("pr_comments") and args.is_pr:
        org_url = os.environ.get("ADO_ORG_URL", "")
        project = os.environ.get("ADO_PROJECT", "")
        repo_id = os.environ.get("ADO_REPO_ID", "")
        pr_id_str = os.environ.get("ADO_PR_ID", "")
        token = os.environ.get("SYSTEM_ACCESSTOKEN", "")
        # Parse ADO_PR_ID up front. A malformed value is a guard-and-skip
        # (not a `return`) so _dispatch_sinks stays a sequential dispatch and
        # any sink added after this block still runs.
        pr_id: int | None = None
        pr_id_malformed = False
        if pr_id_str:
            try:
                pr_id = int(pr_id_str)
            except ValueError:
                pr_id_malformed = True
                logger.warning(
                    "talon-sast: pr_comments sink: ADO_PR_ID=%r is not a valid integer — skipping",
                    pr_id_str,
                )

        if org_url and project and repo_id and token and pr_id is not None:
            from engine.sinks.pr_comments import post_pr_threads
            # Isolate sink errors (see workitems note above): never let a sink
            # failure flip the gate exit code. Only `exc` is interpolated.
            try:
                post_pr_threads(
                    report["new"],
                    org_url=org_url,
                    project=project,
                    repo_id=repo_id,
                    pr_id=pr_id,
                    token=token,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("talon-sast: pr_comments sink error — skipping: %s", exc)
        elif not pr_id_malformed:
            # Skip this generic warning if we already warned about a malformed
            # ADO_PR_ID above (avoid a duplicate, less-specific message).
            logger.warning(
                "talon-sast: pr_comments sink enabled with --is-pr but one or more of "
                "ADO_ORG_URL, ADO_PROJECT, ADO_REPO_ID, ADO_PR_ID, SYSTEM_ACCESSTOKEN "
                "is missing — skipping PR comment posting"
            )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="talon-sast",
        description="Claude Talon SAST — static analysis orchestration engine",
    )
    ap.add_argument("--repo", default=".", help="Repository root to scan (default: .)")
    ap.add_argument("--mock", action="store_true",
                    help="Dry-run with canned agent output (no real agent calls)")
    ap.add_argument("--max-hunts", type=int, default=None,
                    help="Override max work units to hunt (default from config)")
    ap.add_argument("--parallel", type=int, default=None,
                    help="Override concurrent agent count (default from config)")
    ap.add_argument("--model", default=None,
                    help="Override Claude model identifier (default from config)")
    ap.add_argument("--baseline", default=None,
                    help="Path to baseline JSON file for dedup (default: <repo>/.talon-sast-baseline.json)")
    ap.add_argument("--scheduled", action="store_true",
                    help="Mark this as a scheduled run (forces diff mode via TALON_SCHEDULED=1)")
    ap.add_argument("--is-pr", action="store_true",
                    help="Mark this as a PR run (forces diff mode)")
    ap.add_argument("--diff-base", default=None, metavar="REF",
                    help="Git ref to diff against in diff mode (e.g. origin/main). "
                         "Defaults to HEAD~1 when not provided.")
    ap.add_argument(
        "--out-dir",
        default=None,
        help=(
            "Directory to write SARIF and summary files "
            "(default: repository root). "
            "Writes talon-sast-results.sarif and talon-sast-report.md."
        ),
    )

    args = ap.parse_args(argv)
    repo_root = os.path.abspath(args.repo)

    try:
        # Build env dict; --scheduled sets the TALON_SCHEDULED sentinel
        env = dict(os.environ)
        if args.scheduled:
            env["TALON_SCHEDULED"] = "1"

        # Load config (env overrides via load_config, is_pr from CLI flag)
        from engine.config import load_config
        cfg = load_config(repo_root, is_pr=args.is_pr, env=env)

        # CLI flag overrides take precedence over file/env config
        if args.max_hunts is not None:
            cfg.max_hunts = args.max_hunts
        if args.parallel is not None:
            cfg.parallel = args.parallel
        if args.model is not None:
            cfg.model = args.model

        # Resolve output directory (default: repo root)
        out_dir = os.path.abspath(args.out_dir) if args.out_dir else repo_root

        # Run engine
        from engine.engine import Engine
        eng = Engine(
            cfg, repo_root,
            mock=args.mock,
            baseline_path=args.baseline,
            diff_base=args.diff_base,
        )
        report = eng.run()

        # Dispatch all sinks
        _dispatch_sinks(report, cfg, args, out_dir)

        # Emit report summary to stdout (JSON only — sinks route their output elsewhere)
        print(json.dumps({
            "surface": report["surface"],
            "tested": report["tested"],
            "confirmed": len(report["confirmed"]),
            "new": len(report["new"]),
            "gate_failed": report["gate_failed"],
        }, indent=2))

        return 2 if report["gate_failed"] else 0

    except Exception as exc:  # noqa: BLE001
        print(f"talon-sast: internal error: {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc(file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
