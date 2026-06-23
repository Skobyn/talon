"""cli.py — cbh-sast command-line entry point.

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
import os
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="cbh-sast",
        description="Claude BugHunter SAST — static analysis orchestration engine",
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
                    help="Path to baseline JSON file for dedup (default: <repo>/.cbh-sast-baseline.json)")
    ap.add_argument("--scheduled", action="store_true",
                    help="Mark this as a scheduled run (forces diff mode via CBH_SCHEDULED=1)")
    ap.add_argument("--is-pr", action="store_true",
                    help="Mark this as a PR run (forces diff mode)")

    args = ap.parse_args(argv)
    repo_root = os.path.abspath(args.repo)

    try:
        # Build env dict; --scheduled sets the CBH_SCHEDULED sentinel
        env = dict(os.environ)
        if args.scheduled:
            env["CBH_SCHEDULED"] = "1"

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

        # Run engine
        from engine.engine import Engine
        eng = Engine(cfg, repo_root, mock=args.mock, baseline_path=args.baseline)
        report = eng.run()

        # Sink wiring stub — Task 8/9 will populate _write_sinks() inside Engine.
        # The CLI delegates to the engine method so sink logic stays in one place.
        eng._write_sinks(report)

        # Emit report summary to stdout
        print(json.dumps({
            "surface": report["surface"],
            "tested": report["tested"],
            "confirmed": len(report["confirmed"]),
            "new": len(report["new"]),
            "gate_failed": report["gate_failed"],
        }, indent=2))

        return 2 if report["gate_failed"] else 0

    except Exception as exc:  # noqa: BLE001
        print(f"cbh-sast: internal error: {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc(file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
