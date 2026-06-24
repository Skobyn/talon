"""engine.py — talon-sast SAST orchestration engine.

Deterministic phases:
  enumerate surface -> rank by CLASS_WEIGHT -> hunt (parallel) ->
  validate (adversarial) -> assemble + fingerprint + dedup vs baseline -> gate

Usage (library):
    from engine.config import load_config
    from engine.engine import Engine
    cfg = load_config(repo_root, is_pr=False, env={})
    report = Engine(cfg, repo_root, mock=False).run()

Usage (CLI):
    python -m engine.cli --repo /path/to/repo --mock
"""
from __future__ import annotations

import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from engine.config import Config
from engine.scope import PathScope
from engine.code_surface import enumerate_surface, changed_files_for_diff, enumerate_sources
from engine.agent import run_agent, extract_json
from engine import skill_map as SM
from engine.fingerprint import fingerprint, flow_fingerprint
from engine.state import State
from engine.flowgraph import build_reference_graph, pair_sources_sinks

# ---------------------------------------------------------------------------
# Priority ranking table (copied from DAST engine/engine.py CLASS_WEIGHT)
# Higher = tested first.
# ---------------------------------------------------------------------------
CLASS_WEIGHT: dict[str, int] = {
    "rce": 100,
    "sqli": 90,
    "ssrf": 85,
    "auth-bypass": 85,
    "idor": 80,
    "deserialization": 88,
    "xxe": 75,
    "ssti": 88,
    "lfi": 78,
    "llm-ai": 70,
    "graphql": 65,
    "open-redirect": 40,
    "xss": 55,
    "cors": 45,
    "csrf": 50,
    "info-leak": 30,
    "secret": 30,
}

# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------
_SEV_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _sev_rank(severity: str) -> int:
    """Return numeric rank for a severity string (case-insensitive)."""
    return _SEV_RANK.get((severity or "").lower(), 0)


def _gate_severity_met(finding_sev: str, gate_sev: str) -> bool:
    """Return True when finding_sev is >= gate_sev in the severity ordering.

    gate_sev default is "high", meaning high AND critical both trip the gate.
    """
    return _sev_rank(finding_sev) >= _sev_rank(gate_sev)


# ---------------------------------------------------------------------------
# Mock fixtures — used when mock=True; keyed on (file_basename, vuln_class).
# Design mirrors DAST engine/engine.py MOCK_HUNT / MOCK_VALIDATE.
# An rce unit on any file → hunt says vulnerable/high → validate confirms.
# ---------------------------------------------------------------------------
MOCK_HUNT: dict[tuple[str, str], dict] = {
    ("app.py", "rce"): {
        "vulnerable": True,
        "severity": "high",
        "evidence": "eval(x) executes arbitrary user-controlled code",
        "rule": "rce/eval",
    },
}

MOCK_VALIDATE: dict[tuple[str, str], dict] = {
    ("app.py", "rce"): {
        "real": True,
        "severity": "high",
        "reason": "confirmed: eval() on a variable allows arbitrary code execution",
    },
}

# Flow mock fixtures, keyed (source_basename, sink_basename, vuln_class).
MOCK_FLOW_HUNT: dict[tuple[str, str, str], dict] = {}
MOCK_FLOW_VALIDATE: dict[tuple[str, str, str], dict] = {}


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

Report = dict[str, Any]


class Engine:
    """SAST orchestration engine.

    Parameters
    ----------
    cfg:
        Config dataclass produced by load_config().
    repo_root:
        Absolute path to the repository root to scan.
    mock:
        When True, skip real agent calls and use MOCK_HUNT / MOCK_VALIDATE
        fixtures so the flow is fully deterministic and offline.
    baseline_path:
        Optional path to the JSON baseline file for State dedup.
        Defaults to <repo_root>/.talon-sast-baseline.json.
    """

    def __init__(
        self,
        cfg: Config,
        repo_root: str,
        *,
        mock: bool = False,
        baseline_path: str | None = None,
        diff_base: str | None = None,
    ) -> None:
        self.cfg = cfg
        self.repo_root = repo_root
        self.mock = mock
        self.parallel = max(1, cfg.parallel)
        # Git ref to diff against in diff mode.  Falls back to "HEAD~1" when None.
        self._diff_base: str = diff_base or "HEAD~1"
        # For test injection: if set, overrides the changed_files lookup in diff mode.
        self._changed_files_override: list[str] | None = None

        bp = baseline_path or os.path.join(repo_root, ".talon-sast-baseline.json")
        self._state = State(bp)
        self._state.load()

    # ------------------------------------------------------------------
    # Phase 1: enumerate surface
    # ------------------------------------------------------------------

    def _enumerate(self) -> list[dict]:
        """Return the list of WorkUnits for this run."""
        scope = PathScope(self.cfg.paths_include, self.cfg.paths_exclude)

        changed_files: list[str] | None = None
        if self.cfg.mode == "diff":
            if self._changed_files_override is not None:
                changed_files = self._changed_files_override
            else:
                changed_files = changed_files_for_diff(self.repo_root, self._diff_base)

        return enumerate_surface(
            self.repo_root,
            scope,
            changed_files=changed_files,
            log=self._log,
        )

    # ------------------------------------------------------------------
    # Phase 2: rank
    # ------------------------------------------------------------------

    def _rank(self, units: list[dict]) -> list[dict]:
        """Sort WorkUnits by CLASS_WEIGHT descending (highest priority first)."""
        return sorted(
            units,
            key=lambda u: CLASS_WEIGHT.get(u.get("vuln_class", ""), 20),
            reverse=True,
        )

    # ------------------------------------------------------------------
    # Phase 3: hunt (parallel)
    # ------------------------------------------------------------------

    def _hunt_agent(self, unit: dict) -> dict:
        """Run a hunt agent for one WorkUnit; return verdict dict.

        In mock mode: look up MOCK_HUNT by (file_basename, vuln_class).
        In live mode: build a skill-grounded prompt and call run_agent().
        """
        basename = os.path.basename(unit.get("file", ""))
        vuln_class = unit.get("vuln_class", "")

        if self.mock:
            return MOCK_HUNT.get((basename, vuln_class), {"vulnerable": False})

        skills = SM.skills_for(vuln_class)
        task = (
            f"Read {unit['file']} around line {unit['line']}; "
            f"apply the methodology of {', '.join(skills)}; "
            f"only claim a finding you can prove from the source; "
            f"end with a fenced JSON block "
            '`{"vulnerable": bool, "severity": "info|low|medium|high|critical", '
            '"evidence": "<proof>", "rule": "<rule-id>"}`.'
        )
        r = run_agent(task, model=self.cfg.model)
        if r.get("error"):
            self._log(f"hunt agent error ({unit.get('file')}): {r['error']}")
            return {"vulnerable": False}
        return extract_json(r["result"]) or {"vulnerable": False}

    # ------------------------------------------------------------------
    # Phase 4: validate (adversarial)
    # ------------------------------------------------------------------

    def _validate_agent(self, candidate: tuple[dict, dict]) -> dict:
        """Adversarially re-read a candidate finding; default to NOT vulnerable.

        Parameters
        ----------
        candidate:
            A ``(unit, hunt_verdict)`` pair.  The hunt verdict carries the
            claimed ``evidence`` / ``severity`` that the adversarial validator
            must see in order to be skeptical of it — validating blind (without
            the claimed evidence) would defeat the purpose of an adversarial
            re-read.

        In mock mode: look up MOCK_VALIDATE by (file_basename, vuln_class).
        In live mode: run a skeptical re-read agent with the claimed evidence.
        """
        unit, hunt_verdict = candidate
        basename = os.path.basename(unit.get("file", ""))
        vuln_class = unit.get("vuln_class", "")

        if self.mock:
            return MOCK_VALIDATE.get((basename, vuln_class), {"real": False, "reason": "mock-default"})

        claimed_evidence = str(hunt_verdict.get("evidence", ""))[:400]
        claimed_severity = hunt_verdict.get("severity", "unknown")
        task = (
            f"Adversarially verify a claimed finding (be skeptical — default to false positive if unproven). "
            f"Claim: {vuln_class} ({claimed_severity}) at {unit.get('file')} line {unit.get('line', '?')}. "
            f"The hunt agent's claimed evidence was: {claimed_evidence}. "
            f"Independently re-read the source — do NOT trust the claimed evidence, verify it yourself. "
            f"Is the exploit path demonstrable from the source alone? "
            f"End with a fenced JSON block "
            '`{"real": bool, "severity": "info|low|medium|high|critical", "reason": "<why>"}`.'
        )
        r = run_agent(task, model=self.cfg.model)
        if r.get("error"):
            self._log(f"validate agent error: {r['error']}")
            return {"real": False, "reason": f"verify error: {r['error']}"}
        return extract_json(r["result"]) or {"real": False, "reason": "no verdict"}

    @staticmethod
    def _flow_key(flow: dict) -> tuple[str, str, str]:
        return (
            os.path.basename(flow["source"]["file"]),
            os.path.basename(flow["sink"]["file"]),
            flow.get("vuln_class", ""),
        )

    def _hunt_flow_agent(self, flow: dict) -> dict:
        """Prove/refute a candidate taint flow. Mock: MOCK_FLOW_HUNT lookup."""
        if self.mock:
            return MOCK_FLOW_HUNT.get(self._flow_key(flow), {"vulnerable": False})

        src, sink = flow["source"], flow["sink"]
        task = (
            f"Tainted data enters at {src['kind']} in {src['file']} line {src['line']}. "
            f"A {flow['vuln_class']} sink is at {sink['file']} line {sink['line']}. "
            f"It may flow through these files: {', '.join(flow['candidate_files'])}. "
            f"Read them and decide if there is an UNBROKEN, UNSANITIZED path from "
            f"the source to the sink. Show each hop. Only claim a finding you can "
            f"prove from the source. End with a fenced JSON block "
            '`{"vulnerable": bool, "severity": "info|low|medium|high|critical", '
            '"evidence": ["<hop>", ...], "rule": "<rule-id>", "sanitized": bool}`.'
        )
        r = run_agent(task, model=self.cfg.model)
        if r.get("error"):
            self._log(f"flow-hunt agent error ({sink['file']}): {r['error']}")
            return {"vulnerable": False}
        return extract_json(r["result"]) or {"vulnerable": False}

    def _validate_flow_agent(self, candidate: tuple[dict, dict]) -> dict:
        """Adversarially re-trace a flow; a single sanitizer kills it."""
        flow, hunt_verdict = candidate
        if self.mock:
            return MOCK_FLOW_VALIDATE.get(
                self._flow_key(flow), {"real": False, "reason": "mock-default", "broken_at": None}
            )

        src, sink = flow["source"], flow["sink"]
        claimed = str(hunt_verdict.get("evidence", ""))[:400]
        task = (
            f"Adversarially verify a claimed taint flow (be skeptical — default to "
            f"false positive if unproven). A SINGLE effective sanitizer or validator "
            f"on ANY hop breaks the flow. Claim: {flow['vuln_class']} from {src['kind']} "
            f"at {src['file']}:{src['line']} reaching {sink['file']}:{sink['line']}. "
            f"Candidate files: {', '.join(flow['candidate_files'])}. "
            f"The hunt agent's claimed hops were: {claimed}. "
            f"Independently re-read the source — do NOT trust the claim. "
            f"End with a fenced JSON block "
            '`{"real": bool, "severity": "info|low|medium|high|critical", '
            '"reason": "<why>", "broken_at": "<file:line or null>"}`.'
        )
        r = run_agent(task, model=self.cfg.model)
        if r.get("error"):
            self._log(f"flow-validate agent error: {r['error']}")
            return {"real": False, "reason": f"verify error: {r['error']}", "broken_at": None}
        return extract_json(r["result"]) or {"real": False, "reason": "no verdict", "broken_at": None}

    # ------------------------------------------------------------------
    # Parallel runner (adapted from DAST engine/engine.py _run_parallel)
    # ------------------------------------------------------------------

    def _run_parallel(self, fn, items: list) -> list[tuple]:
        """Run fn(item) across self.parallel workers; return [(item, result), ...].

        Workers perform only the slow agent call — no state mutation inside fn.
        The caller serializes all state writes so there is no race on shared state.
        """
        results: list[tuple] = []
        if self.parallel <= 1 or len(items) <= 1:
            for it in items:
                results.append((it, fn(it)))
            return results

        with ThreadPoolExecutor(max_workers=self.parallel) as ex:
            futs = {ex.submit(fn, it): it for it in items}
            for fut in as_completed(futs):
                it = futs[fut]
                try:
                    results.append((it, fut.result()))
                except Exception as e:
                    # it may be a WorkUnit dict (hunt) or a (unit, verdict) tuple (validate)
                    unit = it[0] if isinstance(it, tuple) else it
                    label = unit.get("file") if isinstance(unit, dict) else unit
                    self._log(f"worker error on {label}: {e}")
                    results.append((it, {}))
        return results

    # ------------------------------------------------------------------
    # Phase 5: assemble, fingerprint, dedup
    # ------------------------------------------------------------------

    def _assemble_and_dedup(
        self,
        units: list[dict],
        hunt_results: list[tuple],
        validate_results: dict,
    ) -> tuple[list[dict], list[dict]]:
        """Build confirmed findings list and new-findings list.

        Returns
        -------
        (confirmed, new) where:
          confirmed — all validated real findings (with fingerprint field added)
          new       — subset that are new vs the baseline State
        """
        confirmed: list[dict] = []
        new: list[dict] = []

        for unit, hunt_verdict in hunt_results:
            if not hunt_verdict.get("vulnerable"):
                continue
            val_verdict = validate_results.get(id(unit), {"real": False, "reason": "not validated"})
            if not val_verdict.get("real"):
                continue

            severity = val_verdict.get("severity") or hunt_verdict.get("severity") or "medium"
            finding: dict = {
                "file": unit.get("file", ""),
                "line": unit.get("line", 0),
                "vuln_class": unit.get("vuln_class", ""),
                "rule": hunt_verdict.get("rule", ""),
                "snippet": unit.get("snippet", ""),
                "severity": severity,
                "evidence": hunt_verdict.get("evidence", ""),
                "fingerprint": fingerprint({
                    "file": unit.get("file", ""),
                    "vuln_class": unit.get("vuln_class", ""),
                    "rule": hunt_verdict.get("rule", ""),
                    "snippet": unit.get("snippet", ""),
                }),
            }
            confirmed.append(finding)
            if self._state.is_new(finding):
                new.append(finding)
                self._state.add(finding)

        return confirmed, new

    def _enumerate_flows(self, sink_units: list[dict]) -> tuple[list[dict], list[dict]]:
        """Return (flows, legacy_sinks). Sinks in >=1 flow leave the legacy list."""
        if not self.cfg.enable_flows:
            return [], sink_units

        scope = PathScope(self.cfg.paths_include, self.cfg.paths_exclude)
        sources = enumerate_sources(self.repo_root, scope, log=self._log)
        if not sources:
            return [], sink_units

        # Build the reference graph over the union of source + sink files.
        wanted = {u["file"] for u in sink_units} | {s["file"] for s in sources}
        files: dict[str, str] = {}
        for p in wanted:
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    files[p] = fh.read()
            except OSError as e:
                self._log(f"flow: could not read {p}: {e}")
                files[p] = ""
        try:
            graph = build_reference_graph(files)
            flows = pair_sources_sinks(sources, sink_units, graph, self.cfg.flow_depth)
        except Exception as e:
            self._log(f"flow: reference-graph build failed ({e}); falling back to same-file pairing")
            flows = pair_sources_sinks(sources, sink_units, {}, 0)
        paired = {(f["sink"]["file"], f["sink"]["line"]) for f in flows}
        legacy = [u for u in sink_units if (u["file"], u["line"]) not in paired]
        return flows, legacy

    def _rank_flows(self, flows: list[dict]) -> list[dict]:
        """Rank flows by CLASS_WEIGHT[sink class] x 1/(path_len+1) descending."""
        return sorted(
            flows,
            key=lambda f: CLASS_WEIGHT.get(f.get("vuln_class", ""), 20) / (f.get("path_len", 0) + 1),
            reverse=True,
        )

    def _assemble_flows(self, flows, hunt_pairs, validate_map) -> tuple[list[dict], list[dict]]:
        """Build confirmed + new flow findings (with flow_fingerprint + flow field)."""
        confirmed: list[dict] = []
        new: list[dict] = []
        for flow, hunt_verdict in hunt_pairs:
            if not hunt_verdict.get("vulnerable"):
                continue
            val = validate_map.get(id(flow), {"real": False})
            if not val.get("real"):
                continue

            rule = hunt_verdict.get("rule", "")
            severity = val.get("severity") or hunt_verdict.get("severity") or "medium"
            ev = hunt_verdict.get("evidence")
            evidence = " → ".join(str(h) for h in ev) if isinstance(ev, list) else str(ev or "")
            sink = flow["sink"]
            finding = {
                "file": sink["file"],
                "line": sink["line"],
                "vuln_class": flow["vuln_class"],
                "rule": rule,
                "snippet": sink.get("snippet", ""),
                "severity": severity,
                "evidence": evidence,
                "flow": {
                    "source": flow["source"],
                    "sink": {**sink, "rule": rule},
                    "candidate_files": flow["candidate_files"],
                    "path_len": flow["path_len"],
                },
                "fingerprint": flow_fingerprint(flow, rule),
            }
            confirmed.append(finding)
            if self._state.is_new(finding):
                new.append(finding)
                self._state.add(finding)
        return confirmed, new

    # ------------------------------------------------------------------
    # Phase 6: gate
    # ------------------------------------------------------------------

    def _gate(self, new: list[dict]) -> bool:
        """Return True when any new finding meets or exceeds gate_severity."""
        return any(
            _gate_severity_met(f.get("severity", ""), self.cfg.gate_severity)
            for f in new
        )

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    def _log(self, msg: str) -> None:
        # Logs go to stderr so the CLI's structured JSON summary on stdout stays
        # clean and parseable by the pipeline.
        print(f"[talon-sast] {msg}", file=sys.stderr)

    # ------------------------------------------------------------------
    # Public: run()
    # ------------------------------------------------------------------

    def run(self) -> Report:
        """Execute all phases and return the Report dict.

        Report schema:
            {
                "surface":     int,          # total work units enumerated
                "tested":      int,          # units sent to hunt agents (capped by max_hunts)
                "confirmed":   list[dict],   # validated findings with fingerprint
                "new":         list[dict],   # confirmed findings new vs baseline
                "gate_failed": bool,         # True when a new high/critical finding exists
            }
        """
        # --- Phase 1: enumerate sinks, then split into flow vs legacy tracks ---
        sink_units = self._enumerate()
        surface_count = len(sink_units)
        self._log(f"surface: {surface_count} sink unit(s)")
        flows, legacy = self._enumerate_flows(sink_units)
        self._log(f"flows: {len(flows)} candidate flow(s); legacy sinks: {len(legacy)}")

        # --- Phase 2: rank both tracks; cap ---
        legacy = self._rank(legacy)
        to_hunt = legacy[: self.cfg.max_hunts]
        flows = self._rank_flows(flows)
        if len(flows) > self.cfg.max_flows:
            self._log(f"flow cap: dropping {len(flows) - self.cfg.max_flows} flow(s) over max_flows={self.cfg.max_flows}")
        to_flow = flows[: self.cfg.max_flows]

        # --- Phase 3: hunt (legacy single-file + flows) ---
        self._log(f"hunting {len(to_hunt)} sink(s), {len(to_flow)} flow(s)")
        hunt_pairs = self._run_parallel(self._hunt_agent, to_hunt)
        flow_hunt_pairs = self._run_parallel(self._hunt_flow_agent, to_flow)

        # --- Phase 4: validate candidates (both tracks) ---
        candidates = [(u, hv) for u, hv in hunt_pairs if hv.get("vulnerable")]
        validate_map: dict[int, dict] = {}
        if candidates:
            for (u, _hv), vv in self._run_parallel(self._validate_agent, candidates):
                validate_map[id(u)] = vv

        flow_candidates = [(f, hv) for f, hv in flow_hunt_pairs if hv.get("vulnerable")]
        flow_validate_map: dict[int, dict] = {}
        if flow_candidates:
            for (f, _hv), vv in self._run_parallel(self._validate_flow_agent, flow_candidates):
                flow_validate_map[id(f)] = vv

        # --- Phase 5: assemble + dedup (merge both tracks) ---
        confirmed, new = self._assemble_and_dedup(to_hunt, hunt_pairs, validate_map)
        flow_confirmed, flow_new = self._assemble_flows(to_flow, flow_hunt_pairs, flow_validate_map)
        confirmed += flow_confirmed
        new += flow_new
        self._log(f"confirmed={len(confirmed)} new={len(new)}")

        try:
            self._state.save()
        except OSError as e:
            self._log(f"warning: could not persist baseline: {e}")

        # --- Phase 6: gate ---
        gate_failed = self._gate(new)
        if gate_failed:
            self._log(f"GATE FAILED: {len(new)} new finding(s) at/above {self.cfg.gate_severity!r}")

        report: Report = {
            "surface": surface_count,
            "tested": len(to_hunt),
            "flows": len(to_flow),
            "confirmed": confirmed,
            "new": new,
            "gate_failed": gate_failed,
        }
        return report
