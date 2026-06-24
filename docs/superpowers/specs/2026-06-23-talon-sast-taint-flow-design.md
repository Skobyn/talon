# talon-sast Taint-Flow Design

**Date:** 2026-06-23
**Status:** Approved (design); pending implementation plan
**Scope:** Add multi-file source→sink taint-flow detection to the talon-sast SAST engine, alongside the existing single-file sink detection.

## Problem

talon-sast today is **sink-first and single-unit**. `code_surface.enumerate_surface` matches dangerous *sinks* (`eval(`, string-concat SQL, `pickle.loads`, …) into per-`(file, line, vuln_class)` `WorkUnit`s; the hunt agent is anchored to one file/line (`Read {file} around line {line}`); the fingerprint is a one-file key. There is no enumeration of taint **sources**, no sanitizer model, and no cross-file dataflow. A classic taint bug whose **sink looks benign in isolation** (e.g. `db.query(q)` where `q` was tainted three files upstream) is missed.

## Decisions (locked)

1. **Analysis engine — Hybrid: Python pairs, agent proves.** Python deterministically enumerates sources + sinks and proposes candidate source→sink pairs; the existing read-only hunt/validate agents prove or refute each flow. Keeps the sink-first architecture and the read-only agent sandbox; no heavy new dependency.
2. **Pairing — reference-graph reachability + rank/cap.** Pair a source→sink only if same file OR the sink's file is reachable from the source's file within `flow_depth` hops in a file **reference graph**. Rank survivors by `CLASS_WEIGHT[sink.class] × 1/(path_len+1)`; cap at `max_flows`.
3. **Edge resolver — language-agnostic text heuristic.** The reference-graph edges are NOT real `import` parsing. Edge `a→b` exists if `b`'s basename (module name) OR a symbol defined in `b` appears textually in `a`. Works for any language immediately; noisier edges over-generate candidate pairs, and the agent-refute step + `max_flows` cap absorb that cost.

### Resolved follow-ups (defaults, since design was approved as sketched)

- **(a) Source/sink class pairing:** sources pair with **all** sink classes. A taint source (user input) can feed any sink class; the `FlowUnit.vuln_class` is taken from the **sink**. No class-compatibility filter in the MVP (higher recall; the agent refutes nonsense).
- **(b) `enable_flows` default:** **on**. The capability ships enabled; repos that want the old behavior set `enable_flows: false` in `.talon-sast.yml`.

## Data model — `FlowUnit`

Additive, alongside the existing `WorkUnit`. A sink that pairs to a source becomes a `FlowUnit`; an **unpaired** sink (hardcoded secret, local `eval` of a constructed string) stays on the existing `WorkUnit` track. Nothing in the current single-file path regresses.

```
FlowUnit = {
  "vuln_class":      str,             # from the SINK's class
  "source":          {file, line, snippet, kind},
                                      # kind ∈ http-param | stdin | env | file-read | deserialize
  "sink":            {file, line, snippet, rule},
  "candidate_files": [str, ...],      # reference-graph path nodes between source.file and sink.file
  "path_len":        int,             # hops; same-file = 0
}
```

## Pipeline

Two tracks (flow + legacy single-file) that merge before assembly.

```
Phase 1  enumerate
   1a  SINKS    — existing SINK_PATTERNS                          -> sink units
   1b  SOURCES  — new SOURCE_PATTERNS                             -> source units
                  (request.args/.form/.json, req.query/.body, @RequestParam,
                   input(), sys.argv, os.environ, process.env, file/socket reads)
   1c  reference graph — node=file; edge a→b if b's basename OR a symbol
                  defined in b appears textually in a  (text heuristic; any language)
   1d  pair     — for each (source, sink): emit FlowUnit if same file OR sink
                  reachable from source within flow_depth hops (BFS).
                  candidate_files = path nodes.  Unpaired sinks → legacy WorkUnit track.

Phase 2  rank    — FlowUnits by CLASS_WEIGHT[sink.class] × 1/(path_len+1); cap at cfg.max_flows
Phase 3  hunt    — flow-hunt agent for flows; existing hunt agent for legacy units
Phase 4  validate— flow-validate agent (adversarial, sanitizer-aware); existing validate for legacy
Phase 5  assemble + fingerprint + dedup  (flow fingerprint below)
Phase 6  gate    — unchanged (new findings at/above gate_severity)
```

### Agent prompts (read-only `Read/Grep/Glob` sandbox, unchanged from today)

**Flow-hunt:** "Tainted data enters at `{source.kind}` in `{source.file}:{L}`. A `{vuln_class}` sink is at `{sink.file}:{M}`. It may flow through `{candidate_files}`. Read them and decide if there is an **unbroken, unsanitized** path from source to sink. Show each hop. End with a fenced JSON block `{"vulnerable": bool, "severity": "...", "evidence": ["hop", ...], "rule": "...", "sanitized": bool}`."

**Flow-validate (adversarial, default false-positive):** independently re-traces; told that **a single effective sanitizer/validator on any hop kills the flow**. Ends with `{"real": bool, "severity": "...", "reason": "...", "broken_at": "<file:line or null>"}`.

## Fingerprint & dedup

`flow_fingerprint()` hashes `sink.file + sink.rule + vuln_class + source.file + source.kind`. It deliberately **excludes** `candidate_files` and line numbers so the path can wobble across commits without re-reporting the flow as new. Reuses the existing `State` baseline (`.talon-sast-baseline.json`); the finding carries a `flow` field (the chain) for reporting only.

## Reporting (sinks)

- **SARIF** (`sinks/sarif.py`) — emit the chain as `codeFlows`/`threadFlows` (SARIF's first-class multi-location feature) rather than a single `physicalLocation`.
- **Summary** (`sinks/summary.py`) — render `source → … → sink` with the hops.
- **PR comment** (`sinks/pr_comments.py`) — posted on the **sink** line (most actionable); body lists the full chain.
- **Work item** (`sinks/ado_workitems.py`) — chain in the description; otherwise unchanged.

## Files

| File | Change |
|---|---|
| `engine/flowgraph.py` *(new)* | `build_reference_graph()`, `reachable(src, sink, depth)`, `pair_sources_sinks()` — keeps `code_surface` focused on rg enumeration |
| `engine/code_surface.py` | add `SOURCE_PATTERNS` + `enumerate_sources()` |
| `engine/engine.py` | `_enumerate_flows`, `_hunt_flow_agent`, `_validate_flow_agent`; merge both tracks in `run()` |
| `engine/fingerprint.py` | `flow_fingerprint()` |
| `engine/sinks/sarif.py` | `codeFlows` emission |
| `engine/config.py` | `max_flows` (default 20), `flow_depth` (default 3), `enable_flows` (default true) |

## Error handling (degrade, never crash — mirrors existing rg-unavailable behavior)

- Reference-graph build fails → fall back to **same-file-only** pairing; `log()` the degradation.
- Flow-hunt/validate agent error or timeout → treat as not-vulnerable (same as today's hunt path).
- `max_flows` cap → `log()` how many candidate flows were dropped (the "no silent caps" principle).

## Testing

- **Mock fixtures** `MOCK_FLOW_HUNT` / `MOCK_FLOW_VALIDATE`, keyed on `(source_basename, sink_basename, vuln_class)` — fully offline/deterministic, mirroring `MOCK_HUNT` / `MOCK_VALIDATE`.
- **Unit tests:** reference-graph edges (text heuristic), reachability + depth cap, ranking, flow-fingerprint stability/dedup, SARIF `codeFlows` shape.
- **Two-file integration fixture:** `handler.py` (`request.args`) → `helper.py` → `db.query()` sink proves end-to-end detection; a **sanitized variant** proves the flow-validate agent kills it.

## Known misses / YAGNI

- No real AST/import parsing (text-heuristic edges only).
- No dynamic/reflection wiring (DI containers, registries, string-dispatched calls).
- Precision is "candidate files + agent proof," not sound dataflow.
- Text-heuristic edges over-generate; cost is bounded by the agent-refute step and `max_flows`.
