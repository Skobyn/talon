# talon-sast — containerized SAST agent for Azure DevOps

**Date:** 2026-06-23
**Status:** Approved design (pre-implementation)
**Author:** drafted with Claude Code via the brainstorming workflow

## Summary

Re-create Talon as a **containerized SAST agent** that runs `claude -p`
against the **source code of an Azure DevOps (ADO) repo**, on demand and on a
schedule, and reports confirmed vulnerabilities back into ADO.

This is a deliberate pivot from the existing engine, which is **DAST** (sends live
HTTP at a deployed web target via recon + Burp MCP). The new tool performs **static
analysis of source code** — no live target, no network egress to any scanned
system. The repo filesystem is the entire input.

## Goals

- Run as an **ADO Pipeline container job** with three trigger paths: scheduled cron
  (periodic full scan), manual "Run pipeline" (on demand), and `pr:` (diff-aware PR
  scan).
- Reuse the proven deterministic orchestration of the current engine
  (`map → rank → hunt → validate → report`), the `hunt-*` skill knowledge,
  `skill_map.py`, and the `agent.py` `claude -p` dispatch / JSON-extraction pattern.
- Kill false positives with an adversarial validation pass before anything is
  reported.
- Deliver findings to four sinks: SARIF + markdown artifact (always-on), build
  Summary tab (always-on), ADO Work Items / Bugs (toggle, deduped across runs), and
  PR comments (PR-triggered runs only).
- Keep scheduled and PR runs affordable via a diff-aware mode; full sweeps run
  on demand or weekly.

## Non-goals

- DAST / live-target testing (the existing engine's recon, Burp MCP, `curl` egress).
  No outbound calls except the Anthropic API and the ADO REST API.
- Internal AD / post-exploit / C2 (already out of scope for the bundle).
- Auto-fixing findings or opening remediation PRs (future work).

## Decisions (locked during brainstorming)

| Pillar | Decision |
|---|---|
| Target mode | **SAST on source code** of the ADO repo |
| Runtime / trigger | **ADO Pipeline container job** — cron schedule + manual + PR triggers |
| Output sinks | **SARIF + artifact** (always), **Summary tab** (always), **Work Items/Bugs** (toggle, deduped), **PR comments** (PR runs only) |
| Claude auth | **`ANTHROPIC_API_KEY` via Azure Key Vault** → ADO Variable Group → env |
| Engine strategy | **Approach A** (map-first, class-per-target fan-out) as the core, **Approach C** (diff-aware incremental) as a run mode |
| Severity gate | Default: **fail build on new high/critical** findings |
| Dedup baseline | Stored as a **pipeline artifact** carried run-to-run |

## Architecture

A single Docker image (`talon-sast`) bundles the Claude Code CLI (`claude`), Python 3,
`git`, `ripgrep`, `jq`, the adapted SAST engine, and the existing skills bundle.
The ADO Pipeline checks out the target repo; the engine reads it as a filesystem.

```
ADO trigger (schedule | manual | pr)
        │
        ▼
container job (talon-sast image)
   ├─ config.py        load .talon-sast.yml from the scanned repo; pick mode
   ├─ code_surface.py  enumerate languages/frameworks/routes/sinks/secrets
   ├─ engine.py        map → rank → hunt → validate → report
   │     ├─ hunt:     N× claude -p (Read/Grep, loads hunt-* skill) → JSON verdict
   │     └─ validate: 1× claude -p per candidate (adversarial, kills FPs)
   ├─ state.py         finding fingerprints; dedup vs baseline artifact
   └─ sinks/           sarif · summary (always) · ado_workitems · pr_comments
        │
        ▼
SARIF + md artifact · Summary tab · Bugs · PR threads · exit code (gate)
```

## Components

```
talon-sast/
  Dockerfile                   # claude CLI + python3 + git + ripgrep + jq + engine + skills
  azure-pipelines.yml          # triggers (schedule/manual/pr); Key Vault-backed var group
  engine/
    config.py                  # NEW: load .talon-sast.yml (paths, langs, gate, sink toggles, mode)
    code_surface.py            # NEW: replaces osint/recon — ripgrep sink/route/secret enum,
                               #   language + framework detection; diff-mode = changed files only
    skill_map.py               # REUSED: vuln-class -> hunt-* skill + "what to look for"
    agent.py                   # ADAPTED: claude -p dispatch; allowedTools = Read/Grep/Glob
                               #   (NO Bash — see security note); NO Burp MCP, NO curl; reuse run_agent/extract_json
    engine.py                  # REUSED skeleton: map -> rank -> hunt -> validate -> report
    state.py                   # ADAPTED: run state + finding fingerprints for cross-run dedup
    sinks/
      sarif.py                 # always-on: SARIF 2.1.0 + markdown report artifact
      summary.py               # always-on: build Summary tab markdown
      ado_workitems.py         # toggle: create/update deduped Bug work items via REST
      pr_comments.py           # PR runs only: post threads on offending lines via REST
  eval/                        # REUSED pattern: vulnerable fixture repo + clean repo
```

**Reused largely intact:** `engine.py` orchestration loop and phase structure,
`skill_map.py`, `agent.py` `run_agent` + `extract_json`, the `--mock` fixtures, and
the scope-gate discipline (the agent must never read outside the repo workspace).

**Rewritten:** recon/osint → `code_surface.py`; output/report → `sinks/`.

### code_surface.py (replaces network recon)

Deterministic, ripgrep-driven enumeration of the repo into ranked work units:

- **Language / framework detection** — by manifest + extension (package.json, *.csproj,
  requirements.txt, go.mod, pom.xml, etc.).
- **Dangerous sinks** — class-tagged ripgrep patterns: `eval`/`exec`/`Function`,
  `child_process`/`os.system`/`subprocess`, raw SQL string concat, deserialization
  (`pickle`, `BinaryFormatter`, `ObjectInputStream`), template injection, path
  traversal sinks, SSRF-prone fetch calls.
- **Routes / entry points** — framework route decorators/handlers as authz/IDOR surface.
- **Secrets** — high-signal patterns (cloud keys, tokens, `.npmrc` feed tokens,
  connection strings), reusing the bundle's existing secret-scan knowledge.
- **Diff mode** — restrict the above to files in the changed set
  (`git diff` for PR; range since the last green scheduled run for schedule).

Output: a list of `(vuln_class, file:line, source)` work units, ranked by the
preserved `CLASS_WEIGHT` table (+ boosts for secrets / parameters).

### agent.py (adapted dispatch)

`run_agent` keeps the headless `claude -p --output-format json` contract and the
`rate-limited` / timeout handling. Changes:

- `--allowedTools` becomes `Read`, `Grep`, `Glob` — **no `Bash` of any kind**,
  **no Burp MCP, no `curl`**, no network tools. (Revised 2026-06-23 after security
  review: `Bash(rg:*)`/`Bash(jq:*)` under `bypassPermissions` are an RCE escape via
  `rg --pre <cmd>`; native `Grep` is ripgrep without that escape, ripgrep enumeration
  runs deterministically in Python `code_surface`, and JSON verdicts are parsed in
  Python, so the agent never needs a shell.)
- Hunt prompt: "read `file:line`, apply the methodology of `<hunt-* skill>`, only
  claim a finding you can prove from the code; end with the fenced-JSON verdict."
- Validate prompt: skeptical adversarial re-read; default to false positive if the
  exploit path is not demonstrable from the source.

## Data flow

1. Pipeline triggers → container starts; repo at `$(Build.SourcesDirectory)`.
2. `config.py` reads `.talon-sast.yml` from the scanned repo → paths, languages,
   severity gate, sink toggles. Mode = **diff** (PR/schedule) or **full**
   (manual/weekly).
3. `code_surface.py` → ranked `(vuln-class × file:line)` work units (diff mode
   restricts to changed files).
4. **hunt** — parallel `claude -p` agents (`--parallel`, capped by `--max-hunts`);
   each loads the matching `hunt-*` skill, reads the code, returns a fenced-JSON
   verdict.
5. **validate** — one adversarial `claude -p` per candidate; kills false positives,
   calibrates severity.
6. Confirmed findings → fingerprint (`file + normalized-line + class + rule`) → dedup
   vs the baseline artifact → fan out to sinks.
7. **Gate** — exit non-zero if new findings ≥ configured severity (default
   high/critical) → fails the build.

## Error handling

- Per-agent timeout / `rate-limited` → logged; **partial results still reported**;
  run flagged partial (never silently green).
- `ANTHROPIC_API_KEY` from the Key Vault-backed var group; **never logged**; engine
  asserts presence before any dispatch.
- ADO REST via `$(System.AccessToken)`; the build service identity needs
  work-item-write + PR-thread permissions. If missing, that sink degrades to a
  warning and SARIF still emits.
- Missing dedup baseline (first run) → treat all findings as new, then write baseline.
- Zero findings → clean exit 0.
- Scope gate: the agent must never read outside `$(Build.SourcesDirectory)`;
  `allowedTools` carry no network capability.

## Testing

- `--mock` orchestration dry-run (no agents, canned verdicts) — reused.
- Offline self-tests: `extract_json` (exists), fingerprint stability across runs,
  SARIF 2.1.0 schema validity.
- Eval harness (reuse `eval/` pattern):
  - **vulnerable fixture repo** → true-positive recall per vuln class.
  - **clean repo** → false-positive rate.

## Secrets & permissions

- `ANTHROPIC_API_KEY`: Azure Key Vault → ADO Variable Group (Key Vault-linked) → env.
- ADO REST: `$(System.AccessToken)`; grant the build service "Create/edit work items"
  and "Contribute to pull requests" on the project/repo.

## Open items / future work

- Auto-remediation PRs (out of scope for v1).
- Pushing the image to ACR + an Azure Container Apps Job variant (alternative runtime,
  not v1).
- Per-engagement memory of accepted/suppressed findings beyond the fingerprint
  baseline (suppression file in-repo).

## Reuse map (existing repo → new tool)

| Existing | Fate |
|---|---|
| `engine/engine.py` (map→rank→hunt→validate→report) | reuse skeleton |
| `engine/agent.py` (`run_agent`, `extract_json`) | adapt (tools = read-only, no Burp) |
| `engine/skill_map.py` | reuse |
| `engine/state.py` | adapt (add fingerprint dedup) |
| `engine/osint.py`, `engine/recon.py` | replace with `code_surface.py` |
| `engine/scope.py` | adapt (repo paths, not hosts) |
| `skills/hunt-*` | reuse as-is (knowledge layer) |
| `eval/` | reuse pattern (fixture repos) |
| report writing in `engine.py` | replace with `sinks/` |
