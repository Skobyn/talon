# talon-sast — ADO SAST Agent Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a containerized agent that runs `claude -p` as a static-analysis bug hunter over an Azure DevOps repo's source, on demand and on schedule, reporting confirmed findings into ADO.

**Architecture:** A Docker image bundles the Claude CLI + a Python engine + the existing `hunt-*` skills. An ADO Pipeline (schedule/manual/PR triggers) runs the container against the checked-out repo. The engine is deterministic (`code_surface → rank → hunt → validate → report`); only the hunt/validate phases call `claude -p`. Findings fan out to SARIF artifact, build Summary, ADO Bugs (deduped), and PR comments.

**Tech Stack:** Python 3.11, Claude Code CLI (`claude -p`), ripgrep, jq, git, Docker, Azure DevOps Pipelines + REST API, SARIF 2.1.0.

**Spec:** `docs/superpowers/specs/2026-06-23-talon-sast-ado-design.md`

## Global Constraints

- New tool lives under `talon-sast/` at repo root; do not modify the existing `engine/` (DAST) tree.
- Reuse, by copying into `talon-sast/engine/`, these existing modules then adapt: `skill_map.py` (as-is), `agent.py` (`run_agent`/`extract_json`), `engine.py` (phase skeleton), `state.py`, `scope.py`.
- The hunt/validate `claude -p` calls MUST use read-only tools only: `--allowedTools "Read Grep Glob"`, `--strict-mcp-config` with NO mcp config, NO `Bash` tool of any kind, NO `curl`, NO Burp. (Revised 2026-06-23 after security review: `Bash(rg:*)` under `bypassPermissions` is an RCE escape via `rg --pre <cmd>`; native `Grep` is ripgrep without that escape, deterministic rg enumeration runs in Python `code_surface`, and the agent's JSON verdict is parsed in Python so it never needs `jq`.)
- `ANTHROPIC_API_KEY` comes from env (Key Vault-backed ADO var group); never log it.
- ADO REST auth via `$(System.AccessToken)` passed as env `SYSTEM_ACCESSTOKEN`.
- Default model: `claude-sonnet-4-6`. Default `--parallel 3`, `--max-hunts 20`.
- Severity gate default: fail (exit 2) on new findings of severity `high` or `critical`.
- Dedup baseline persisted as pipeline artifact `talon-baseline/baseline.json`.
- Python: stdlib only except `requests` (ADO REST) and `jsonschema` (SARIF self-test). Pin in `talon-sast/requirements.txt`.
- TDD: every task writes the failing test first. Tests live in `talon-sast/tests/`. Test runner: `pytest`.

---

## File Structure

```
talon-sast/
  Dockerfile
  requirements.txt
  azure-pipelines.yml
  .talon-sast.example.yml            # sample per-repo config (copied into scanned repos)
  engine/
    __init__.py
    config.py        # load .talon-sast.yml: paths, langs, gate, sink toggles, mode
    scope.py         # repo path in/out filtering (adapted from existing scope.py)
    code_surface.py  # ripgrep sink/route/secret enum + lang detect; diff-mode
    skill_map.py     # COPIED as-is from engine/skill_map.py
    agent.py         # COPIED + adapted: read-only allowedTools, no MCP
    state.py         # run state + finding fingerprint dedup
    fingerprint.py   # stable finding fingerprint
    engine.py        # map → rank → hunt → validate → report orchestration
    cli.py           # argparse entrypoint (python -m engine.cli)
    sinks/
      __init__.py
      sarif.py       # SARIF 2.1.0 + markdown report
      summary.py     # ADO build Summary tab markdown (##vso[task.uploadsummary])
      ado_workitems.py  # create/update deduped Bug work items via REST
      pr_comments.py    # PR thread comments via REST (PR runs only)
  tests/
    test_config.py
    test_code_surface.py
    test_agent.py
    test_fingerprint.py
    test_state_dedup.py
    test_engine_mock.py
    test_sarif.py
    test_summary.py
    test_ado_workitems.py
    test_pr_comments.py
    fixtures/
      vuln_repo/     # deliberately vulnerable sample (recall eval)
      clean_repo/    # clean sample (false-positive eval)
```

---

## Task 1: Scaffold + reuse-copy

**Files:**
- Create: `talon-sast/requirements.txt`, `talon-sast/engine/__init__.py`, `talon-sast/engine/sinks/__init__.py`, `talon-sast/tests/__init__.py`
- Create (copy): `talon-sast/engine/skill_map.py` ← `engine/skill_map.py`
- Test: `talon-sast/tests/test_smoke.py`

**Produces:** importable `engine` package; `engine.skill_map.skills_for`, `skills_for`/`tech_skills`/`probe_for` available.

- [ ] **Step 1: Write the failing test**
```python
# talon-sast/tests/test_smoke.py
def test_skill_map_importable():
    from engine import skill_map
    assert callable(skill_map.skills_for)
```
- [ ] **Step 2: Run, expect fail** — `cd talon-sast && python -m pytest tests/test_smoke.py -v` → FAIL (ModuleNotFoundError).
- [ ] **Step 3: Implement** — create empty `__init__.py` files; `cp engine/skill_map.py talon-sast/engine/skill_map.py`; write `requirements.txt`:
```
requests>=2.31
jsonschema>=4.21
pytest>=8.0
```
- [ ] **Step 4: Run, expect pass** — same command → PASS.
- [ ] **Step 5: Commit** — `git add talon-sast && git commit -m "feat(talon-sast): scaffold package + reuse skill_map"`

---

## Task 2: config.py

**Files:** Create `talon-sast/engine/config.py`; Test `talon-sast/tests/test_config.py`

**Produces:** `load_config(repo_root: str, *, is_pr: bool, env: dict) -> Config` where `Config` is a dataclass with: `paths_include: list[str]`, `paths_exclude: list[str]`, `languages: list[str]`, `gate_severity: str` (default `"high"`), `sinks: dict[str,bool]` (`sarif`,`summary` forced True; `workitems`,`pr_comments` from file), `mode: str` (`"diff"` if PR or scheduled else `"full"`), `max_hunts: int`, `parallel: int`, `model: str`. Reads `.talon-sast.yml` if present, else defaults. Use a tiny hand-rolled YAML subset parser (key: value, lists as `- item`) — do NOT add a yaml dependency.

- [ ] **Step 1: Failing test**
```python
# talon-sast/tests/test_config.py
import os
from engine.config import load_config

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
```
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement** `config.py` with `@dataclass Config`, the minimal-YAML parser (supports `key: value`, nested one level under a key, and `- list` items), and `load_config`. `mode = "diff" if is_pr or env.get("TALON_SCHEDULED")=="1" else "full"`; sarif/summary always True regardless of file.
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): per-repo config loader`

---

## Task 3: scope.py (path filtering)

**Files:** Create `talon-sast/engine/scope.py` (adapt existing host-based scope to path-based); Test `talon-sast/tests/test_scope.py`

**Produces:** `PathScope(include, exclude)` with `.in_scope(relpath) -> bool` (include match AND not exclude; default include `["**"]`). Glob via `fnmatch`.

- [ ] **Step 1: Failing test**
```python
from engine.scope import PathScope
def test_exclude_wins():
    s = PathScope(include=["**"], exclude=["vendor/**","**/*.min.js"])
    assert s.in_scope("src/app.py")
    assert not s.in_scope("vendor/x/y.js")
    assert not s.in_scope("a/b.min.js")
```
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement** using `fnmatch.fnmatch` per pattern (translate `**` to match across `/` by also testing against `fnmatch` with `*`).
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): path scope filter`

---

## Task 4: code_surface.py

**Files:** Create `talon-sast/engine/code_surface.py`; Test `talon-sast/tests/test_code_surface.py`

**Interfaces:**
- Consumes: `engine.scope.PathScope`, `engine.config.Config`.
- Produces: `enumerate_surface(repo_root, scope, *, changed_files=None, log=print) -> list[WorkUnit]` where `WorkUnit` is a dict `{"vuln_class","file","line","source","snippet"}`. Also `detect_languages(repo_root) -> list[str]`, `changed_files_for_diff(repo_root, base_ref) -> list[str]`.

Patterns: a module-level dict `SINK_PATTERNS: dict[str, list[str]]` mapping vuln_class → ripgrep regexes. Minimum classes: `rce` (`eval(`,`exec(`,`child_process`,`os.system`,`subprocess.`,`Runtime.getRuntime`), `sqli` (string-concat SQL, `.raw(`, f-string in `execute(`), `deserialization` (`pickle.loads`,`BinaryFormatter`,`ObjectInputStream`,`yaml.load(` w/o SafeLoader), `ssti`, `lfi`/path-traversal (`open(` w/ user var, `..`), `ssrf` (`requests.get(`/`fetch(` w/ var), `xss` (`dangerouslySetInnerHTML`,`innerHTML =`,`render_template_string`), `secret` (AWS key regex, `xox[baprs]-`, `-----BEGIN .* PRIVATE KEY-----`, `//.*:.*@` conn strings, `.npmrc` `_authToken`). Run ripgrep via `subprocess.run(["rg","--json",...])`, parse the JSON lines for path+line+match. Filter by `scope.in_scope` and, if `changed_files` given, intersect.

- [ ] **Step 1: Failing test** (uses fixtures)
```python
import os, textwrap
from engine.scope import PathScope
from engine.code_surface import enumerate_surface

def test_finds_eval_sink(tmp_path):
    p = tmp_path / "app.py"
    p.write_text("import os\ndef f(x):\n    eval(x)\n")
    units = enumerate_surface(str(tmp_path), PathScope(["**"], []))
    classes = {u["vuln_class"] for u in units}
    assert "rce" in classes
    rce = [u for u in units if u["vuln_class"]=="rce"][0]
    assert rce["file"].endswith("app.py") and rce["line"] == 3

def test_diff_filters(tmp_path):
    (tmp_path/"a.py").write_text("eval(x)\n")
    (tmp_path/"b.py").write_text("eval(y)\n")
    units = enumerate_surface(str(tmp_path), PathScope(["**"],[]), changed_files=["a.py"])
    assert all(u["file"].endswith("a.py") for u in units)
```
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement** `enumerate_surface` (ripgrep `--json`, group matches → WorkUnits, dedup identical file+line+class), `detect_languages` (extension/manifest map), `changed_files_for_diff` (`git -C repo diff --name-only base...HEAD`). Skip gracefully if `rg` absent (log + return []).
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): deterministic code-surface enumeration`

---

## Task 5: agent.py (read-only dispatch)

**Files:** Create `talon-sast/engine/agent.py` (adapt existing); Test `talon-sast/tests/test_agent.py`

**Interfaces:**
- Produces: `run_agent(task, *, model, max_turns=40, timeout=600) -> dict` (`{"result","error","duration_s",...}`); `extract_json(text)` (copied verbatim from existing `engine/agent.py`).

Changes from existing: `ALLOWED_TOOLS = "Read Grep Glob"` (NO `Bash` — revised after security review; see Global Constraints); drop `--mcp-config`/`--strict-mcp-config` MCP file (pass `--strict-mcp-config` with no servers); keep `--permission-mode bypassPermissions`, `--output-format json`, `--max-turns`, `--model`, rate-limit detection, timeout handling.

- [ ] **Step 1: Failing test** (offline — only `extract_json`, no real `claude` call)
```python
from engine.agent import extract_json
def test_extract_prefers_last_fenced():
    assert extract_json('x {"a":1} ```json\n{"b":2}\n```') == {"b":2}
def test_extract_none():
    assert extract_json("nothing") is None
```
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement** — copy `extract_json` verbatim; write `run_agent` with the read-only `cmd` list (no MCP config path).
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): read-only claude -p dispatch`

---

## Task 6: fingerprint.py + state.py (dedup)

**Files:** Create `talon-sast/engine/fingerprint.py`, `talon-sast/engine/state.py`; Test `talon-sast/tests/test_fingerprint.py`, `talon-sast/tests/test_state_dedup.py`

**Interfaces:**
- `fingerprint(finding: dict) -> str` = sha256 of `f"{file}|{vuln_class}|{rule}|{normalized_snippet}"` (line number deliberately excluded so line drift doesn't dupe; `normalized_snippet` = whitespace-collapsed code snippet).
- `State(baseline_path)`: `.load()`, `.is_new(finding)->bool`, `.add(finding)`, `.save()`. Baseline JSON = `{"fingerprints":[...]}`.

- [ ] **Step 1: Failing tests**
```python
# test_fingerprint.py
from engine.fingerprint import fingerprint
def test_stable_across_line_shift():
    a={"file":"x.py","vuln_class":"rce","rule":"eval","snippet":"eval( x )","line":3}
    b={**a,"line":9,"snippet":"eval(x)"}
    assert fingerprint(a)==fingerprint(b)
```
```python
# test_state_dedup.py
from engine.state import State
def test_new_then_seen(tmp_path):
    st=State(str(tmp_path/"baseline.json")); st.load()
    f={"file":"x.py","vuln_class":"rce","rule":"eval","snippet":"eval(x)"}
    assert st.is_new(f) is True
    st.add(f); st.save()
    st2=State(str(tmp_path/"baseline.json")); st2.load()
    assert st2.is_new(f) is False
```
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement** both modules.
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): finding fingerprint + dedup baseline`

---

## Task 7: engine.py + cli.py (orchestration, mock-tested)

**Files:** Create `talon-sast/engine/engine.py`, `talon-sast/engine/cli.py`; Test `talon-sast/tests/test_engine_mock.py`

**Interfaces:**
- Consumes: config, scope, code_surface, agent, state, skill_map, sinks.
- Produces: `Engine(cfg, repo_root, *, mock=False).run() -> Report` where `Report` = `{"surface":int,"tested":int,"confirmed":[findings],"new":[findings],"gate_failed":bool}`. A finding dict: `{"file","line","vuln_class","rule","snippet","severity","evidence","fingerprint"}`.
- `cli.py`: argparse — `--repo`, `--mock`, `--max-hunts`, `--parallel`, `--model`, `--baseline`, `--scheduled`, `--is-pr`; builds Config (env overrides), runs Engine, writes sinks, sets exit code (0 ok, 2 gate failed, 1 internal error).

Phases (deterministic): rank by `CLASS_WEIGHT` (copy table from existing engine.py); `_hunt_agent(unit)` builds a prompt ("Read {file} around line {line}; apply methodology of {skill_map.skills_for(class)}; only claim a finding provable from source; end with fenced JSON `{vulnerable,severity,evidence,rule}`"), calls `agent.run_agent`, parses verdict; `_validate_agent(cand)` adversarial re-read. Parallel via `ThreadPoolExecutor` (copy `_run_parallel` from existing engine.py). `--mock` uses canned `MOCK_HUNT`/`MOCK_VALIDATE` keyed on `(file,vuln_class)`.

- [ ] **Step 1: Failing test**
```python
from engine.config import load_config
from engine.engine import Engine
def test_mock_flow(tmp_path):
    (tmp_path/"app.py").write_text("eval(x)\n")
    cfg = load_config(str(tmp_path), is_pr=False, env={})
    rep = Engine(cfg, str(tmp_path), mock=True).run()
    assert rep["surface"] >= 1
    assert isinstance(rep["confirmed"], list)
```
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement** engine + cli with mock fixtures (mock: rce → vulnerable high → validated real).
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): orchestration engine + CLI (mock-tested)`

---

## Task 8: sinks/sarif.py + summary.py (always-on)

**Files:** Create `talon-sast/engine/sinks/sarif.py`, `talon-sast/engine/sinks/summary.py`; Test `talon-sast/tests/test_sarif.py`, `talon-sast/tests/test_summary.py`

**Interfaces:**
- `write_sarif(report, out_path)` → valid SARIF 2.1.0 (`runs[0].tool.driver.name="talon-sast"`, `results[]` with `ruleId=vuln_class`, `level` from severity map crit/high→error, medium→warning, low/info→note, `locations[].physicalLocation` file+line). Also writes `report.md` sibling.
- `write_summary(report, out_path)` → markdown table; caller emits `##vso[task.uploadsummary]<path>`.

- [ ] **Step 1: Failing tests** — validate SARIF against `jsonschema` (embed minimal SARIF schema subset or assert required keys); assert summary md contains a row per confirmed finding.
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): SARIF + summary sinks`

---

## Task 9: sinks/ado_workitems.py + pr_comments.py

**Files:** Create both; Test `talon-sast/tests/test_ado_workitems.py`, `talon-sast/tests/test_pr_comments.py`

**Interfaces:**
- `create_or_update_bugs(new_findings, *, org_url, project, token, http=requests) -> list[int]` — POST `_apis/wit/workitems/$Bug?api-version=7.1` with `System.Title`/`Microsoft.VSTS.TCM.ReproSteps`; tag `talon-sast` + fingerprint; query (WIQL) by fingerprint tag to avoid dupes. Inject `http` for testing.
- `post_pr_threads(new_findings, *, org_url, project, repo_id, pr_id, token, http=requests)` — POST `.../pullRequests/{pr}/threads?api-version=7.1` with `threadContext` file+line.

Both auth `Authorization: Bearer {token}` (System.AccessToken). Tests use a fake `http` double asserting URL/payload — NO live ADO calls.

- [ ] **Step 1: Failing tests** with a `FakeHttp` recording POSTs; assert endpoint, dedup-skip when WIQL returns an existing id.
- [ ] **Step 2: Run, expect fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** — `feat(talon-sast): ADO work-item + PR-comment sinks`

---

## Task 10: Dockerfile + requirements wiring

**Files:** Create `talon-sast/Dockerfile`; Test `talon-sast/tests/test_docker_smoke.sh` (optional, gated on docker)

**Dockerfile:** base `node:20-bookworm-slim` (for `claude`), install `python3 python3-pip git ripgrep jq`, `npm i -g @anthropic-ai/claude-code`, `pip install -r requirements.txt`, copy `talon-sast/` + the repo's `skills/` dir into the image, set `ENTRYPOINT ["python3","-m","engine.cli"]`.

- [ ] **Step 1:** Write Dockerfile.
- [ ] **Step 2:** Build — `docker build -t talon-sast:dev -f talon-sast/Dockerfile .` → success.
- [ ] **Step 3:** Smoke — `docker run --rm talon-sast:dev --help` → prints CLI usage.
- [ ] **Step 4: Commit** — `feat(talon-sast): container image`

---

## Task 11: azure-pipelines.yml

**Files:** Create `talon-sast/azure-pipelines.yml`, `talon-sast/.talon-sast.example.yml`

**Pipeline:** `trigger: none`; `pr: ["*"]`; `schedules: [cron "0 3 * * 1" full weekly + "0 4 * * *" daily diff]`; `variables` link the Key Vault var group (`TALON_SECRETS` with `ANTHROPIC_API_KEY`); a `container:` job using the built image; steps: `checkout` (fetchDepth for diff), download baseline artifact (continueOnError first run), run `python3 -m engine.cli --repo $(Build.SourcesDirectory) --baseline $(Pipeline.Workspace)/talon-baseline/baseline.json [--is-pr|--scheduled]` with env `ANTHROPIC_API_KEY`, `SYSTEM_ACCESSTOKEN: $(System.AccessToken)`; `PublishBuildArtifacts` SARIF + report + updated baseline; gate via the CLI exit code.

- [ ] **Step 1:** Write the YAML + example config (with comments) per spec.
- [ ] **Step 2:** Validate YAML parses — `python3 -c "import yaml,sys;yaml.safe_load(open('talon-sast/azure-pipelines.yml'))"` (yaml only needed locally for this check).
- [ ] **Step 3: Commit** — `feat(talon-sast): ADO pipeline (schedule + manual + PR)`

---

## Task 12: eval fixtures + recall/FP check

**Files:** Create `talon-sast/tests/fixtures/vuln_repo/*`, `talon-sast/tests/fixtures/clean_repo/*`, `talon-sast/tests/test_eval.py`

- [ ] **Step 1:** Build fixtures: `vuln_repo` with at least one true case per core class (rce, sqli, deserialization, secret); `clean_repo` with safe equivalents.
- [ ] **Step 2: Failing test** — `enumerate_surface(vuln_repo)` finds every planted class; `enumerate_surface(clean_repo)` yields no `rce/sqli/deserialization` (surface-level FP check; full agent recall is a manual/CI eval, not unit).
- [ ] **Step 3:** Adjust patterns until pass.
- [ ] **Step 4: Commit** — `test(talon-sast): eval fixtures + surface recall/FP`

---

## Self-Review

- **Spec coverage:** SAST-on-source (T4,T7) · ADO pipeline schedule+manual+PR (T11) · SARIF+summary always-on (T8) · work items deduped (T6,T9) · PR comments PR-only (T9, gated in cli T7) · Key Vault auth (T11) · map-first engine (T7) · diff mode (T2,T4,T7) · severity gate (T7) · baseline artifact (T6,T11) · testing/mock+eval (T7,T12). All covered.
- **Placeholder scan:** none — each task has concrete code/commands.
- **Type consistency:** `WorkUnit`/finding dict keys (`file,line,vuln_class,rule,snippet,severity,evidence,fingerprint`) consistent across T4→T7→T8/T9; `fingerprint()` signature matches its use in `State` (T6) and engine (T7).
```
