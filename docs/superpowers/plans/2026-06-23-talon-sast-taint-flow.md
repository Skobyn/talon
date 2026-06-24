# talon-sast Taint-Flow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add multi-file source→sink taint-flow detection to the talon-sast SAST engine, alongside the existing single-file sink detection, without regressing the current path.

**Architecture:** Hybrid "Python pairs, agent proves." Python enumerates taint *sources* (new) and reuses existing *sink* enumeration, builds a language-agnostic file **reference graph** from a text heuristic, and pairs source→sink into `FlowUnit`s when the sink is reachable from the source within `flow_depth` hops. The existing read-only hunt/validate agents then prove or refute each flow. Unpaired sinks continue down the current single-file `WorkUnit` path.

**Tech Stack:** Python 3 (stdlib only — no new dependencies), ripgrep (`rg`) via the existing `_run_rg`, `claude -p` read-only agents, pytest.

## Global Constraints

- Stdlib only — no new third-party dependencies (matches the existing engine; `config.py` even hand-rolls YAML).
- Agents stay read-only: `--allowedTools "Read Grep Glob"`, `--strict-mcp-config`, no Bash/network/MCP. Do not change `engine/agent.py`'s tool grant.
- All new behavior degrades, never crashes: a missing/erroring dependency (`rg`, file read, agent) returns empty/not-vulnerable, mirroring existing graceful returns.
- Logs go to stderr via `self._log` / `logging`; stdout stays JSON-only.
- Tests run from the `talon-sast/` directory: `cd talon-sast && python -m pytest …`.
- `enable_flows` defaults **True**; sources pair with **all** sink classes; `FlowUnit.vuln_class` comes from the sink.

---

### Task 1: Source enumeration (`SOURCE_PATTERNS` + `enumerate_sources`)

**Files:**
- Modify: `talon-sast/engine/code_surface.py` (add after `SINK_PATTERNS`, and a new public function)
- Test: `talon-sast/tests/test_sources.py` (create)

**Interfaces:**
- Consumes: existing `_run_rg(pattern, root, log)` and `PathScope.in_scope(relpath)`.
- Produces: `enumerate_sources(repo_root, scope, *, log=print) -> list[dict]` where each dict is `{"kind": str, "file": str, "line": int, "snippet": str}`. `kind ∈ {"http-param","stdin","env","file-read","deserialize"}`.

- [ ] **Step 1: Write the failing test**

```python
# talon-sast/tests/test_sources.py
import engine.code_surface as cs
from engine.scope import PathScope


def _match(path, line, text):
    return {"path": {"text": path}, "line_number": line, "lines": {"text": text}}


def test_enumerate_sources_tags_kind_and_dedupes(monkeypatch):
    # Fake rg: every pattern "finds" the same request.args line in handler.py.
    def fake_run_rg(pattern, root, log):
        if "request" in pattern:
            return [_match("/repo/handler.py", 12, "name = request.args.get('q')\n")]
        return []

    monkeypatch.setattr(cs, "_run_rg", fake_run_rg)
    scope = PathScope(["**"], [])
    sources = cs.enumerate_sources("/repo", scope, log=lambda *_: None)

    assert len(sources) == 1  # deduped across multiple http-param patterns
    s = sources[0]
    assert s["kind"] == "http-param"
    assert s["file"] == "/repo/handler.py"
    assert s["line"] == 12
    assert s["snippet"] == "name = request.args.get('q')"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_sources.py -v`
Expected: FAIL with `AttributeError: module 'engine.code_surface' has no attribute 'enumerate_sources'`

- [ ] **Step 3: Write minimal implementation**

Add to `talon-sast/engine/code_surface.py` after the `SINK_PATTERNS` dict:

```python
# ---------------------------------------------------------------------------
# Source patterns — entry points for attacker-controlled (tainted) data.
# Keys are source "kinds"; values are ripgrep regex patterns.
# ---------------------------------------------------------------------------
SOURCE_PATTERNS: dict[str, list[str]] = {
    "http-param": [
        r"request\.(args|form|json|values|data|cookies)",
        r"req\.(query|body|params)",
        r"@RequestParam",
        r"@PathVariable",
        r"HttpServletRequest",
    ],
    "stdin": [r"\binput\(", r"sys\.argv", r"process\.argv"],
    "env": [r"os\.environ", r"process\.env", r"getenv\("],
    "file-read": [r"readFileSync\(", r"\.read\(\)"],
    "deserialize": [r"json\.loads\(", r"request\.get_json\("],
}
```

Add this public function after `enumerate_surface`:

```python
def enumerate_sources(
    repo_root: str,
    scope: "PathScope",
    *,
    log=print,
) -> list[dict]:
    """Enumerate taint SOURCE patterns across *repo_root*.

    Returns source units ``{"kind", "file", "line", "snippet"}``, deduped on
    ``(kind, file, line)``.  Unlike :func:`enumerate_surface` there is no
    ``changed_files`` filter: a tainted source may live in an unchanged file
    yet still feed a sink in a changed file.
    """
    seen: set[tuple[str, str, int]] = set()
    units: list[dict] = []

    for kind, patterns in SOURCE_PATTERNS.items():
        for pattern in patterns:
            for m in _run_rg(pattern, repo_root, log):
                file_path = m.get("path", {}).get("text", "")
                line_no = m.get("line_number", 0)
                snippet = m.get("lines", {}).get("text", "").rstrip("\n")

                try:
                    relpath = os.path.relpath(file_path, repo_root)
                except ValueError:
                    relpath = file_path
                if not scope.in_scope(relpath):
                    continue

                key = (kind, file_path, line_no)
                if key in seen:
                    continue
                seen.add(key)

                units.append({
                    "kind": kind,
                    "file": file_path,
                    "line": line_no,
                    "snippet": snippet.strip(),
                })

    return units
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_sources.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/code_surface.py talon-sast/tests/test_sources.py
git commit -m "feat(talon-sast): taint SOURCE_PATTERNS + enumerate_sources"
```

---

### Task 2: Reference graph (`build_reference_graph`)

**Files:**
- Create: `talon-sast/engine/flowgraph.py`
- Test: `talon-sast/tests/test_flowgraph.py` (create)

**Interfaces:**
- Produces: `build_reference_graph(files: dict[str, str]) -> dict[str, set[str]]`. Input maps file path → file text. Output is a directed adjacency map: `a` has an edge to `b` if `b`'s module token (basename without extension) OR a symbol defined in `b` (`def`/`function`/`class`/`func <name>`) appears as a whole word in `a`'s text. Never self-edges.

- [ ] **Step 1: Write the failing test**

```python
# talon-sast/tests/test_flowgraph.py
from engine import flowgraph as fg


def test_build_reference_graph_edges_on_module_and_symbol():
    files = {
        "/r/handler.py": "import helper\nx = helper.sanitize(request.args['q'])\n",
        "/r/helper.py": "def sanitize(v):\n    return v\n",
        "/r/unrelated.py": "y = 1\n",
    }
    graph = fg.build_reference_graph(files)
    # handler references both the module name 'helper' and the symbol 'sanitize'
    assert "/r/helper.py" in graph["/r/handler.py"]
    # no spurious edge to a file it never names
    assert "/r/unrelated.py" not in graph["/r/handler.py"]
    # no self edges
    assert "/r/handler.py" not in graph["/r/handler.py"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_flowgraph.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'engine.flowgraph'`

- [ ] **Step 3: Write minimal implementation**

```python
# talon-sast/engine/flowgraph.py
"""flowgraph.py — language-agnostic file reference graph + reachability.

The graph is NOT a real import graph; edges come from a text heuristic so any
language works without a per-language parser.  Noisier edges over-generate
candidate flows, which the agent-refute step and the max_flows cap absorb.
"""
from __future__ import annotations

import os
import re

_WORD = re.compile(r"[A-Za-z_]\w*")
_DEF = re.compile(r"\b(?:def|function|class|func)\s+([A-Za-z_]\w*)")


def _exported_tokens(path: str, content: str) -> set[str]:
    """Module name (basename without extension) plus defined symbol names."""
    module = os.path.splitext(os.path.basename(path))[0]
    tokens = {module}
    tokens.update(_DEF.findall(content))
    return tokens


def build_reference_graph(files: dict[str, str]) -> dict[str, set[str]]:
    """Return a directed adjacency map over *files* (path -> text)."""
    tokens_of = {p: _exported_tokens(p, c) for p, c in files.items()}
    graph: dict[str, set[str]] = {p: set() for p in files}
    for a, a_text in files.items():
        a_words = set(_WORD.findall(a_text))
        for b in files:
            if a == b:
                continue
            if tokens_of[b] & a_words:
                graph[a].add(b)
    return graph
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_flowgraph.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/flowgraph.py talon-sast/tests/test_flowgraph.py
git commit -m "feat(talon-sast): file reference graph (text-heuristic edges)"
```

---

### Task 3: Reachability BFS (`reachable`)

**Files:**
- Modify: `talon-sast/engine/flowgraph.py`
- Test: `talon-sast/tests/test_flowgraph.py`

**Interfaces:**
- Consumes: `build_reference_graph` output (`dict[str, set[str]]`).
- Produces: `reachable(graph, src, dst, max_depth) -> list[str] | None`. Returns the node path from `src` to `dst` inclusive (so `[src]` when `src == dst`), or `None` if `dst` is not reachable within `max_depth` **edges**. `max_depth` counts edges, so `path_len = len(path) - 1`.

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_flowgraph.py
def test_reachable_respects_depth_and_returns_path():
    graph = {"a": {"b"}, "b": {"c"}, "c": set()}
    assert fg.reachable(graph, "a", "a", 3) == ["a"]
    assert fg.reachable(graph, "a", "c", 3) == ["a", "b", "c"]
    # c is 2 edges from a; depth 1 must not reach it
    assert fg.reachable(graph, "a", "c", 1) is None
    # unknown node
    assert fg.reachable(graph, "a", "z", 3) is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_flowgraph.py::test_reachable_respects_depth_and_returns_path -v`
Expected: FAIL with `AttributeError: module 'engine.flowgraph' has no attribute 'reachable'`

- [ ] **Step 3: Write minimal implementation**

Append to `talon-sast/engine/flowgraph.py`:

```python
from collections import deque


def reachable(
    graph: dict[str, set[str]],
    src: str,
    dst: str,
    max_depth: int,
) -> list[str] | None:
    """Return the node path src..dst (inclusive) within max_depth edges, or None."""
    if src == dst:
        return [src]
    visited = {src}
    queue: deque[list[str]] = deque([[src]])
    while queue:
        path = queue.popleft()
        if len(path) - 1 >= max_depth:
            continue
        for nb in graph.get(path[-1], ()):
            if nb in visited:
                continue
            new_path = path + [nb]
            if nb == dst:
                return new_path
            visited.add(nb)
            queue.append(new_path)
    return None
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_flowgraph.py -v`
Expected: PASS (both flowgraph tests)

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/flowgraph.py talon-sast/tests/test_flowgraph.py
git commit -m "feat(talon-sast): depth-bounded reachability BFS"
```

---

### Task 4: Pair sources to sinks (`pair_sources_sinks`)

**Files:**
- Modify: `talon-sast/engine/flowgraph.py`
- Test: `talon-sast/tests/test_flowgraph.py`

**Interfaces:**
- Consumes: source units (`{"kind","file","line","snippet"}` from Task 1), sink units (`{"vuln_class","file","line","snippet",...}` from `enumerate_surface`), `graph`, `max_depth`; uses `reachable`.
- Produces: `pair_sources_sinks(sources, sinks, graph, max_depth) -> list[dict]`. Each `FlowUnit` is `{"vuln_class": <sink class>, "source": {"file","line","snippet","kind"}, "sink": {"file","line","snippet"}, "candidate_files": [str,...], "path_len": int}`. Same-file pairs get `candidate_files=[file]`, `path_len=0`. The sink dict deliberately has no `rule` (it is filled after the hunt agent runs).

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_flowgraph.py
def test_pair_sources_sinks_builds_flowunits():
    sources = [{"kind": "http-param", "file": "/r/handler.py", "line": 3, "snippet": "request.args"}]
    sinks = [
        {"vuln_class": "sqli", "file": "/r/db.py", "line": 9, "snippet": "execute(q)"},
        {"vuln_class": "rce", "file": "/r/island.py", "line": 1, "snippet": "eval(x)"},
    ]
    graph = {"/r/handler.py": {"/r/db.py"}, "/r/db.py": set(), "/r/island.py": set()}

    flows = fg.pair_sources_sinks(sources, sinks, graph, max_depth=3)

    assert len(flows) == 1  # island.py is unreachable -> no flow
    f = flows[0]
    assert f["vuln_class"] == "sqli"
    assert f["source"]["kind"] == "http-param"
    assert f["sink"]["file"] == "/r/db.py"
    assert f["candidate_files"] == ["/r/handler.py", "/r/db.py"]
    assert f["path_len"] == 1
    assert "rule" not in f["sink"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_flowgraph.py::test_pair_sources_sinks_builds_flowunits -v`
Expected: FAIL with `AttributeError: module 'engine.flowgraph' has no attribute 'pair_sources_sinks'`

- [ ] **Step 3: Write minimal implementation**

Append to `talon-sast/engine/flowgraph.py`:

```python
def pair_sources_sinks(
    sources: list[dict],
    sinks: list[dict],
    graph: dict[str, set[str]],
    max_depth: int,
) -> list[dict]:
    """Pair every source with every sink it can reach into FlowUnit dicts."""
    flows: list[dict] = []
    for sink in sinks:
        for src in sources:
            if src["file"] == sink["file"]:
                path = [sink["file"]]
            else:
                path = reachable(graph, src["file"], sink["file"], max_depth)
                if path is None:
                    continue
            flows.append({
                "vuln_class": sink.get("vuln_class", ""),
                "source": {
                    "file": src["file"],
                    "line": src["line"],
                    "snippet": src["snippet"],
                    "kind": src["kind"],
                },
                "sink": {
                    "file": sink["file"],
                    "line": sink["line"],
                    "snippet": sink.get("snippet", ""),
                },
                "candidate_files": path,
                "path_len": len(path) - 1,
            })
    return flows
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_flowgraph.py -v`
Expected: PASS (all three flowgraph tests)

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/flowgraph.py talon-sast/tests/test_flowgraph.py
git commit -m "feat(talon-sast): pair sources to sinks into FlowUnits"
```

---

### Task 5: Flow fingerprint (`flow_fingerprint`)

**Files:**
- Modify: `talon-sast/engine/fingerprint.py`
- Test: `talon-sast/tests/test_fingerprint.py`

**Interfaces:**
- Produces: `flow_fingerprint(flow: dict, rule: str) -> str`. Stable sha256 hex over `sink.file | vuln_class | rule | source.file | source.kind`. Excludes `candidate_files`, line numbers, and snippets so the path can wobble across commits without re-reporting.

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_fingerprint.py
from engine.fingerprint import flow_fingerprint


def test_flow_fingerprint_stable_across_path_and_line_drift():
    flow_a = {
        "vuln_class": "sqli",
        "source": {"file": "h.py", "line": 3, "kind": "http-param"},
        "sink": {"file": "db.py", "line": 9},
        "candidate_files": ["h.py", "db.py"],
        "path_len": 1,
    }
    flow_b = {
        "vuln_class": "sqli",
        "source": {"file": "h.py", "line": 999, "kind": "http-param"},   # line drift
        "sink": {"file": "db.py", "line": 42},                           # line drift
        "candidate_files": ["h.py", "mid.py", "db.py"],                  # path drift
        "path_len": 2,
    }
    assert flow_fingerprint(flow_a, "sqli/concat") == flow_fingerprint(flow_b, "sqli/concat")
    # a different source kind is a different flow
    flow_c = dict(flow_a, source={**flow_a["source"], "kind": "env"})
    assert flow_fingerprint(flow_c, "sqli/concat") != flow_fingerprint(flow_a, "sqli/concat")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_fingerprint.py::test_flow_fingerprint_stable_across_path_and_line_drift -v`
Expected: FAIL with `ImportError: cannot import name 'flow_fingerprint'`

- [ ] **Step 3: Write minimal implementation**

Append to `talon-sast/engine/fingerprint.py`:

```python
def flow_fingerprint(flow: dict, rule: str) -> str:
    """Return a stable sha256 hex digest identifying a taint FLOW.

    Keyed on sink.file, vuln_class, rule, source.file and source.kind.
    Line numbers, candidate_files, and snippets are intentionally excluded so
    path/line drift across commits does not create duplicate findings.
    """
    src = flow.get("source", {})
    sink = flow.get("sink", {})
    raw = (
        f"{sink.get('file', '')}|{flow.get('vuln_class', '')}|{rule}|"
        f"{src.get('file', '')}|{src.get('kind', '')}"
    )
    return hashlib.sha256(raw.encode()).hexdigest()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_fingerprint.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/fingerprint.py talon-sast/tests/test_fingerprint.py
git commit -m "feat(talon-sast): flow_fingerprint for multi-file flows"
```

---

### Task 6: State honors a precomputed fingerprint

**Files:**
- Modify: `talon-sast/engine/state.py:49-55`
- Test: `talon-sast/tests/test_state_dedup.py`

**Interfaces:**
- Produces: `State.is_new` / `State.add` use `finding.get("fingerprint")` when present, else fall back to `fingerprint(finding)`. This lets flow findings (whose `"fingerprint"` is a `flow_fingerprint`) dedup correctly. Backward-compatible: legacy findings already store `fingerprint(finding)` in that field, so the computed value is unchanged.

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_state_dedup.py
from engine.state import State


def test_state_uses_precomputed_fingerprint(tmp_path):
    st = State(str(tmp_path / "baseline.json"))
    st.load()
    # Two findings with identical file/vuln_class/rule/snippet (so fingerprint()
    # would collide) but DIFFERENT precomputed "fingerprint" values must be
    # treated as two distinct findings.
    a = {"file": "x.py", "vuln_class": "sqli", "rule": "r", "snippet": "s", "fingerprint": "AAA"}
    b = {"file": "x.py", "vuln_class": "sqli", "rule": "r", "snippet": "s", "fingerprint": "BBB"}
    assert st.is_new(a) is True
    st.add(a)
    assert st.is_new(a) is False
    assert st.is_new(b) is True   # distinct precomputed fingerprint
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_state_dedup.py::test_state_uses_precomputed_fingerprint -v`
Expected: FAIL (`b` is reported not-new because `fingerprint(b) == fingerprint(a)`)

- [ ] **Step 3: Write minimal implementation**

Replace the body of `is_new` and `add` in `talon-sast/engine/state.py`:

```python
    def _fp(self, finding: dict) -> str:
        """Prefer a precomputed 'fingerprint' (flow findings); else compute it."""
        return finding.get("fingerprint") or fingerprint(finding)

    def is_new(self, finding: dict) -> bool:
        """Return True iff this finding's fingerprint is not yet known."""
        return self._fp(finding) not in self._seen

    def add(self, finding: dict) -> None:
        """Record a finding's fingerprint as known."""
        self._seen.add(self._fp(finding))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_state_dedup.py -v`
Expected: PASS (new test + all existing dedup tests)

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/state.py talon-sast/tests/test_state_dedup.py
git commit -m "feat(talon-sast): State honors precomputed finding fingerprint"
```

---

### Task 7: Config fields (`max_flows`, `flow_depth`, `enable_flows`)

**Files:**
- Modify: `talon-sast/engine/config.py:29-39` (dataclass) and `:163-173` (loader)
- Test: `talon-sast/tests/test_config.py`

**Interfaces:**
- Produces: `Config.max_flows: int = 20`, `Config.flow_depth: int = 3`, `Config.enable_flows: bool = True`, all readable from `.talon-sast.yml` via `load_config`.

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_config.py
from engine.config import load_config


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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_config.py::test_flow_config_defaults_and_overrides -v`
Expected: FAIL with `AttributeError: 'Config' object has no attribute 'max_flows'`

- [ ] **Step 3: Write minimal implementation**

In the `Config` dataclass (`config.py`), add three fields after `parallel`:

```python
    parallel: int = 3
    model: str = "claude-sonnet-4-6"
    max_flows: int = 20
    flow_depth: int = 3
    enable_flows: bool = True
```

In `load_config`, extend the returned `Config(...)` with:

```python
        model=str(file_data.get("model", "claude-sonnet-4-6")),
        max_flows=int(file_data.get("max_flows", 20)),
        flow_depth=int(file_data.get("flow_depth", 3)),
        enable_flows=bool(file_data.get("enable_flows", True)),
    )
```

Note: `_parse_scalar` already turns `false`/`true` into Python booleans, so `bool(...)` of a parsed `False` stays `False`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_config.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/config.py talon-sast/tests/test_config.py
git commit -m "feat(talon-sast): config max_flows/flow_depth/enable_flows"
```

---

### Task 8: Engine flow agents + mock fixtures

**Files:**
- Modify: `talon-sast/engine/engine.py` (add fixtures near `MOCK_HUNT`; add two methods)
- Test: `talon-sast/tests/test_flow_agents.py` (create)

**Interfaces:**
- Consumes: `run_agent`, `extract_json` (already imported), `self.cfg.model`, `self._log`.
- Produces:
  - `MOCK_FLOW_HUNT: dict[tuple[str, str, str], dict]` keyed `(source_basename, sink_basename, vuln_class)`.
  - `MOCK_FLOW_VALIDATE: dict[tuple[str, str, str], dict]` same key.
  - `Engine._hunt_flow_agent(flow: dict) -> dict` → `{"vulnerable": bool, "severity": str, "evidence": list|str, "rule": str, "sanitized": bool}`.
  - `Engine._validate_flow_agent(candidate: tuple[dict, dict]) -> dict` → `{"real": bool, "severity": str, "reason": str, "broken_at": str|None}`. `candidate` is `(flow, hunt_verdict)`.

- [ ] **Step 1: Write the failing test**

```python
# talon-sast/tests/test_flow_agents.py
from engine.config import Config
from engine.engine import Engine


def _engine(tmp_path):
    return Engine(Config(), str(tmp_path), mock=True, baseline_path=str(tmp_path / "b.json"))


def _flow():
    return {
        "vuln_class": "sqli",
        "source": {"file": "handler.py", "line": 3, "snippet": "request.args", "kind": "http-param"},
        "sink": {"file": "db.py", "line": 9, "snippet": "execute(q)"},
        "candidate_files": ["handler.py", "db.py"],
        "path_len": 1,
    }


def test_mock_flow_hunt_and_validate(tmp_path, monkeypatch):
    import engine.engine as E
    monkeypatch.setitem(E.MOCK_FLOW_HUNT, ("handler.py", "db.py", "sqli"),
                        {"vulnerable": True, "severity": "high", "evidence": ["taint @handler.py:3", "reaches execute @db.py:9"], "rule": "sqli/taint", "sanitized": False})
    monkeypatch.setitem(E.MOCK_FLOW_VALIDATE, ("handler.py", "db.py", "sqli"),
                        {"real": True, "severity": "high", "reason": "unsanitized", "broken_at": None})

    eng = _engine(tmp_path)
    flow = _flow()
    hv = eng._hunt_flow_agent(flow)
    assert hv["vulnerable"] is True
    vv = eng._validate_flow_agent((flow, hv))
    assert vv["real"] is True


def test_mock_flow_defaults_when_unknown(tmp_path):
    eng = _engine(tmp_path)
    assert eng._hunt_flow_agent(_flow())["vulnerable"] is False
    assert eng._validate_flow_agent((_flow(), {}))["real"] is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_flow_agents.py -v`
Expected: FAIL with `AttributeError: module 'engine.engine' has no attribute 'MOCK_FLOW_HUNT'`

- [ ] **Step 3: Write minimal implementation**

Add fixtures after `MOCK_VALIDATE` in `engine.py`:

```python
# Flow mock fixtures, keyed (source_basename, sink_basename, vuln_class).
MOCK_FLOW_HUNT: dict[tuple[str, str, str], dict] = {}
MOCK_FLOW_VALIDATE: dict[tuple[str, str, str], dict] = {}
```

Add an import near the top (with the other `from engine...` imports):

```python
from engine.flowgraph import build_reference_graph, pair_sources_sinks
from engine.code_surface import enumerate_sources
from engine.fingerprint import flow_fingerprint
```

Add these methods to `Engine` (after `_validate_agent`):

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_flow_agents.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/engine.py talon-sast/tests/test_flow_agents.py
git commit -m "feat(talon-sast): flow hunt/validate agents + mock fixtures"
```

---

### Task 9: Engine flow enumeration + `run()` integration

**Files:**
- Modify: `talon-sast/engine/engine.py` (`run()` and new `_enumerate_flows`, `_rank_flows`, `_assemble_flows`)
- Test: `talon-sast/tests/test_flow_engine.py` (create)

**Interfaces:**
- Consumes: `_enumerate` (existing, returns sink WorkUnits), `enumerate_sources`, `build_reference_graph`, `pair_sources_sinks`, `_rank`, `_run_parallel`, `_hunt_flow_agent`, `_validate_flow_agent`, `flow_fingerprint`, `self._state`, `self.cfg.{enable_flows,flow_depth,max_flows,gate_severity}`.
- Produces:
  - `_enumerate_flows(sink_units) -> tuple[list[dict], list[dict]]` → `(flows, legacy_sink_units)`. When `enable_flows` is False returns `([], sink_units)`. Splits out sinks that participate in ≥1 flow; the rest stay legacy.
  - `_rank_flows(flows) -> list[dict]` sorted by `CLASS_WEIGHT[sink class] × 1/(path_len+1)` descending.
  - `_assemble_flows(flows, hunt_pairs, validate_map) -> tuple[list[dict], list[dict]]` → `(confirmed, new)` flow findings, each carrying a `"flow"` field and a `flow_fingerprint`.
  - `run()` report `confirmed`/`new` now include flow findings merged with legacy findings; report gains `"flows": int` (count of FlowUnits hunted).

- [ ] **Step 1: Write the failing test**

```python
# talon-sast/tests/test_flow_engine.py
import engine.engine as E
from engine.config import Config
from engine.engine import Engine


def test_end_to_end_flow_detection(tmp_path, monkeypatch):
    # Two-file repo: source in handler.py reaches sink in db.py.
    (tmp_path / "handler.py").write_text(
        "import db\nq = request.args.get('q')\ndb.run(q)\n", encoding="utf-8"
    )
    (tmp_path / "db.py").write_text(
        "def run(q):\n    cursor.execute('SELECT * FROM t WHERE x=' + q)\n", encoding="utf-8"
    )

    # Force deterministic enumeration without depending on a real rg binary.
    def fake_enumerate_surface(repo_root, scope, *, changed_files=None, log=print):
        return [{"vuln_class": "sqli", "file": str(tmp_path / "db.py"), "line": 2,
                 "source": "sqli", "snippet": "execute('SELECT * FROM t WHERE x=' + q)"}]

    def fake_enumerate_sources(repo_root, scope, *, log=print):
        return [{"kind": "http-param", "file": str(tmp_path / "handler.py"), "line": 2,
                 "snippet": "q = request.args.get('q')"}]

    monkeypatch.setattr(E, "enumerate_surface", fake_enumerate_surface)
    monkeypatch.setattr(E, "enumerate_sources", fake_enumerate_sources)
    monkeypatch.setitem(E.MOCK_FLOW_HUNT, ("handler.py", "db.py", "sqli"),
                        {"vulnerable": True, "severity": "high",
                         "evidence": ["taint@handler.py:2", "execute@db.py:2"],
                         "rule": "sqli/taint", "sanitized": False})
    monkeypatch.setitem(E.MOCK_FLOW_VALIDATE, ("handler.py", "db.py", "sqli"),
                        {"real": True, "severity": "high", "reason": "unsanitized", "broken_at": None})

    cfg = Config()
    eng = Engine(cfg, str(tmp_path), mock=True, baseline_path=str(tmp_path / "b.json"))
    report = eng.run()

    assert report["flows"] == 1
    assert len(report["confirmed"]) == 1
    f = report["confirmed"][0]
    assert f["vuln_class"] == "sqli"
    assert f["flow"]["source"]["kind"] == "http-param"
    assert f["flow"]["candidate_files"][0].endswith("handler.py")
    assert report["gate_failed"] is True  # new high-severity flow
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_flow_engine.py -v`
Expected: FAIL with `KeyError: 'flows'` (or `AttributeError` on `_enumerate_flows`)

- [ ] **Step 3: Write minimal implementation**

Add three methods to `Engine` (after `_assemble_and_dedup`):

```python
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
        graph = build_reference_graph(files)

        flows = pair_sources_sinks(sources, sink_units, graph, self.cfg.flow_depth)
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
```

Now rewrite `run()` to drive both tracks. Replace the body from the Phase 1 comment through the `report = ...` assignment with:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_flow_engine.py tests/test_engine_mock.py -v`
Expected: PASS (new end-to-end test + existing engine-mock tests still green)

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/engine.py talon-sast/tests/test_flow_engine.py
git commit -m "feat(talon-sast): enumerate + hunt + assemble taint flows in run()"
```

---

### Task 10: SARIF `codeFlows` emission

**Files:**
- Modify: `talon-sast/engine/sinks/sarif.py:55-83` (`_finding_to_result`, add a helper)
- Test: `talon-sast/tests/test_sarif.py`

**Interfaces:**
- Consumes: a finding dict that may carry a `"flow"` field `{"source","sink","candidate_files","path_len"}`.
- Produces: SARIF result objects gain a `"codeFlows"` array when `finding["flow"]` is present; findings without a flow are unchanged.

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_sarif.py
from engine.sinks.sarif import _finding_to_result


def test_finding_to_result_emits_codeflows_for_flow():
    finding = {
        "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
        "severity": "high", "evidence": "taint -> execute", "fingerprint": "fp",
        "flow": {
            "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
            "sink": {"file": "db.py", "line": 9, "rule": "sqli/taint"},
            "candidate_files": ["handler.py", "db.py"],
            "path_len": 1,
        },
    }
    result = _finding_to_result(finding)
    flows = result["codeFlows"]
    locs = flows[0]["threadFlows"][0]["locations"]
    uris = [l["location"]["physicalLocation"]["artifactLocation"]["uri"] for l in locs]
    assert uris == ["handler.py", "db.py"]
    # the source endpoint keeps its real line number
    assert locs[0]["location"]["physicalLocation"]["region"]["startLine"] == 2


def test_finding_to_result_no_codeflows_without_flow():
    result = _finding_to_result({"file": "x.py", "line": 1, "vuln_class": "rce"})
    assert "codeFlows" not in result
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_sarif.py::test_finding_to_result_emits_codeflows_for_flow -v`
Expected: FAIL with `KeyError: 'codeFlows'`

- [ ] **Step 3: Write minimal implementation**

Add a helper above `_finding_to_result` in `sarif.py`:

```python
def _code_flows(flow: dict[str, Any]) -> list[dict[str, Any]]:
    """Build a SARIF codeFlows array from a finding's flow field."""
    source = flow.get("source", {})
    sink = flow.get("sink", {})

    def _line_for(path: str) -> int:
        if path == source.get("file"):
            return int(source.get("line") or 1)
        if path == sink.get("file"):
            return int(sink.get("line") or 1)
        return 1

    locations = [
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": _line_for(path)},
                }
            }
        }
        for path in flow.get("candidate_files", [])
    ]
    return [{"threadFlows": [{"locations": locations}]}]
```

In `_finding_to_result`, before the `return {...}`, build the base result then attach codeFlows:

```python
    result = {
        "ruleId": finding.get("vuln_class") or rule,
        "level": level,
        "message": {"text": message_text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": finding.get("file") or "",
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": int(finding.get("line") or 1),
                    },
                }
            }
        ],
        "fingerprints": {
            "talon-sast/v1": finding.get("fingerprint") or "",
        },
    }
    if finding.get("flow"):
        result["codeFlows"] = _code_flows(finding["flow"])
    return result
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_sarif.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/sinks/sarif.py talon-sast/tests/test_sarif.py
git commit -m "feat(talon-sast): SARIF codeFlows for taint-flow findings"
```

---

### Task 11: Summary chain rendering

**Files:**
- Modify: `talon-sast/engine/sinks/summary.py:39-71` (`_build_summary`)
- Test: `talon-sast/tests/test_summary.py`

**Interfaces:**
- Consumes: confirmed findings, some carrying a `"flow"` field.
- Produces: when any confirmed finding has a `"flow"`, the summary adds a `## Taint Flows` section listing `source → … → sink` chains. The existing `## Findings` table is unchanged.

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_summary.py
from engine.sinks.summary import _build_summary


def test_summary_renders_flow_chain():
    report = {
        "surface": 1, "tested": 0,
        "confirmed": [{
            "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
            "severity": "high",
            "flow": {
                "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
                "sink": {"file": "db.py", "line": 9},
                "candidate_files": ["handler.py", "util.py", "db.py"],
                "path_len": 2,
            },
        }],
        "new": [], "gate_failed": False,
    }
    md = _build_summary(report)
    assert "## Taint Flows" in md
    assert "handler.py:2" in md
    assert "→" in md
    assert "db.py:9" in md
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd talon-sast && python -m pytest tests/test_summary.py::test_summary_renders_flow_chain -v`
Expected: FAIL with `AssertionError: assert '## Taint Flows' in md`

- [ ] **Step 3: Write minimal implementation**

In `summary.py`, just before `return "\n".join(lines)` in `_build_summary`, add:

```python
    flows = [f for f in confirmed if f.get("flow")]
    if flows:
        lines += ["## Taint Flows", ""]
        for f in flows:
            flow = f["flow"]
            src = flow["source"]
            sink = flow["sink"]
            chain = " → ".join(_esc(p) for p in flow.get("candidate_files", []))
            lines.append(
                f"- **{_esc(f.get('vuln_class', ''))}** "
                f"`{_esc(src.get('kind', ''))}` "
                f"{_esc(src.get('file', ''))}:{_esc(src.get('line', ''))} "
                f"→ … → {_esc(sink.get('file', ''))}:{_esc(sink.get('line', ''))}  \n"
                f"  path: {chain}"
            )
        lines.append("")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd talon-sast && python -m pytest tests/test_summary.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/sinks/summary.py talon-sast/tests/test_summary.py
git commit -m "feat(talon-sast): summary renders taint-flow chains"
```

---

### Task 12: Flow chain in PR comments + work items

**Files:**
- Modify: `talon-sast/engine/sinks/pr_comments.py:60-96` (`_build_thread_body`)
- Modify: `talon-sast/engine/sinks/ado_workitems.py:99-122` (`_create_bug` repro text)
- Test: `talon-sast/tests/test_pr_comments.py`, `talon-sast/tests/test_ado_workitems.py`

**Interfaces:**
- Consumes: a finding that may carry `"flow"`.
- Produces: when present, the PR thread content and the work-item ReproSteps both include the `source → … → sink` chain. Behavior for findings without a flow is unchanged. The PR thread anchor stays on the **sink** (the existing `file`/`line` of the finding).

- [ ] **Step 1: Write the failing test**

```python
# append to talon-sast/tests/test_pr_comments.py
from engine.sinks.pr_comments import _build_thread_body


def test_pr_thread_includes_flow_chain():
    finding = {
        "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
        "severity": "high", "evidence": "e", "snippet": "execute(q)", "fingerprint": "fp",
        "flow": {
            "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
            "sink": {"file": "db.py", "line": 9},
            "candidate_files": ["handler.py", "db.py"],
            "path_len": 1,
        },
    }
    body = _build_thread_body(finding)
    content = body["comments"][0]["content"]
    assert "Taint flow" in content
    assert "handler.py:2" in content
    # still anchored to the sink line
    assert body["threadContext"]["rightFileStart"]["line"] == 9
```

```python
# append to talon-sast/tests/test_ado_workitems.py
from engine.sinks.ado_workitems import _create_bug


class _Resp:
    ok = True
    def json(self):
        return {"id": 5}


class _Http:
    def __init__(self):
        self.bodies = []
    def post(self, url, headers=None, json=None):
        self.bodies.append(json)
        return _Resp()


def test_workitem_repro_includes_flow_chain():
    finding = {
        "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
        "snippet": "execute(q)", "evidence": "e", "fingerprint": "fp",
        "flow": {
            "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
            "sink": {"file": "db.py", "line": 9},
            "candidate_files": ["handler.py", "db.py"],
            "path_len": 1,
        },
    }
    http = _Http()
    wid = _create_bug(finding, org_url="o", project="p", token="t", http=http)
    assert wid == 5
    repro = next(b for b in http.bodies[-1] if b["path"].endswith("ReproSteps"))["value"]
    assert "handler.py:2" in repro
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd talon-sast && python -m pytest tests/test_pr_comments.py::test_pr_thread_includes_flow_chain tests/test_ado_workitems.py::test_workitem_repro_includes_flow_chain -v`
Expected: FAIL (`'Taint flow' not in content`; `'handler.py:2' not in repro`)

- [ ] **Step 3: Write minimal implementation**

In `pr_comments.py`, inside `_build_thread_body`, after building `content` and before computing `file_path`, append a chain line when a flow is present:

```python
    flow = finding.get("flow")
    if flow:
        chain = " → ".join(flow.get("candidate_files", []))
        src = flow.get("source", {})
        sink = flow.get("sink", {})
        content += (
            f"\n\n**Taint flow:** `{src.get('kind', '')}` "
            f"{src.get('file', '')}:{src.get('line', '')} → … → "
            f"{sink.get('file', '')}:{sink.get('line', '')}  \n"
            f"path: {chain}"
        )
```

In `ado_workitems.py`, inside `_create_bug`, after building `repro` and before `tags = ...`:

```python
    flow = finding.get("flow")
    if flow:
        chain = " &rarr; ".join(flow.get("candidate_files", []))
        src = flow.get("source", {})
        sink = flow.get("sink", {})
        repro += (
            f"<b>Taint flow:</b> {src.get('kind', '')} "
            f"{src.get('file', '')}:{src.get('line', '')} &rarr; ... &rarr; "
            f"{sink.get('file', '')}:{sink.get('line', '')}<br>"
            f"<b>Path:</b> {chain}<br>"
        )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd talon-sast && python -m pytest tests/test_pr_comments.py tests/test_ado_workitems.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add talon-sast/engine/sinks/pr_comments.py talon-sast/engine/sinks/ado_workitems.py talon-sast/tests/test_pr_comments.py talon-sast/tests/test_ado_workitems.py
git commit -m "feat(talon-sast): include taint-flow chain in PR comments + work items"
```

---

### Task 13: Full suite + docs

**Files:**
- Modify: `talon-sast/.talon-sast.example.yml` (document new keys)
- Test: full suite

**Interfaces:** none new.

- [ ] **Step 1: Document the new config keys**

Add to `talon-sast/.talon-sast.example.yml`:

```yaml
# Taint-flow analysis (multi-file source -> sink). Defaults shown.
enable_flows: true   # set false to restore single-file-only scanning
max_flows: 20        # cap on candidate flows hunted per run
flow_depth: 3        # max reference-graph hops between source and sink
```

- [ ] **Step 2: Run the entire test suite**

Run: `cd talon-sast && python -m pytest -q`
Expected: PASS (all prior tests + the new taint-flow tests, ~130+ tests green)

- [ ] **Step 3: Commit**

```bash
git add talon-sast/.talon-sast.example.yml
git commit -m "docs(talon-sast): document taint-flow config keys"
```

---

## Self-Review

**Spec coverage:**
- Hybrid pair+prove → Tasks 1–4 (enumerate sources, graph, reachability, pairing) + Task 8/9 (agents prove). ✅
- Reference-graph reachability + rank/cap → Task 2/3 (graph+BFS), Task 9 (`_rank_flows`, `max_flows` cap with drop log). ✅
- Language-agnostic text heuristic → Task 2 (`_exported_tokens` basename+symbols). ✅
- Sources pair with all sink classes; `vuln_class` from sink → Task 4. ✅
- `FlowUnit` data model → Tasks 4/9. ✅
- Flow fingerprint excludes path/lines → Task 5; State honors it → Task 6. ✅
- Config `max_flows`/`flow_depth`/`enable_flows` (default on) → Task 7. ✅
- Two tracks merge; legacy path unchanged → Task 9 (split + merge). ✅
- SARIF codeFlows → Task 10; summary chain → Task 11; PR/work-item chain → Task 12. ✅
- Degrade-never-crash: graph build reads guarded (Task 9), agent errors → not-vulnerable (Task 8), `max_flows` drop logged (Task 9). ✅
- Mock fixtures for offline determinism → Task 8; two-file integration fixture → Task 9. ✅
- Diff-mode note: `enumerate_sources` intentionally skips the `changed_files` filter (Task 1 docstring) so a source in an unchanged file still feeds a changed sink; sinks keep their existing filter via `_enumerate`. ✅

**Placeholder scan:** No TBD/TODO; every code step shows complete code. ✅

**Type consistency:** `FlowUnit` keys (`vuln_class/source/sink/candidate_files/path_len`), `source` sub-keys (`file/line/snippet/kind`), and `sink` sub-keys (`file/line/snippet`, `rule` added at assemble) are consistent across Tasks 4, 8, 9, 10, 11, 12. `_flow_key` tuple `(source_basename, sink_basename, vuln_class)` matches the mock fixtures in Tasks 8 and 9. `flow_fingerprint(flow, rule)` signature consistent between Task 5 and its caller in Task 9. ✅
