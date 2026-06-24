#!/usr/bin/env python3
"""
agent.py — the talon-sast LLM dispatch.

Read-only dispatch: agents get filesystem read + native grep/glob only.
No Bash, no network, no MCP, no Burp. Security-critical: hunt/validate
agents must be unable to exfiltrate data, run shells, or touch the network.
"""
import json
import re
import subprocess
import time

# Read-only allowed tools: filesystem reads + native Grep/Glob ONLY. NO Bash.
# Bash(rg:*) is an RCE escape under bypassPermissions (rg --pre <cmd> runs an
# arbitrary command) and Bash(jq:*) is likewise an unconstrained shell. Native
# Grep is ripgrep without the --pre escape; Glob covers file discovery;
# deterministic rg enumeration runs in Python (code_surface); the agent's JSON
# verdict is parsed in Python, so it never needs jq or a shell.
# NO mcp__*, NO Bash(curl:*)/network tools, NO Bash of any kind.
ALLOWED_TOOLS = "Read Grep Glob"


def _build_cmd(task, *, model, max_turns=40):
    """Return the claude -p command list (extracted for testability)."""
    return [
        "claude", "-p", task,
        "--strict-mcp-config",          # no MCP config file → no MCP tools load
        "--permission-mode", "bypassPermissions",
        "--allowedTools", ALLOWED_TOOLS,
        "--max-turns", str(max_turns),
        "--model", model,
        "--output-format", "json",
        "--disable-slash-commands",
    ]


def run_agent(task, *, model, max_turns=40, timeout=600):
    """
    Dispatch a read-only agent via `claude -p`.

    Parameters
    ----------
    task : str
        The prompt/task description for the agent.
    model : str
        Claude model identifier (required; caller chooses per-run).
    max_turns : int
        Maximum conversation turns (default 40).
    timeout : int
        Subprocess timeout in seconds (default 600).

    Returns
    -------
    dict with keys: result, error, duration_s, and optionally cost_usd, num_turns.
    """
    cmd = _build_cmd(task, model=model, max_turns=max_turns)
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"result": "", "error": "timeout", "duration_s": round(time.time() - t0, 1)}
    try:
        d = json.loads(p.stdout)
        res = d.get("result") or ""
        # usage-limit / API errors come back as a short result with no real work
        if "usage limit" in res.lower() or "session limit" in res.lower():
            return {"result": res, "error": "rate-limited", "duration_s": round(time.time() - t0, 1)}
        return {"result": res, "cost_usd": d.get("total_cost_usd"),
                "num_turns": d.get("num_turns"), "error": None,
                "duration_s": round(time.time() - t0, 1)}
    except Exception as e:
        return {"result": p.stdout[:300], "error": f"parse:{e}", "duration_s": round(time.time() - t0, 1)}


def extract_json(text):
    """Pull the last valid JSON array/object out of an agent reply."""
    if not text:
        return None
    blocks = re.findall(r"```json\s*(.*?)```", text, re.S)
    blocks += re.findall(r"```\s*(\[.*?\]|\{.*?\})\s*```", text, re.S)
    for b in reversed(blocks):
        try:
            return json.loads(b.strip())
        except Exception:
            pass
    for b in reversed(re.findall(r"(\[.*\]|\{.*\})", text, re.S)):
        try:
            return json.loads(b)
        except Exception:
            pass
    return None


if __name__ == "__main__":
    # offline self-test of the JSON extractor (no agent call)
    assert extract_json('blah ```json\n[{"a":1}]\n``` end') == [{"a": 1}]
    assert extract_json('text {"x": "y"} more') == {"x": "y"}
    assert extract_json("no json here") is None
    assert extract_json('first {"a":1} then ```json\n{"b":2}\n```') == {"b": 2}  # prefers fenced/last
    print("agent.py extractor self-test: PASS")
