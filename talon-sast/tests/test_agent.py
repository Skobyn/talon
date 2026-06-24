"""Tests for talon-sast engine.agent (offline — no real claude call)."""
from engine.agent import ALLOWED_TOOLS, extract_json, _build_cmd


def test_extract_prefers_last_fenced():
    assert extract_json('x {"a":1} ```json\n{"b":2}\n```') == {"b": 2}


def test_extract_none():
    assert extract_json("nothing") is None


def test_no_bash_tool_exposed():
    # Regression guard: Bash(rg:*) / Bash(jq:*) are RCE escapes under
    # bypassPermissions. No Bash tool of any kind may ever be exposed.
    assert "Bash" not in ALLOWED_TOOLS
    assert ALLOWED_TOOLS == "Read Grep Glob"


# ---------------------------------------------------------------------------
# FIX 4 — _build_cmd security-boundary regression guard
# ---------------------------------------------------------------------------

def test_build_cmd_security_boundary():
    """Assert the exact shape of the claude -p command that forms the security boundary.

    Checks that _build_cmd:
    - Contains --strict-mcp-config  (no MCP config file → no MCP tools load)
    - Does NOT contain --mcp-config  (would allow loading an arbitrary MCP config)
    - Contains --allowedTools followed immediately by exactly "Read Grep Glob"
    - Contains --permission-mode bypassPermissions
    - Contains no element with "Bash", "curl", or "mcp__" substring
      (any of these would break the read-only / no-network security guarantee)
    """
    cmd = _build_cmd("test task", model="claude-sonnet-4-6")

    # Must be a non-empty list of strings
    assert isinstance(cmd, list) and all(isinstance(t, str) for t in cmd)

    # --strict-mcp-config present
    assert "--strict-mcp-config" in cmd, "--strict-mcp-config must be in command"

    # --mcp-config must NOT appear (would override strict isolation)
    assert "--mcp-config" not in cmd, "--mcp-config must NOT be in command"

    # --allowedTools immediately followed by the exact allowed-tools string
    try:
        at_idx = cmd.index("--allowedTools")
    except ValueError:
        raise AssertionError("--allowedTools not found in command")
    assert cmd[at_idx + 1] == "Read Grep Glob", (
        f"Expected 'Read Grep Glob' after --allowedTools, got {cmd[at_idx + 1]!r}"
    )

    # --permission-mode bypassPermissions
    try:
        pm_idx = cmd.index("--permission-mode")
    except ValueError:
        raise AssertionError("--permission-mode not found in command")
    assert cmd[pm_idx + 1] == "bypassPermissions", (
        f"Expected 'bypassPermissions', got {cmd[pm_idx + 1]!r}"
    )

    # No element must contain Bash, curl, or mcp__ (capability escape vectors)
    forbidden = ("Bash", "curl", "mcp__")
    for token in cmd:
        for fb in forbidden:
            assert fb not in token, (
                f"Forbidden token {fb!r} found in command element {token!r}"
            )
