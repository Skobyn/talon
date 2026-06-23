"""Tests for cbh-sast engine.agent (offline — no real claude call)."""
from engine.agent import ALLOWED_TOOLS, extract_json


def test_extract_prefers_last_fenced():
    assert extract_json('x {"a":1} ```json\n{"b":2}\n```') == {"b": 2}


def test_extract_none():
    assert extract_json("nothing") is None


def test_no_bash_tool_exposed():
    # Regression guard: Bash(rg:*) / Bash(jq:*) are RCE escapes under
    # bypassPermissions. No Bash tool of any kind may ever be exposed.
    assert "Bash" not in ALLOWED_TOOLS
    assert ALLOWED_TOOLS == "Read Grep Glob"
