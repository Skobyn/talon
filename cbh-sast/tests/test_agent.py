"""Tests for cbh-sast engine.agent (offline — no real claude call)."""
from engine.agent import extract_json


def test_extract_prefers_last_fenced():
    assert extract_json('x {"a":1} ```json\n{"b":2}\n```') == {"b": 2}


def test_extract_none():
    assert extract_json("nothing") is None
