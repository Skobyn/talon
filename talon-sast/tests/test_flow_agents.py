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
