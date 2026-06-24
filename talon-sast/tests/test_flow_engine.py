"""End-to-end flow-engine test (Task 9).

Tests the full taint-flow pipeline: enumerate sources/sinks → pair into flows
→ rank → hunt → validate → assemble into findings → gate.
"""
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
