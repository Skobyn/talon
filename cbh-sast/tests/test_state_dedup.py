from engine.state import State


def test_new_then_seen(tmp_path):
    st = State(str(tmp_path / "baseline.json"))
    st.load()
    f = {"file": "x.py", "vuln_class": "rce", "rule": "eval", "snippet": "eval(x)"}
    assert st.is_new(f) is True
    st.add(f)
    st.save()
    st2 = State(str(tmp_path / "baseline.json"))
    st2.load()
    assert st2.is_new(f) is False
