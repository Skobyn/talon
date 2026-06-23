from engine.fingerprint import fingerprint


def test_stable_across_line_shift():
    a = {"file": "x.py", "vuln_class": "rce", "rule": "eval", "snippet": "eval( x )", "line": 3}
    b = {**a, "line": 9, "snippet": "eval(x)"}
    assert fingerprint(a) == fingerprint(b)
