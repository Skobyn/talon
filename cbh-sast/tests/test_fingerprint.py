from engine.fingerprint import fingerprint


def test_stable_across_line_shift():
    a = {"file": "x.py", "vuln_class": "rce", "rule": "eval", "snippet": "eval( x )", "line": 3}
    b = {**a, "line": 9, "snippet": "eval(x)"}
    assert fingerprint(a) == fingerprint(b)


def test_missing_rule_key_does_not_raise():
    # A Task 4 WorkUnit has no "rule" key; fingerprint must still work.
    f = {"file": "x.py", "vuln_class": "rce", "snippet": "eval(x)"}
    result = fingerprint(f)
    assert isinstance(result, str)
    assert result
