from engine.fingerprint import fingerprint, flow_fingerprint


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
