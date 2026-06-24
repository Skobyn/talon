from engine.state import State


def test_save_creates_parent_dirs(tmp_path):
    """State.save() must create missing parent directories.

    Regression guard for FIX 1: on a first pipeline run the baseline artifact
    directory does not exist yet; save() must mkdir -p it rather than raising
    FileNotFoundError (which the engine swallowed as a warning, silently
    never writing the baseline and causing PublishPipelineArtifact to fail).
    """
    # Nested path whose parents do NOT exist yet
    baseline = tmp_path / "deeply" / "nested" / "subdir" / "baseline.json"
    st = State(str(baseline))
    f = {"file": "x.py", "vuln_class": "rce", "rule": "eval", "snippet": "eval(x)"}
    st.add(f)
    st.save()  # must not raise FileNotFoundError

    assert baseline.exists(), "baseline file was never created"

    # Verify a fresh State can load it and deduplicates correctly
    st2 = State(str(baseline))
    st2.load()
    assert st2.is_new(f) is False, "finding should not be new after load"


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


def test_corrupted_baseline_does_not_crash(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text("{ broken")
    st = State(str(path))
    st.load()  # must not raise
    f = {"file": "x.py", "vuln_class": "rce", "rule": "eval", "snippet": "eval(x)"}
    assert st.is_new(f) is True


def test_state_uses_precomputed_fingerprint(tmp_path):
    st = State(str(tmp_path / "baseline.json"))
    st.load()
    # Two findings with identical file/vuln_class/rule/snippet (so fingerprint()
    # would collide) but DIFFERENT precomputed "fingerprint" values must be
    # treated as two distinct findings.
    a = {"file": "x.py", "vuln_class": "sqli", "rule": "r", "snippet": "s", "fingerprint": "AAA"}
    b = {"file": "x.py", "vuln_class": "sqli", "rule": "r", "snippet": "s", "fingerprint": "BBB"}
    assert st.is_new(a) is True
    st.add(a)
    assert st.is_new(a) is False
    assert st.is_new(b) is True   # distinct precomputed fingerprint
