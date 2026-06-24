# talon-sast/tests/test_sources.py
import engine.code_surface as cs
from engine.scope import PathScope


def _match(path, line, text):
    return {"path": {"text": path}, "line_number": line, "lines": {"text": text}}


def test_enumerate_sources_tags_kind_and_dedupes(monkeypatch):
    # Fake rg: the http-param patterns "find" the same request.args line in
    # handler.py.  Gate on the http-param alternation groups rather than the
    # bare word "request" so the `deserialize` pattern `request\.get_json\(`
    # is NOT wrongly matched (it contains "request" but no alternation group).
    def fake_run_rg(pattern, root, log):
        if "args|form|json" in pattern or "query|body|params" in pattern:
            return [_match("/repo/handler.py", 12, "name = request.args.get('q')\n")]
        return []

    monkeypatch.setattr(cs, "_run_rg", fake_run_rg)
    scope = PathScope(["**"], [])
    sources = cs.enumerate_sources("/repo", scope, log=lambda *_: None)

    assert len(sources) == 1  # deduped across multiple http-param patterns
    s = sources[0]
    assert s["kind"] == "http-param"
    assert s["file"] == "/repo/handler.py"
    assert s["line"] == 12
    assert s["snippet"] == "name = request.args.get('q')"
