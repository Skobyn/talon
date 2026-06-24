from engine import flowgraph as fg


def test_build_reference_graph_edges_on_module_and_symbol():
    files = {
        "/r/handler.py": "import helper\nx = helper.sanitize(request.args['q'])\n",
        "/r/helper.py": "def sanitize(v):\n    return v\n",
        "/r/unrelated.py": "y = 1\n",
    }
    graph = fg.build_reference_graph(files)
    # handler references both the module name 'helper' and the symbol 'sanitize'
    assert "/r/helper.py" in graph["/r/handler.py"]
    # no spurious edge to a file it never names
    assert "/r/unrelated.py" not in graph["/r/handler.py"]
    # no self edges
    assert "/r/handler.py" not in graph["/r/handler.py"]


def test_reachable_respects_depth_and_returns_path():
    graph = {"a": {"b"}, "b": {"c"}, "c": set()}
    assert fg.reachable(graph, "a", "a", 3) == ["a"]
    assert fg.reachable(graph, "a", "c", 3) == ["a", "b", "c"]
    # c is 2 edges from a; depth 1 must not reach it
    assert fg.reachable(graph, "a", "c", 1) is None
    # unknown node
    assert fg.reachable(graph, "a", "z", 3) is None


def test_pair_sources_sinks_builds_flowunits():
    sources = [{"kind": "http-param", "file": "/r/handler.py", "line": 3, "snippet": "request.args"}]
    sinks = [
        {"vuln_class": "sqli", "file": "/r/db.py", "line": 9, "snippet": "execute(q)"},
        {"vuln_class": "rce", "file": "/r/island.py", "line": 1, "snippet": "eval(x)"},
    ]
    graph = {"/r/handler.py": {"/r/db.py"}, "/r/db.py": set(), "/r/island.py": set()}

    flows = fg.pair_sources_sinks(sources, sinks, graph, max_depth=3)

    assert len(flows) == 1  # island.py is unreachable -> no flow
    f = flows[0]
    assert f["vuln_class"] == "sqli"
    assert f["source"]["kind"] == "http-param"
    assert f["sink"]["file"] == "/r/db.py"
    assert f["candidate_files"] == ["/r/handler.py", "/r/db.py"]
    assert f["path_len"] == 1
    assert "rule" not in f["sink"]
