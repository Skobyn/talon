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
