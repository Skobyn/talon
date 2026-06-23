"""flowgraph.py — language-agnostic file reference graph + reachability.

The graph is NOT a real import graph; edges come from a text heuristic so any
language works without a per-language parser.  Noisier edges over-generate
candidate flows, which the agent-refute step and the max_flows cap absorb.
"""
from __future__ import annotations

import os
import re
from collections import deque

_WORD = re.compile(r"[A-Za-z_]\w*")
_DEF = re.compile(r"\b(?:def|function|class|func)\s+([A-Za-z_]\w*)")


def _exported_tokens(path: str, content: str) -> set[str]:
    """Module name (basename without extension) plus defined symbol names."""
    module = os.path.splitext(os.path.basename(path))[0]
    tokens = {module}
    tokens.update(_DEF.findall(content))
    return tokens


def build_reference_graph(files: dict[str, str]) -> dict[str, set[str]]:
    """Return a directed adjacency map over *files* (path -> text)."""
    tokens_of = {p: _exported_tokens(p, c) for p, c in files.items()}
    graph: dict[str, set[str]] = {p: set() for p in files}
    for a, a_text in files.items():
        a_words = set(_WORD.findall(a_text))
        for b in files:
            if a == b:
                continue
            if tokens_of[b] & a_words:
                graph[a].add(b)
    return graph


def reachable(
    graph: dict[str, set[str]],
    src: str,
    dst: str,
    max_depth: int,
) -> list[str] | None:
    """Return the node path src..dst (inclusive) within max_depth edges, or None."""
    if src == dst:
        return [src]
    visited = {src}
    queue: deque[list[str]] = deque([[src]])
    while queue:
        path = queue.popleft()
        if len(path) - 1 >= max_depth:
            continue
        for nb in graph.get(path[-1], ()):
            if nb in visited:
                continue
            new_path = path + [nb]
            if nb == dst:
                return new_path
            visited.add(nb)
            queue.append(new_path)
    return None
