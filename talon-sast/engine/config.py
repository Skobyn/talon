"""Per-repo config loader for talon-sast.

Reads .talon-sast.yml from repo_root (if present) using a hand-rolled
minimal YAML-subset parser — no yaml/PyYAML dependency.

Supported YAML subset:
  - top-level scalar:   key: value
  - one level of nesting under a key:
        parent_key:
          child_key: value
  - list items under a key:
        list_key:
          - item1
          - item2
  - booleans: true / false (case-insensitive)
  - bare scalars are strings
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------

@dataclass
class Config:
    paths_include: list[str] = field(default_factory=lambda: ["**"])
    paths_exclude: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    gate_severity: str = "high"
    sinks: dict[str, bool] = field(default_factory=dict)
    mode: str = "full"
    max_hunts: int = 20
    parallel: int = 3
    model: str = "claude-sonnet-4-6"
    max_flows: int = 20
    flow_depth: int = 3
    enable_flows: bool = True


# ---------------------------------------------------------------------------
# Minimal YAML-subset parser
# ---------------------------------------------------------------------------

def _parse_scalar(value: str):
    """Convert a raw string value to bool or keep as string."""
    stripped = value.strip()
    if stripped.lower() == "true":
        return True
    if stripped.lower() == "false":
        return False
    return stripped


def _parse_yaml_subset(text: str) -> dict:
    """Parse a minimal YAML subset into a plain dict.

    Handles:
      key: value          — top-level scalars
      parent_key:         — opens a nested block (next indented lines)
        child: value      — scalar child
        - item            — list item child
    """
    result: dict = {}
    lines = text.splitlines()

    i = 0
    while i < len(lines):
        line = lines[i]
        raw = line.rstrip()

        # Skip blank lines and comments
        if not raw or raw.lstrip().startswith("#"):
            i += 1
            continue

        indent = len(raw) - len(raw.lstrip())

        # Only process top-level lines (indent == 0)
        if indent != 0:
            i += 1
            continue

        if ":" in raw:
            key, _, rest = raw.partition(":")
            key = key.strip()
            rest = rest.strip()

            if rest:
                # Inline scalar: key: value
                result[key] = _parse_scalar(rest)
                i += 1
            else:
                # Block key — collect indented children
                children_scalars: dict = {}
                children_list: list = []
                i += 1

                while i < len(lines):
                    child_raw = lines[i].rstrip()
                    if not child_raw:
                        i += 1
                        continue
                    child_indent = len(child_raw) - len(child_raw.lstrip())
                    if child_indent == 0:
                        # Back to top level — stop collecting children
                        break
                    child_stripped = child_raw.strip()
                    if child_stripped.startswith("- "):
                        children_list.append(child_stripped[2:].strip())
                    elif ":" in child_stripped:
                        ck, _, cv = child_stripped.partition(":")
                        children_scalars[ck.strip()] = _parse_scalar(cv.strip())
                    i += 1

                if children_list and children_scalars:
                    raise ValueError(
                        f"Mixed-content block for key {key!r}: a block may not "
                        f"contain both list items and key/value scalars."
                    )
                if children_list:
                    result[key] = children_list
                elif children_scalars:
                    result[key] = children_scalars
                else:
                    result[key] = {}
        else:
            i += 1

    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def load_config(repo_root: str, *, is_pr: bool, env: dict) -> Config:
    """Load config from .talon-sast.yml in repo_root, falling back to defaults."""
    cfg_path = os.path.join(repo_root, ".talon-sast.yml")
    file_data: dict = {}
    if os.path.isfile(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as fh:
            file_data = _parse_yaml_subset(fh.read())

    # sinks: sarif and summary always True; workitems/pr_comments from file
    file_sinks = file_data.get("sinks", {})
    sinks: dict[str, bool] = {
        "sarif": True,
        "summary": True,
        "workitems": bool(file_sinks.get("workitems", False)),
        "pr_comments": bool(file_sinks.get("pr_comments", False)),
    }

    # mode
    mode = "diff" if is_pr or env.get("TALON_SCHEDULED") == "1" else "full"

    # Coerce scalar values to single-element lists for list-typed fields so
    # downstream code never iterates the characters of a bare string.
    def _as_list(v):
        return v if isinstance(v, list) else [v]

    return Config(
        paths_include=_as_list(file_data.get("paths_include", ["**"])),
        paths_exclude=_as_list(file_data.get("paths_exclude", [])),
        languages=_as_list(file_data.get("languages", [])),
        gate_severity=str(file_data.get("gate_severity", "high")),
        sinks=sinks,
        mode=mode,
        max_hunts=int(file_data.get("max_hunts", 20)),
        parallel=int(file_data.get("parallel", 3)),
        model=str(file_data.get("model", "claude-sonnet-4-6")),
        max_flows=int(file_data.get("max_flows", 20)),
        flow_depth=int(file_data.get("flow_depth", 3)),
        enable_flows=bool(file_data.get("enable_flows", True)),
    )
