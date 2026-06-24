"""Pytest session setup for talon-sast.

Ensures the test session has a usable ripgrep available via the production
``RG_BINARY`` env-var contract that ``engine.code_surface`` honors.

Resolution for the *test session only* (never affects shipping source):
  - If a real ``rg`` is already on PATH (Docker/CI), do nothing — code_surface
    resolves it via ``shutil.which("rg")``.
  - Else, if a ``claude`` binary is available, write a throwaway wrapper script
    that execs it as ``rg`` (the Claude binary embeds ripgrep, exposed through
    ``ARGV0=rg``), and point ``RG_BINARY`` at the wrapper.
  - Else, leave ``RG_BINARY`` unset — rg-dependent tests will see the graceful
    "rg unavailable -> []" path.

No dev-machine-specific absolute path lives in the shipping engine module; the
only environment-specific knowledge is confined to this test fixture.
"""
from __future__ import annotations

import os
import shutil
import tempfile


def _ensure_rg_for_tests() -> None:
    if os.environ.get("RG_BINARY"):
        return  # caller already provided one
    if shutil.which("rg"):
        return  # real ripgrep on PATH (Docker/CI) — nothing to do

    claude = shutil.which("claude") or os.path.expanduser("~/.local/bin/claude")
    if not (os.path.isfile(claude) and os.access(claude, os.X_OK)):
        return  # no rg shim available; rg-dependent tests will skip/return []

    wrapper_dir = tempfile.mkdtemp(prefix="talon-rg-")
    wrapper = os.path.join(wrapper_dir, "rg")
    with open(wrapper, "w", encoding="utf-8") as fh:
        fh.write(f'#!/bin/sh\nexec -a rg "{claude}" "$@"\n')
    os.chmod(wrapper, 0o755)
    os.environ["RG_BINARY"] = wrapper


_ensure_rg_for_tests()
