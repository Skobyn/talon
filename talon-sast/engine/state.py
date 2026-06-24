"""
state.py — baseline dedup state for talon-sast.

Persists known finding fingerprints to a JSON file so re-runs only
surface new findings.  Baseline format: {"fingerprints": [...]}
"""

import json
import logging
import pathlib

from engine.fingerprint import fingerprint

log = logging.getLogger(__name__)


class State:
    """Track which findings have already been seen.

    Parameters
    ----------
    baseline_path:
        Path to the JSON baseline file.  May not exist yet (first run).
    """

    def __init__(self, baseline_path: str) -> None:
        self._path = baseline_path
        self._seen: set[str] = set()

    def load(self) -> None:
        """Read baseline from disk into the known set.

        Resilient by design:
        - Missing file → empty set (first-run friendly).
        - Corrupted / half-written JSON → log a warning and fall back to an
          empty set rather than crashing the run.
        """
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return
        except (json.JSONDecodeError, ValueError):
            log.warning("Corrupted baseline at %s; ignoring it.", self._path)
            self._seen = set()
            return
        self._seen = set(data.get("fingerprints", []))

    def _fp(self, finding: dict) -> str:
        """Prefer a precomputed 'fingerprint' (flow findings); else compute it."""
        return finding.get("fingerprint") or fingerprint(finding)

    def is_new(self, finding: dict) -> bool:
        """Return True iff this finding's fingerprint is not yet known."""
        return self._fp(finding) not in self._seen

    def add(self, finding: dict) -> None:
        """Record a finding's fingerprint as known."""
        self._seen.add(self._fp(finding))

    def save(self) -> None:
        """Persist known fingerprints to the baseline file.

        Creates parent directories if they do not exist, so the first-run
        baseline path (e.g. a freshly-downloaded pipeline artifact directory)
        never raises FileNotFoundError.
        """
        pathlib.Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "w", encoding="utf-8") as fh:
            json.dump({"fingerprints": sorted(self._seen)}, fh, indent=2)
