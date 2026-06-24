"""Path-based scope filter using fnmatch glob patterns."""
from __future__ import annotations

import fnmatch


class PathScope:
    """Filter repository paths by include/exclude glob patterns.

    A path is in-scope when it matches at least one include pattern
    AND matches none of the exclude patterns.  The default include is
    ``["**"]`` which accepts every path.

    Glob matching uses :func:`fnmatch.fnmatch`.  Because fnmatch does
    not treat ``/`` specially, ``*`` already crosses directory
    separators.  For robustness, each pattern is also tested with
    ``**`` collapsed to ``*`` so patterns like ``vendor/**`` work
    identically to ``vendor/*``.
    """

    def __init__(
        self,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
    ) -> None:
        self._include: list[str] = include if include is not None else ["**"]
        self._exclude: list[str] = exclude if exclude is not None else []

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _matches(relpath: str, pattern: str) -> bool:
        """Return True if *relpath* matches *pattern* under fnmatch rules.

        Tests the pattern as-is AND with ``**`` replaced by ``*`` so
        that patterns such as ``vendor/**`` work the same as
        ``vendor/*``.
        """
        return fnmatch.fnmatch(relpath, pattern) or fnmatch.fnmatch(
            relpath, pattern.replace("**", "*")
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def in_scope(self, relpath: str) -> bool:
        """Return True when *relpath* is included and not excluded."""
        included = any(self._matches(relpath, p) for p in self._include)
        if not included:
            return False
        excluded = any(self._matches(relpath, p) for p in self._exclude)
        return not excluded
