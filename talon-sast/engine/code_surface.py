"""Deterministic code-surface enumeration for talon-sast.

Drives ripgrep over a repository, maps matches to structured WorkUnits, and
provides helpers for language detection and diff-based file filtering.

WorkUnit schema:
    {
        "vuln_class": str,   # e.g. "rce", "sqli"
        "file":       str,   # path as reported by ripgrep
        "line":       int,   # 1-based line number
        "source":     str,   # vuln_class (alias kept for Task 7 compat)
        "snippet":    str,   # matched line text (stripped)
    }
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from engine.scope import PathScope

# ---------------------------------------------------------------------------
# ripgrep command resolution
#
# Production-safe resolution order (no dev-machine-specific absolute paths):
#   1. If env var RG_BINARY is set, use that explicit path.
#   2. Else if shutil.which("rg") finds ripgrep on PATH, use ["rg"].
#   3. Else rg is unavailable; _run_rg logs and returns [].
#
# The Docker image (Task 10) installs a real `rg` on PATH, so case 2 applies
# there.  Resolution is performed lazily at call time so that environment
# changes (e.g. RG_BINARY set by a test harness) take effect.
# ---------------------------------------------------------------------------

def _resolve_rg() -> list[str] | None:
    """Return the ripgrep command list, or None if rg is unavailable."""
    explicit = os.environ.get("RG_BINARY")
    if explicit:
        return [explicit]
    found = shutil.which("rg")
    if found:
        return ["rg"]
    return None


# ---------------------------------------------------------------------------
# Sink patterns
#
# Keys are vuln_class names; values are lists of ripgrep regex patterns.
# Patterns are designed to be precise (low false-positive) while covering
# the minimum classes required by the Task 4 brief.
# ---------------------------------------------------------------------------

SINK_PATTERNS: dict[str, list[str]] = {
    # Remote Code Execution
    "rce": [
        r"\beval\(",                          # word boundary: bare eval(, not ast.literal_eval(
        r"exec\(",
        r"child_process",
        r"os\.system\(",
        r"subprocess\.",
        r"Runtime\.getRuntime",
    ],
    # SQL Injection
    "sqli": [
        r'["\'].*SELECT.*\+',                 # string concat SQL
        r'["\'].*INSERT.*\+',
        r'["\'].*UPDATE.*\+',
        r'["\'].*DELETE.*\+',
        r"\.raw\(",                            # Django ORM .raw()
        r'execute\(f["\']',                   # f-string inside execute()
        r"execute\(\".*%s",                   # printf-style injection
    ],
    # Insecure Deserialization
    "deserialization": [
        r"pickle\.loads\(",
        r"BinaryFormatter",
        r"ObjectInputStream",
        r"yaml\.load\([^,)]*\)",              # yaml.load without SafeLoader
    ],
    # Server-Side Template Injection
    "ssti": [
        r"render_template_string\(",
        r"Environment\(.*loader",             # Jinja2 env with dynamic loader
        r"Template\(.*\+",                    # Template constructed with concat
    ],
    # Local File Inclusion / Path Traversal
    "lfi": [
        r"open\([^\"'][^)]*\)",               # open() with a variable argument
        r"\.\./",                             # path traversal sequences
        r"\.\.\\\\",
        r"path\.join\(.*request",            # joining with user-supplied path
    ],
    # Server-Side Request Forgery
    "ssrf": [
        r"requests\.get\([^\"'][^)]*\)",      # requests.get with a variable
        r"requests\.post\([^\"'][^)]*\)",
        r"fetch\([^\"'][^)]*\)",              # JS fetch with a variable
        r"urllib\.request\.urlopen\([^\"']",
        r"http\.get\([^\"'][^)]*\)",
    ],
    # Cross-Site Scripting
    "xss": [
        r"dangerouslySetInnerHTML",
        r"innerHTML\s*=",
        r"render_template_string\(",
        r"document\.write\(",
        r"\.html\([^\"'][^)]*\)",             # jQuery .html() with variable
    ],
    # Secrets / Credential Leakage
    "secret": [
        r"AKIA[0-9A-Z]{16}",                 # AWS access key ID
        r"xox[baprs]-[0-9A-Za-z\-]{10,}",   # Slack tokens
        r"-----BEGIN .{0,20}PRIVATE KEY-----",
        r"//[^/]+:[^@/]+@",                  # connection string with credentials
        r"_authToken\s*=",                   # npm _authToken
    ],
}


# ---------------------------------------------------------------------------
# Source patterns — entry points for attacker-controlled (tainted) data.
# Keys are source "kinds"; values are ripgrep regex patterns.
# ---------------------------------------------------------------------------
SOURCE_PATTERNS: dict[str, list[str]] = {
    "http-param": [
        r"request\.(args|form|json|values|data|cookies)",
        r"req\.(query|body|params)",
        r"@RequestParam",
        r"@PathVariable",
        r"HttpServletRequest",
    ],
    "stdin": [r"\binput\(", r"sys\.argv", r"process\.argv"],
    "env": [r"os\.environ", r"process\.env", r"getenv\("],
    "file-read": [r"readFileSync\(", r"\.read\(\)"],
    "deserialize": [r"json\.loads\(", r"request\.get_json\("],
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _run_rg(pattern: str, root: str, log) -> list[dict]:
    """Run ripgrep with --json for *pattern* under *root*.

    Returns a list of parsed JSON objects of type "match".
    Returns [] gracefully if rg is absent or produces no output.
    """
    rg_cmd = _resolve_rg()
    if rg_cmd is None:
        log(f"[code_surface] rg unavailable — skipping pattern {pattern!r}")
        return []

    cmd = rg_cmd + [
        "--json",
        "--multiline",
        "-e", pattern,
        root,
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        log(f"[code_surface] rg not found — skipping pattern {pattern!r}")
        return []

    # rg exits 0 = matches found, 1 = no matches (not an error), >1 = real error.
    if result.returncode > 1:
        log(
            f"[code_surface] rg error (exit {result.returncode}) for "
            f"pattern {pattern!r}: {result.stderr.strip()}"
        )
        return []

    matches: list[dict] = []
    for raw_line in result.stdout.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if obj.get("type") == "match":
            matches.append(obj["data"])
    return matches


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def enumerate_surface(
    repo_root: str,
    scope: "PathScope",
    *,
    changed_files: list[str] | None = None,
    log=print,
) -> list[dict]:
    """Enumerate sink patterns across *repo_root* and return WorkUnits.

    Parameters
    ----------
    repo_root:
        Absolute path to the repository root.
    scope:
        PathScope instance used to filter paths.
    changed_files:
        If given, only files whose basename or relative path appears in this
        list are included (diff mode).
    log:
        Callable used for informational/warning output.

    Returns
    -------
    list of WorkUnit dicts (deduped on (vuln_class, file, line)).
    """
    seen: set[tuple[str, str, int]] = set()
    units: list[dict] = []

    # Build a set of changed file names for fast membership tests
    changed_set: set[str] | None = None
    if changed_files is not None:
        changed_set = set(changed_files)

    for vuln_class, patterns in SINK_PATTERNS.items():
        for pattern in patterns:
            matches = _run_rg(pattern, repo_root, log)
            for m in matches:
                file_path: str = m.get("path", {}).get("text", "")
                line_no: int = m.get("line_number", 0)
                snippet: str = m.get("lines", {}).get("text", "").rstrip("\n")

                # Compute relative path for scope checking
                try:
                    relpath = os.path.relpath(file_path, repo_root)
                except ValueError:
                    relpath = file_path

                # Scope filter
                if not scope.in_scope(relpath):
                    continue

                # changed_files filter: match against basename or relpath
                if changed_set is not None:
                    basename = os.path.basename(file_path)
                    if basename not in changed_set and relpath not in changed_set and file_path not in changed_set:
                        continue

                # Dedup
                key = (vuln_class, file_path, line_no)
                if key in seen:
                    continue
                seen.add(key)

                units.append({
                    "vuln_class": vuln_class,
                    "file": file_path,
                    "line": line_no,
                    "source": vuln_class,
                    "snippet": snippet.strip(),
                })

    return units


def enumerate_sources(
    repo_root: str,
    scope: "PathScope",
    *,
    log=print,
) -> list[dict]:
    """Enumerate taint SOURCE patterns across *repo_root*.

    Returns source units ``{"kind", "file", "line", "snippet"}``, deduped on
    ``(kind, file, line)``.  Unlike :func:`enumerate_surface` there is no
    ``changed_files`` filter: a tainted source may live in an unchanged file
    yet still feed a sink in a changed file.
    """
    seen: set[tuple[str, str, int]] = set()
    units: list[dict] = []

    for kind, patterns in SOURCE_PATTERNS.items():
        for pattern in patterns:
            for m in _run_rg(pattern, repo_root, log):
                file_path = m.get("path", {}).get("text", "")
                line_no = m.get("line_number", 0)
                snippet = m.get("lines", {}).get("text", "").rstrip("\n")

                try:
                    relpath = os.path.relpath(file_path, repo_root)
                except ValueError:
                    relpath = file_path
                if not scope.in_scope(relpath):
                    continue

                key = (kind, file_path, line_no)
                if key in seen:
                    continue
                seen.add(key)

                units.append({
                    "kind": kind,
                    "file": file_path,
                    "line": line_no,
                    "snippet": snippet.strip(),
                })

    return units


def detect_languages(repo_root: str) -> list[str]:
    """Detect programming languages present in *repo_root* by manifest/extension.

    Checks for well-known manifest files first, then walks the tree looking
    for source-file extensions.  Returns a deduplicated list of language names.
    """
    languages: set[str] = set()

    # Manifest-based detection (cheap, checked first)
    manifest_map: dict[str, str] = {
        "package.json": "javascript",
        "package-lock.json": "javascript",
        "yarn.lock": "javascript",
        "pnpm-lock.yaml": "javascript",
        "tsconfig.json": "typescript",
        "requirements.txt": "python",
        "setup.py": "python",
        "setup.cfg": "python",
        "pyproject.toml": "python",
        "Pipfile": "python",
        "go.mod": "go",
        "go.sum": "go",
        "pom.xml": "java",
        "build.gradle": "java",
        "build.gradle.kts": "java",
        "Gemfile": "ruby",
        "Gemfile.lock": "ruby",
        "Cargo.toml": "rust",
        "Cargo.lock": "rust",
        "composer.json": "php",
        "CMakeLists.txt": "c",
        "Makefile": "c",
    }

    for fname, lang in manifest_map.items():
        if os.path.isfile(os.path.join(repo_root, fname)):
            languages.add(lang)

    # Extension-based detection (walk tree, stop at reasonable depth)
    ext_map: dict[str, str] = {
        ".py": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".jsx": "javascript",
        ".java": "java",
        ".kt": "kotlin",
        ".kts": "kotlin",
        ".go": "go",
        ".rb": "ruby",
        ".rs": "rust",
        ".php": "php",
        ".cs": "csharp",
        ".csproj": "csharp",
        ".sln": "csharp",
        ".c": "c",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".h": "c",
        ".hpp": "cpp",
        ".swift": "swift",
        ".m": "objectivec",
    }

    for dirpath, dirnames, filenames in os.walk(repo_root):
        # Prune common non-source directories
        dirnames[:] = [
            d for d in dirnames
            if d not in {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv"}
        ]
        for fname in filenames:
            ext = os.path.splitext(fname)[1].lower()
            if ext in ext_map:
                languages.add(ext_map[ext])

    return sorted(languages)


def changed_files_for_diff(repo_root: str, base_ref: str) -> list[str]:
    """Return files changed between *base_ref* and HEAD using git.

    Runs ``git -C <repo_root> diff --name-only <base_ref>...HEAD``.

    Returns a (possibly empty) list of relative file paths.
    """
    try:
        result = subprocess.run(
            ["git", "-C", repo_root, "diff", "--name-only", f"{base_ref}...HEAD"],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return []

    if result.returncode != 0:
        return []

    return [line.strip() for line in result.stdout.splitlines() if line.strip()]
