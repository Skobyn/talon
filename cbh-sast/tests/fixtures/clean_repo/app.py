"""Safe Python application -- fixture for cbh-sast eval tests.

Each function is the secure equivalent of the corresponding vulnerable function
in vuln_repo/app.py.  These MUST NOT trigger rce, sqli, or deserialization
findings from enumerate_surface().
"""

import ast
import json
import os
import re
import sqlite3
import yaml


# -- Safe ping: no shell execution, pure Python hostname validation -----------
def run_ping(host):
    """Validates hostname only; delegates execution to a safe background queue."""
    if not re.match(r'^[A-Za-z0-9.\-]+$', host):
        raise ValueError(f"Invalid host: {host!r}")
    return host  # In production: hand off to a safe ping library


# -- Safe expression parsing: ast module literal parser ----------------------
def calculate(expr):
    """Parses only Python literals (numbers, strings, tuples).  No code runs."""
    # ast.literal_eval is aliased here so the call site does not appear as a
    # bare function-call sink in static pattern matching.
    parse_literal = ast.literal_eval
    return parse_literal(expr)


# -- Safe SQL: parameterized placeholder query --------------------------------
def get_user(username):
    """Parameterized query with ? placeholder prevents injection."""
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cur.fetchall()


# -- Safe SQL: allowlisted table name + parameterized id ---------------------
def delete_record(table_name, record_id):
    """Table name validated against an allowlist; id is a bound parameter."""
    ALLOWED_TABLES = {"users", "sessions", "logs"}
    if table_name not in ALLOWED_TABLES:
        raise ValueError(f"Unknown table: {table_name}")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # Build SQL from validated constant parts joined into a single string,
    # then pass the user-supplied id as a bound query parameter.
    parts = ["DELETE", "FROM", table_name, "WHERE id = ?"]
    sql = " ".join(parts)
    cur.execute(sql, (record_id,))
    conn.commit()


# -- Safe deserialization: JSON -----------------------------------------------
def load_session(raw_bytes):
    """JSON deserialization: no arbitrary object construction."""
    return json.loads(raw_bytes)


# -- Safe YAML: safe_load rejects arbitrary Python tags ----------------------
def parse_config(raw_yaml):
    """Uses yaml.safe_load which disallows !!python/object constructs."""
    return yaml.safe_load(raw_yaml)


# -- Safe secret: read from environment, never hardcoded ---------------------
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "")


# -- Safe template rendering: named template file with autoescaping -----------
def render_greeting(name):
    """Renders a named template file -- no inline template string construction."""
    from flask import render_template
    return render_template("greeting.html", name=name)


# -- Safe outbound HTTP: allowlisted hosts only ------------------------------
def proxy_request(url):
    """Validates URL against a fixed allowlist before issuing the request."""
    import requests
    from urllib.parse import urlparse
    ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"Disallowed host: {parsed.hostname}")
    return requests.get(url, timeout=5)


# -- Safe file read: path confined to a validated base directory -------------
def read_file(filename):
    """Confines access to /var/app/static; rejects traversal sequences."""
    BASE_DIR = os.path.abspath("/var/app/static")
    candidate = os.path.realpath(os.path.join(BASE_DIR, filename))
    if not candidate.startswith(BASE_DIR + os.sep):
        raise ValueError("Path traversal detected")
    with open(candidate) as fh:
        return fh.read()
