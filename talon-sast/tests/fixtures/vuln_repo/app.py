"""Deliberately vulnerable Python application -- fixture for talon-sast eval tests.

Each function demonstrates a realistic sink that SINK_PATTERNS in code_surface.py
is meant to catch.  THIS FILE IS TEST FIXTURE DATA -- never deploy this code.
"""

import os
import pickle
import sqlite3
import subprocess
import yaml


# -- RCE: os.system with user-supplied input ----------------------------------
def run_ping(host):
    """Vulnerability: RCE via os.system with unsanitized user input."""
    os.system("ping -c1 " + host)          # vuln_class=rce  (os.system sink)


# -- RCE: eval with user-supplied expression ----------------------------------
def calculate(expr):
    """Vulnerability: RCE via eval with unsanitized expression."""
    return eval(expr)                       # vuln_class=rce  (eval sink)


# -- SQLi: string-concatenation SQL query -------------------------------------
def get_user(username):
    """Vulnerability: SQL injection via string concatenation."""
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return cur.fetchall()


# -- SQLi: f-string inside execute() -----------------------------------------
def delete_record(table, record_id):
    """Vulnerability: SQL injection via f-string in execute()."""
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"DELETE FROM {table} WHERE id = {record_id}")
    conn.commit()


# -- Deserialization: pickle.loads with untrusted data ------------------------
def load_session(raw_bytes):
    """Vulnerability: insecure deserialization via pickle.loads."""
    return pickle.loads(raw_bytes)          # vuln_class=deserialization


# -- Deserialization: yaml.load without SafeLoader ----------------------------
def parse_config(raw_yaml):
    """Vulnerability: insecure deserialization via yaml.load (no Loader arg)."""
    return yaml.load(raw_yaml)             # vuln_class=deserialization  (no SafeLoader)


# -- Secret: hardcoded AWS access key ID --------------------------------------
# Matches SINK_PATTERNS secret rule: AKIA[0-9A-Z]{16}
AWS_KEY = "AKIAIOSFODNN7EXAMPLE12AB"  # vuln_class=secret

# -- Secret: hardcoded database connection string with embedded credentials ---
# Matches SINK_PATTERNS secret rule: //[^/]+:[^@/]+@
DB_URL = "postgresql://admin:s3cr3tpassword@db.internal/appdb"  # vuln_class=secret


# -- XSS: render_template_string with user-supplied data ----------------------
def render_greeting(name):
    """Vulnerability: XSS via render_template_string with user input."""
    from flask import render_template_string
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)
    # vuln_class=xss  (render_template_string sink)


# -- SSRF: requests.get with a variable URL -----------------------------------
def proxy_request(url):
    """Vulnerability: SSRF via requests.get with user-supplied URL."""
    import requests
    return requests.get(url)               # vuln_class=ssrf


# -- LFI: open() with a variable (user-controlled) path ----------------------
def read_file(filepath):
    """Vulnerability: LFI via open() with unsanitized user path."""
    with open(filepath) as fh:             # vuln_class=lfi  (open with variable)
        return fh.read()
