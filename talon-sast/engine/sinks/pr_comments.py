"""pr_comments.py — Azure DevOps PR thread sink for talon-sast.

Public interface
----------------
    post_pr_threads(new_findings, *, org_url, project, repo_id, pr_id, token,
                    http=requests)

        For each finding POST a new PR thread to ADO, anchored to the finding's
        file path and line number via ``threadContext``.

        A network error or non-2xx response for one finding is logged as a
        warning and does NOT abort the rest of the batch.

Authentication
--------------
    Uses ``Authorization: Bearer {token}`` — pass ``$(System.AccessToken)``
    from an Azure Pipelines job.  The token is NEVER written to URLs or logs.

Dependency injection
--------------------
    ``http`` defaults to the ``requests`` module.  Tests pass a ``FakeHttp``
    double; production code uses ``requests`` unchanged.
"""
from __future__ import annotations

import logging
from typing import Any

import requests as _requests

logger = logging.getLogger(__name__)

_API_VERSION = "api-version=7.1"


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _headers(token: str) -> dict[str, str]:
    """Return JSON request headers with Bearer auth.

    The token is placed only in the Authorization header — never in a URL
    or log message.
    """
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _threads_url(org_url: str, project: str, repo_id: str, pr_id: int) -> str:
    return (
        f"{org_url}/{project}/_apis/git/repositories/{repo_id}"
        f"/pullRequests/{pr_id}/threads?{_API_VERSION}"
    )


def _build_thread_body(finding: dict[str, Any]) -> dict[str, Any]:
    """Build the ADO PR thread request body for a single finding."""
    file_ = finding.get("file", "")
    line = int(finding.get("line") or 1)
    vuln_class = finding.get("vuln_class", "")
    rule = finding.get("rule", "")
    severity = finding.get("severity", "unknown")
    evidence = finding.get("evidence", "")
    snippet = finding.get("snippet", "")
    fingerprint = finding.get("fingerprint", "")

    content = (
        f"**[talon-sast]** `{vuln_class}` — severity: **{severity}**\n\n"
        f"**Rule:** {rule}  \n"
        f"**Evidence:** {evidence}  \n"
        f"**Fingerprint:** `{fingerprint}`\n\n"
        f"```\n{snippet}\n```"
    )

    flow = finding.get("flow")
    if flow:
        chain = " → ".join(flow.get("candidate_files", []))
        src = flow.get("source", {})
        sink = flow.get("sink", {})
        content += (
            f"\n\n**Taint flow:** `{src.get('kind', '')}` "
            f"{src.get('file', '')}:{src.get('line', '')} → … → "
            f"{sink.get('file', '')}:{sink.get('line', '')}  \n"
            f"path: {chain}"
        )

    # filePath must start with /
    file_path = file_ if file_.startswith("/") else f"/{file_}"

    return {
        "comments": [
            {
                "parentCommentId": 0,
                "content": content,
                "commentType": 1,
            }
        ],
        "status": 1,
        "threadContext": {
            "filePath": file_path,
            "rightFileStart": {"line": line, "offset": 1},
            "rightFileEnd": {"line": line, "offset": 1},
        },
    }


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def post_pr_threads(
    new_findings: list[dict[str, Any]],
    *,
    org_url: str,
    project: str,
    repo_id: str,
    pr_id: int,
    token: str,
    http: Any = _requests,
) -> None:
    """Post a PR review thread for each finding.

    Parameters
    ----------
    new_findings:
        List of finding dicts with keys:
        file, line, vuln_class, rule, snippet, severity, evidence, fingerprint.
    org_url:
        ADO organisation root URL, e.g. ``https://dev.azure.com/my-org``.
    project:
        ADO project name.
    repo_id:
        ADO repository GUID or name.
    pr_id:
        Pull-request id (integer).
    token:
        Bearer token (``$(System.AccessToken)`` in Azure Pipelines).
        Never logged or placed in a URL.
    http:
        Injectable HTTP module.  Defaults to ``requests``; tests pass a
        ``FakeHttp`` double.
    """
    url = _threads_url(org_url, project, repo_id, pr_id)
    hdrs = _headers(token)

    for finding in new_findings:
        try:
            body = _build_thread_body(finding)
            resp = http.post(url, headers=hdrs, json=body)
            if not resp.ok:
                logger.warning(
                    "talon-sast: PR thread create returned HTTP %s for %s:%s",
                    resp.status_code,
                    finding.get("file"),
                    finding.get("line"),
                )
        except Exception as exc:
            logger.warning(
                "talon-sast: PR thread create failed for %s:%s: %s",
                finding.get("file"),
                finding.get("line"),
                exc,
            )
