"""ado_workitems.py — Azure DevOps work-item sink for talon-sast.

Public interface
----------------
    create_or_update_bugs(new_findings, *, org_url, project, token, http=requests)
        -> list[int]

        For each finding:
          1. WIQL-query ADO to check whether a work item tagged with the
             finding's fingerprint already exists.  If one does, collect its
             id and skip creation (dedup).
          2. Otherwise POST a new Bug work item via the JSON-Patch endpoint,
             setting System.Title, Microsoft.VSTS.TCM.ReproSteps, and
             System.Tags (talon-sast + fingerprint).

        Returns the list of work-item ids (created or found) for findings
        that succeeded.  A network error or non-2xx response for one finding
        is logged as a warning and does NOT abort the rest of the batch.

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
    """Return common JSON headers with Bearer auth.

    The token is placed only in the Authorization header — never in a URL
    or log message.
    """
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _wiql_url(org_url: str, project: str) -> str:
    return f"{org_url}/{project}/_apis/wit/wiql?{_API_VERSION}"


def _workitem_create_url(org_url: str, project: str) -> str:
    return f"{org_url}/{project}/_apis/wit/workitems/$Bug?{_API_VERSION}"


class WiqlQueryError(RuntimeError):
    """Raised when the WIQL dedup query fails (non-2xx response).

    A dedup-check failure must NOT be treated as a "clean miss"; the caller
    catches this and SKIPS creating a Bug for the finding, so a transient
    WIQL outage cannot pile up duplicate work items.
    """


def _find_existing(fingerprint: str, *, org_url: str, project: str,
                   token: str, http: Any) -> int | None:
    """Return an existing work-item id if one is tagged with *fingerprint*.

    Returns ``None`` ONLY on a clean miss (HTTP ok, empty ``workItems``).
    Raises :class:`WiqlQueryError` on a non-2xx response so the caller can
    distinguish "no duplicate exists" from "we could not check for duplicates"
    and avoid creating spurious duplicate Bugs.
    """
    url = _wiql_url(org_url, project)
    query = (
        f"SELECT [System.Id] FROM workitems "
        f"WHERE [System.Tags] CONTAINS '{fingerprint}'"
    )
    resp = http.post(url, headers=_headers(token), json={"query": query})
    if not resp.ok:
        raise WiqlQueryError(f"WIQL query returned HTTP {resp.status_code}")
    items = resp.json().get("workItems") or []
    if items:
        return items[0]["id"]
    return None


def _create_bug(finding: dict[str, Any], *, org_url: str, project: str,
                token: str, http: Any) -> int | None:
    """POST a new Bug work item; return its id, or None on failure."""
    file_ = finding.get("file", "")
    line = finding.get("line", "")
    vuln_class = finding.get("vuln_class", "")
    rule = finding.get("rule", "")
    snippet = finding.get("snippet", "")
    evidence = finding.get("evidence", "")
    fingerprint = finding.get("fingerprint", "")

    title = f"[talon-sast] {vuln_class} in {file_}:{line}"
    repro = (
        f"<b>Rule:</b> {rule}<br>"
        f"<b>Evidence:</b> {evidence}<br>"
        f"<b>Snippet:</b><pre>{snippet}</pre>"
    )

    flow = finding.get("flow")
    if flow:
        chain = " &rarr; ".join(flow.get("candidate_files", []))
        src = flow.get("source", {})
        sink = flow.get("sink", {})
        repro += (
            f"<b>Taint flow:</b> {src.get('kind', '')} "
            f"{src.get('file', '')}:{src.get('line', '')} &rarr; ... &rarr; "
            f"{sink.get('file', '')}:{sink.get('line', '')}<br>"
            f"<b>Path:</b> {chain}<br>"
        )

    tags = f"talon-sast; {fingerprint}"

    patch_body = [
        {"op": "add", "path": "/fields/System.Title", "value": title},
        {"op": "add", "path": "/fields/Microsoft.VSTS.TCM.ReproSteps", "value": repro},
        {"op": "add", "path": "/fields/System.Tags", "value": tags},
    ]

    headers = _headers(token)
    # Work-item create requires application/json-patch+json
    headers["Content-Type"] = "application/json-patch+json"

    url = _workitem_create_url(org_url, project)
    resp = http.post(url, headers=headers, json=patch_body)
    if not resp.ok:
        logger.warning(
            "talon-sast: work-item create returned HTTP %s for %s:%s",
            resp.status_code, file_, line,
        )
        return None
    return resp.json().get("id")


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def create_or_update_bugs(
    new_findings: list[dict[str, Any]],
    *,
    org_url: str,
    project: str,
    token: str,
    http: Any = _requests,
) -> list[int]:
    """Create or find ADO Bug work items for each finding.

    Parameters
    ----------
    new_findings:
        List of finding dicts with keys:
        file, line, vuln_class, rule, snippet, severity, evidence, fingerprint.
    org_url:
        ADO organisation root URL, e.g. ``https://dev.azure.com/my-org``.
    project:
        ADO project name.
    token:
        Bearer token (``$(System.AccessToken)`` in Azure Pipelines).
        Never logged or placed in a URL.
    http:
        Injectable HTTP module.  Defaults to ``requests``; tests pass a
        ``FakeHttp`` double.

    Returns
    -------
    list[int]
        Work-item ids for every finding that was successfully found or created.
    """
    ids: list[int] = []

    for finding in new_findings:
        fingerprint = finding.get("fingerprint", "")
        try:
            existing_id = _find_existing(
                fingerprint,
                org_url=org_url,
                project=project,
                token=token,
                http=http,
            )
        except Exception as exc:
            logger.warning("talon-sast: WIQL query failed for fingerprint=%s: %s", fingerprint, exc)
            continue

        if existing_id is not None:
            ids.append(existing_id)
            continue

        try:
            new_id = _create_bug(
                finding,
                org_url=org_url,
                project=project,
                token=token,
                http=http,
            )
        except Exception as exc:
            logger.warning(
                "talon-sast: work-item create failed for %s:%s: %s",
                finding.get("file"), finding.get("line"), exc,
            )
            continue

        if new_id is not None:
            ids.append(new_id)

    return ids
