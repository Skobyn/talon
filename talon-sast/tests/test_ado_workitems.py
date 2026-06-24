"""test_ado_workitems.py — TDD tests for engine/sinks/ado_workitems.py

Step 1: write failing tests.
Step 4: after implementation these must all pass.

FakeHttp records every call so we can assert URL, method, headers, and
JSON payload without ever touching a real ADO endpoint.
"""
from __future__ import annotations

import pytest

# ---------------------------------------------------------------------------
# Fixtures / shared constants
# ---------------------------------------------------------------------------

ORG_URL = "https://dev.azure.com/my-org"
PROJECT = "my-project"
TOKEN = "super-secret-token"

FINDING_NEW = {
    "file": "src/app.py",
    "line": 42,
    "vuln_class": "rce",
    "rule": "rce/eval",
    # NOTE: "eval(user_input)" is a string literal representing the *source code*
    # that this SAST tool would flag — it is never executed. This is intentional
    # test fixture data that simulates a real finding's snippet field.
    "snippet": "eval(user_input)",
    "severity": "critical",
    "evidence": "eval() on user-controlled data allows arbitrary code execution",
    "fingerprint": "fp-abc123",
}

FINDING_EXISTING = {
    "file": "src/views.py",
    "line": 10,
    "vuln_class": "xss",
    "rule": "xss/reflected",
    "snippet": "return render(request, template)",
    "severity": "medium",
    "evidence": "user_input reflected without escaping",
    "fingerprint": "fp-def456",
}


# ---------------------------------------------------------------------------
# FakeHttp — a drop-in double for the `requests` module
# ---------------------------------------------------------------------------

class FakeResponse:
    """Mimics a requests.Response with .ok, .status_code, and .json()."""

    def __init__(self, payload: dict, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code
        self.ok = 200 <= status_code < 300

    def json(self):
        return self._payload

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeHttp:
    """Records each call as (method, url, kwargs) and returns canned responses."""

    def __init__(self):
        self.calls: list[dict] = []
        # Map (method, url_contains) -> FakeResponse to return; last match wins.
        self._responses: list[tuple[str, str, FakeResponse]] = []

    def _register(self, method: str, url_fragment: str, response: FakeResponse):
        self._responses.append((method, url_fragment, response))

    def _dispatch(self, method: str, url: str, **kwargs) -> FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        # Walk registrations in reverse so last-registered wins.
        for m, fragment, resp in reversed(self._responses):
            if m == method and fragment in url:
                return resp
        # Default: 200 with empty body
        return FakeResponse({})

    def post(self, url, **kwargs):
        return self._dispatch("POST", url, **kwargs)

    def get(self, url, **kwargs):
        return self._dispatch("GET", url, **kwargs)


# ---------------------------------------------------------------------------
# Helper — build FakeHttp for "WIQL returns empty, create succeeds" scenario
# ---------------------------------------------------------------------------

def _http_no_existing_workitem(new_id: int = 777) -> FakeHttp:
    """WIQL says no existing items; create returns new_id."""
    http = FakeHttp()
    # WIQL query returns empty workItems list
    http._register("POST", "wiql", FakeResponse({"workItems": []}))
    # Work-item create returns the new item id
    http._register("POST", "$Bug", FakeResponse({"id": new_id}))
    return http


def _http_existing_workitem(existing_id: int = 99) -> FakeHttp:
    """WIQL says there is already a work item with the fingerprint."""
    http = FakeHttp()
    http._register("POST", "wiql", FakeResponse({"workItems": [{"id": existing_id}]}))
    return http


# ---------------------------------------------------------------------------
# Import the module under test (will fail until implemented — that's fine)
# ---------------------------------------------------------------------------

from engine.sinks.ado_workitems import create_or_update_bugs  # noqa: E402


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestDedup:
    """(a) When WIQL returns an existing work item, NO create POST is made."""

    def test_existing_item_skips_create(self):
        http = _http_existing_workitem(existing_id=99)
        result = create_or_update_bugs(
            [FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        # The existing id should be returned
        assert result == [99]
        # Only ONE call: the WIQL query — no create call
        assert len(http.calls) == 1
        wiql_call = http.calls[0]
        assert "wiql" in wiql_call["url"]
        assert wiql_call["method"] == "POST"

    def test_existing_item_returns_existing_id(self):
        http = _http_existing_workitem(existing_id=42)
        result = create_or_update_bugs(
            [FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        assert 42 in result


class TestCreate:
    """(b) When WIQL returns empty, a create POST is made to the $Bug endpoint."""

    def test_create_posts_to_bug_endpoint(self):
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        # Should have made exactly 2 calls: WIQL + create
        assert len(http.calls) == 2
        create_call = http.calls[1]
        assert "$Bug" in create_call["url"]
        assert create_call["method"] == "POST"

    def test_create_returns_new_id(self):
        http = _http_no_existing_workitem(new_id=777)
        result = create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        assert result == [777]

    def test_create_body_contains_title(self):
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        create_call = http.calls[1]
        body = create_call.get("json", [])
        titles = [op["value"] for op in body if op.get("path") == "/fields/System.Title"]
        assert len(titles) == 1
        title = titles[0]
        assert "talon-sast" in title
        assert FINDING_NEW["vuln_class"] in title
        assert FINDING_NEW["file"] in title

    def test_create_body_contains_fingerprint_tag(self):
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        create_call = http.calls[1]
        body = create_call.get("json", [])
        tags = [op["value"] for op in body if op.get("path") == "/fields/System.Tags"]
        assert len(tags) == 1
        assert "talon-sast" in tags[0]
        assert FINDING_NEW["fingerprint"] in tags[0]

    def test_create_body_contains_repro_steps(self):
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        create_call = http.calls[1]
        body = create_call.get("json", [])
        repro = [
            op["value"]
            for op in body
            if op.get("path") == "/fields/Microsoft.VSTS.TCM.ReproSteps"
        ]
        assert len(repro) == 1

    def test_create_uses_json_patch_content_type(self):
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        create_call = http.calls[1]
        headers = create_call.get("headers", {})
        assert headers.get("Content-Type") == "application/json-patch+json"


class TestAuth:
    """(c) The Authorization header is Bearer {token}."""

    def test_wiql_uses_bearer_auth(self):
        http = _http_existing_workitem()
        create_or_update_bugs(
            [FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        wiql_call = http.calls[0]
        assert wiql_call["headers"]["Authorization"] == f"Bearer {TOKEN}"

    def test_create_uses_bearer_auth(self):
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        create_call = http.calls[1]
        assert create_call["headers"]["Authorization"] == f"Bearer {TOKEN}"

    def test_token_not_in_url(self):
        """Token must never appear in the URL (no accidental logging)."""
        http = _http_no_existing_workitem(new_id=777)
        create_or_update_bugs(
            [FINDING_NEW],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        for call in http.calls:
            assert TOKEN not in call["url"]


class TestResilience:
    """(d) An http error on one finding does NOT abort the rest."""

    def test_http_error_on_first_does_not_abort_second(self):
        """First finding's WIQL call raises; second should still be processed."""
        call_count = [0]

        class ErrorThenSuccessHttp:
            def __init__(self):
                self.calls: list[dict] = []

            def post(self, url, **kwargs):
                self.calls.append({"method": "POST", "url": url, **kwargs})
                call_count[0] += 1
                if call_count[0] == 1:
                    # First call (WIQL for finding 1) raises
                    raise ConnectionError("network failure")
                if "wiql" in url:
                    return FakeResponse({"workItems": []})
                return FakeResponse({"id": 555})

        http = ErrorThenSuccessHttp()
        result = create_or_update_bugs(
            [FINDING_NEW, FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        # Second finding (id=555) should be in the result
        assert 555 in result
        # First finding failed, should not be in result
        assert len(result) == 1

    def test_non_2xx_on_create_does_not_abort_next(self):
        """If create returns 500 for finding 1, finding 2 still goes through."""
        call_count = [0]

        class ErrorOnCreateHttp:
            def __init__(self):
                self.calls: list[dict] = []

            def post(self, url, **kwargs):
                self.calls.append({"method": "POST", "url": url, **kwargs})
                call_count[0] += 1
                if "wiql" in url and call_count[0] == 1:
                    return FakeResponse({"workItems": []})
                if "$Bug" in url and call_count[0] == 2:
                    # Create fails for finding 1
                    return FakeResponse({"error": "oops"}, status_code=500)
                if "wiql" in url:
                    return FakeResponse({"workItems": []})
                return FakeResponse({"id": 666})

        http = ErrorOnCreateHttp()
        result = create_or_update_bugs(
            [FINDING_NEW, FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        assert 666 in result

    def test_wiql_non_2xx_does_not_create_and_continues(self):
        """A non-2xx WIQL (dedup) response must NOT trigger a create POST.

        Regression guard: a transient WIQL failure must not be mistaken for a
        "clean miss", which would create a duplicate Bug it cannot dedup. The
        finding with the failing WIQL is skipped; the next finding proceeds.
        """
        call_count = [0]

        class WiqlFailsThenSucceedsHttp:
            def __init__(self):
                self.calls: list[dict] = []

            def post(self, url, **kwargs):
                self.calls.append({"method": "POST", "url": url, **kwargs})
                call_count[0] += 1
                if "wiql" in url and call_count[0] == 1:
                    # WIQL dedup check fails (500) for finding 1
                    return FakeResponse({"error": "server error"}, status_code=500)
                if "wiql" in url:
                    # WIQL clean miss for finding 2
                    return FakeResponse({"workItems": []})
                # Any $Bug create returns an id
                return FakeResponse({"id": 444})

        http = WiqlFailsThenSucceedsHttp()
        result = create_or_update_bugs(
            [FINDING_NEW, FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        # No $Bug create POST may exist for the finding whose WIQL failed.
        # Finding 1 (FINDING_NEW) WIQL failed -> skipped, so its Title must
        # never appear in any create body. Finding 2 created id 444.
        create_calls = [c for c in http.calls if "$Bug" in c["url"]]
        # Exactly one create — for the second finding only
        assert len(create_calls) == 1
        body = create_calls[0].get("json", [])
        titles = [op["value"] for op in body if op.get("path") == "/fields/System.Title"]
        assert len(titles) == 1
        # The created Bug is for FINDING_EXISTING, NOT the WIQL-failed FINDING_NEW
        assert FINDING_EXISTING["file"] in titles[0]
        assert FINDING_NEW["file"] not in titles[0]
        # The batch continued: the second finding's id was returned
        assert result == [444]


class TestWiqlQuery:
    """WIQL query body contains the fingerprint tag."""

    def test_wiql_query_contains_fingerprint(self):
        http = _http_existing_workitem()
        create_or_update_bugs(
            [FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        wiql_call = http.calls[0]
        query_body = wiql_call.get("json", {})
        assert "query" in query_body
        assert FINDING_EXISTING["fingerprint"] in query_body["query"]

    def test_wiql_url_contains_project_and_api_version(self):
        http = _http_existing_workitem()
        create_or_update_bugs(
            [FINDING_EXISTING],
            org_url=ORG_URL,
            project=PROJECT,
            token=TOKEN,
            http=http,
        )
        wiql_call = http.calls[0]
        assert PROJECT in wiql_call["url"]
        assert "api-version=7.1" in wiql_call["url"]


# Import the module under test for flow chain test
from engine.sinks.ado_workitems import _create_bug  # noqa: E402, F401


class _Resp:
    ok = True
    def json(self):
        return {"id": 5}


class _Http:
    def __init__(self):
        self.bodies = []
    def post(self, url, headers=None, json=None):
        self.bodies.append(json)
        return _Resp()


class TestFlowChain:
    """Flow chain rendering in work item repro steps."""

    def test_workitem_repro_includes_flow_chain(self):
        finding = {
            "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
            "snippet": "execute(q)", "evidence": "e", "fingerprint": "fp",
            "flow": {
                "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
                "sink": {"file": "db.py", "line": 9},
                "candidate_files": ["handler.py", "db.py"],
                "path_len": 1,
            },
        }
        http = _Http()
        wid = _create_bug(finding, org_url="o", project="p", token="t", http=http)
        assert wid == 5
        repro = next(b for b in http.bodies[-1] if b["path"].endswith("ReproSteps"))["value"]
        assert "handler.py:2" in repro
