"""test_pr_comments.py — TDD tests for engine/sinks/pr_comments.py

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
REPO_ID = "repo-guid-1234"
PR_ID = 7
TOKEN = "super-secret-token"

FINDING_A = {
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

FINDING_B = {
    "file": "src/views.py",
    "line": 10,
    "vuln_class": "xss",
    "rule": "xss/reflected",
    "snippet": "return render(request, template)",
    "severity": "medium",
    "evidence": "user_input reflected in response without escaping",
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
    """Records each call as a dict and returns a canned 200 OK by default."""

    def __init__(self, default_status: int = 200, default_payload: dict | None = None):
        self.calls: list[dict] = []
        self._default_status = default_status
        self._default_payload = default_payload or {}

    def post(self, url, **kwargs):
        self.calls.append({"method": "POST", "url": url, **kwargs})
        return FakeResponse(self._default_payload, self._default_status)

    def get(self, url, **kwargs):
        self.calls.append({"method": "GET", "url": url, **kwargs})
        return FakeResponse(self._default_payload, self._default_status)


# ---------------------------------------------------------------------------
# Import the module under test
# ---------------------------------------------------------------------------

from engine.sinks.pr_comments import post_pr_threads  # noqa: E402


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestEndpoint:
    """POST hits the correct .../pullRequests/{pr_id}/threads endpoint."""

    def test_posts_to_threads_endpoint(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        assert len(http.calls) == 1
        call = http.calls[0]
        assert call["method"] == "POST"
        assert f"pullRequests/{PR_ID}/threads" in call["url"]

    def test_url_contains_org_project_repo(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        call = http.calls[0]
        assert ORG_URL in call["url"]
        assert PROJECT in call["url"]
        assert REPO_ID in call["url"]

    def test_url_contains_api_version(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        call = http.calls[0]
        assert "api-version=7.1" in call["url"]

    def test_one_post_per_finding(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A, FINDING_B],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        assert len(http.calls) == 2


class TestThreadContext:
    """threadContext contains the correct filePath and line numbers."""

    def test_thread_context_file_path(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        thread_ctx = body.get("threadContext", {})
        # filePath must begin with / and contain the finding's file
        assert "filePath" in thread_ctx
        assert thread_ctx["filePath"].startswith("/")
        assert FINDING_A["file"] in thread_ctx["filePath"]

    def test_thread_context_right_file_start_line(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        thread_ctx = body.get("threadContext", {})
        assert thread_ctx["rightFileStart"]["line"] == FINDING_A["line"]

    def test_thread_context_right_file_end_line(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        thread_ctx = body.get("threadContext", {})
        assert thread_ctx["rightFileEnd"]["line"] == FINDING_A["line"]

    def test_thread_context_offset_is_1(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        thread_ctx = body.get("threadContext", {})
        assert thread_ctx["rightFileStart"]["offset"] == 1
        assert thread_ctx["rightFileEnd"]["offset"] == 1


class TestCommentBody:
    """The comment body contains meaningful content about the finding."""

    def test_comment_list_present(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        assert "comments" in body
        assert len(body["comments"]) >= 1

    def test_comment_type_and_parent(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        comment = body["comments"][0]
        assert comment.get("parentCommentId") == 0
        assert comment.get("commentType") == 1

    def test_comment_content_contains_vuln_class(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        content = body["comments"][0].get("content", "")
        assert FINDING_A["vuln_class"] in content

    def test_status_is_1(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        body = http.calls[0].get("json", {})
        assert body.get("status") == 1


class TestAuth:
    """Authorization header is Bearer {token}."""

    def test_bearer_auth_header(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        call = http.calls[0]
        assert call["headers"]["Authorization"] == f"Bearer {TOKEN}"

    def test_token_not_in_url(self):
        http = FakeHttp()
        post_pr_threads(
            [FINDING_A],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        for call in http.calls:
            assert TOKEN not in call["url"]


class TestResilience:
    """An http error on one finding does NOT abort the rest."""

    def test_exception_on_first_does_not_abort_second(self):
        call_count = [0]

        class ErrorThenSuccessHttp:
            calls: list[dict] = []

            def post(self, url, **kwargs):
                self.calls.append({"method": "POST", "url": url, **kwargs})
                call_count[0] += 1
                if call_count[0] == 1:
                    raise ConnectionError("network failure")
                return FakeResponse({})

        http = ErrorThenSuccessHttp()
        http.calls = []
        # Should not raise; second finding should still be posted
        post_pr_threads(
            [FINDING_A, FINDING_B],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        # Two attempts were made (first failed, second succeeded)
        assert len(http.calls) == 2

    def test_non_2xx_does_not_abort_next(self):
        call_count = [0]

        class FailFirstHttp:
            calls: list[dict] = []

            def post(self, url, **kwargs):
                self.calls.append({"method": "POST", "url": url, **kwargs})
                call_count[0] += 1
                if call_count[0] == 1:
                    return FakeResponse({"error": "oops"}, status_code=500)
                return FakeResponse({})

        http = FailFirstHttp()
        http.calls = []
        # Should not raise
        post_pr_threads(
            [FINDING_A, FINDING_B],
            org_url=ORG_URL,
            project=PROJECT,
            repo_id=REPO_ID,
            pr_id=PR_ID,
            token=TOKEN,
            http=http,
        )
        assert len(http.calls) == 2


# Import the module under test for flow chain test
from engine.sinks.pr_comments import _build_thread_body  # noqa: E402, F401


class TestFlowChain:
    """Flow chain rendering in PR comments."""

    def test_pr_thread_includes_flow_chain(self):
        finding = {
            "file": "db.py", "line": 9, "vuln_class": "sqli", "rule": "sqli/taint",
            "severity": "high", "evidence": "e", "snippet": "execute(q)", "fingerprint": "fp",
            "flow": {
                "source": {"file": "handler.py", "line": 2, "kind": "http-param"},
                "sink": {"file": "db.py", "line": 9},
                "candidate_files": ["handler.py", "db.py"],
                "path_len": 1,
            },
        }
        body = _build_thread_body(finding)
        content = body["comments"][0]["content"]
        assert "Taint flow" in content
        assert "handler.py:2" in content
        # still anchored to the sink line
        assert body["threadContext"]["rightFileStart"]["line"] == 9
