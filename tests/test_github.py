from __future__ import annotations

import pytest

from controlprobe.checks.github import (
    GitHubClient,
    GitHubError,
    GitHubSnapshot,
    collect_github,
    evaluate_github,
)
from controlprobe.models import Status


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None, content=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        if content is None:
            content = b"" if payload is None else b"{}"
        self.content = content
        self.text = "" if payload is None else str(payload)

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.headers = {}
        self.responses = list(responses)
        self.calls = []

    def get(self, url, timeout=None):
        self.calls.append((url, timeout))
        result = self.responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def make_snapshot(**overrides):
    repository = {
        "full_name": "ossydotpy/noti",
        "default_branch": "main",
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "dependabot_security_updates": {"status": "enabled"},
        },
    }
    protection = {
        "required_pull_request_reviews": {
            "required_approving_review_count": 1,
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": False,
        },
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
        "enforce_admins": {"enabled": True},
    }
    values = {
        "repo": "ossydotpy/noti",
        "repository": repository,
        "default_branch": "main",
        "branch": "main",
        "branch_protection": protection,
        "workflow_permissions": {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
    }
    values.update(overrides)
    return GitHubSnapshot(**values)


def by_id(records):
    return {record.control_id: record for record in records}


def test_all_github_checks_pass_with_full_protection():
    records = evaluate_github(make_snapshot())
    assert len(records) == 7
    assert all(record.status is Status.PASS for record in records)
    assert all(record.source == "github:ossydotpy/noti" for record in records)


def test_missing_branch_protection_fails_repo_and_branch_checks():
    records = by_id(evaluate_github(make_snapshot(branch_protection=None)))
    for control_id in ("GH-BRANCH-001", "GH-BRANCH-002", "GH-BRANCH-003", "GH-BRANCH-004"):
        assert records[control_id].status is Status.FAIL
        assert records[control_id].observed["protected"] is False
    assert records["GH-SEC-001"].status is Status.PASS


def test_zero_required_approvals_fails():
    snapshot = make_snapshot()
    snapshot.branch_protection["required_pull_request_reviews"]["required_approving_review_count"] = 0
    record = by_id(evaluate_github(snapshot))["GH-BRANCH-002"]
    assert record.status is Status.FAIL
    assert record.observed["required_approving_review_count"] == 0


def test_force_push_and_admin_enforcement_failures():
    snapshot = make_snapshot()
    snapshot.branch_protection["allow_force_pushes"]["enabled"] = True
    snapshot.branch_protection["enforce_admins"]["enabled"] = False
    records = by_id(evaluate_github(snapshot))
    assert records["GH-BRANCH-003"].status is Status.FAIL
    assert records["GH-BRANCH-004"].status is Status.FAIL


def test_disabled_security_features_and_writable_workflows_fail():
    snapshot = make_snapshot(
        workflow_permissions={"default_workflow_permissions": "write"},
    )
    snapshot.repository["security_and_analysis"] = {
        "secret_scanning": {"status": "disabled"},
        "dependabot_security_updates": {"status": "disabled"},
    }
    records = by_id(evaluate_github(snapshot))
    assert records["GH-SEC-001"].status is Status.FAIL
    assert records["GH-SEC-002"].status is Status.FAIL
    assert records["GH-ACTIONS-001"].status is Status.FAIL


def test_missing_security_analysis_is_a_failure_not_a_crash():
    snapshot = make_snapshot()
    snapshot.repository.pop("security_and_analysis")
    records = by_id(evaluate_github(snapshot))
    assert records["GH-SEC-001"].status is Status.FAIL
    assert records["GH-SEC-001"].observed["secret_scanning"] is None
    assert records["GH-SEC-002"].status is Status.FAIL


def test_unavailable_workflow_permissions_is_a_failure():
    records = by_id(evaluate_github(make_snapshot(workflow_permissions=None)))
    record = records["GH-ACTIONS-001"]
    assert record.status is Status.FAIL
    assert "unavailable" in record.observed["reason"]


def test_collect_github_uses_default_branch_and_handles_404s():
    session = FakeSession(
        [
            FakeResponse(200, {"full_name": "ossydotpy/noti", "default_branch": "main"}),
            FakeResponse(404, None),
            FakeResponse(200, {"default_workflow_permissions": "write"}),
        ]
    )
    client = GitHubClient(token="secret-token", session=session, sleep=lambda _: None)
    snapshot = collect_github(client, "ossydotpy/noti")
    assert snapshot.branch == "main"
    assert snapshot.branch_protection is None
    assert snapshot.workflow_permissions == {"default_workflow_permissions": "write"}
    assert session.calls[0][0].endswith("/repos/ossydotpy/noti")
    assert session.calls[1][0].endswith("/repos/ossydotpy/noti/branches/main/protection")
    assert session.headers["Authorization"] == "Bearer secret-token"


def test_collect_github_rejects_bad_repo_name():
    client = GitHubClient(session=FakeSession([]))
    with pytest.raises(ValueError):
        collect_github(client, "not-a-repo")


def test_client_retries_503_and_respects_retry_after():
    sleeps = []
    session = FakeSession(
        [
            FakeResponse(503, {"message": "unavailable"}, headers={"Retry-After": "2"}),
            FakeResponse(200, {"ok": True}),
        ]
    )
    client = GitHubClient(session=session, retries=3, sleep=sleeps.append)
    status, payload = client.get("/repos/a/b")
    assert (status, payload) == (200, {"ok": True})
    assert sleeps == [2.0]


def test_client_raises_github_error_with_api_message():
    session = FakeSession([FakeResponse(403, {"message": "Resource not accessible"})])
    client = GitHubClient(session=session, sleep=lambda _: None)
    with pytest.raises(GitHubError, match="Resource not accessible"):
        client.get("/repos/a/b")


def test_client_404_allowed_returns_none():
    session = FakeSession([FakeResponse(404, {"message": "Not Found"})])
    client = GitHubClient(session=session)
    assert client.get("/missing", allow_not_found=True) == (404, None)
