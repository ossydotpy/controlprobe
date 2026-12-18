from __future__ import annotations

from datetime import datetime, timezone

import pytest

from controlprobe.checks.okta import (
    OktaClient,
    OktaError,
    OktaSnapshot,
    check_dormant_users,
    check_mfa_enrollment,
    collect_okta,
    evaluate_okta,
)
from controlprobe.models import Status

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def make_snapshot(users=None, factors=None):
    if users is None:
        users = [
            {
                "id": "u1",
                "login": "alice@example.com",
                "status": "ACTIVE",
                "created": "2025-01-01T00:00:00.000Z",
                "last_login": "2026-12-10T00:00:00.000Z",
            }
        ]
    if factors is None:
        factors = {"u1": [{"id": "f1", "factor_type": "push", "provider": "OKTA", "status": "ACTIVE"}]}
    return OktaSnapshot(org_url="https://example.okta.com", users=users, factors_by_user=factors)


def by_id(records):
    return {record.control_id: record for record in records}


def test_all_okta_checks_pass():
    records = evaluate_okta(make_snapshot())
    assert len(records) == 2
    assert all(record.status is Status.PASS for record in records)


def test_missing_or_pending_factor_fails_mfa_check():
    snapshot = make_snapshot(
        users=[
            {"id": "u1", "login": "none@example.com"},
            {"id": "u2", "login": "pending@example.com"},
        ],
        factors={
            "u1": [],
            "u2": [{"id": "f2", "factor_type": "sms", "provider": "OKTA", "status": "PENDING"}],
        },
    )
    passed, observed = check_mfa_enrollment(snapshot)
    assert passed is False
    assert observed["missing_mfa"] == ["none@example.com", "pending@example.com"]


def test_dormant_users_by_last_login_creation_and_unknown_dates():
    users = [
        {
            "id": "recent",
            "login": "recent@example.com",
            "created": "2025-01-01T00:00:00.000Z",
            "last_login": "2026-12-01T00:00:00.000Z",
        },
        {
            "id": "old",
            "login": "old@example.com",
            "created": "2025-01-01T00:00:00.000Z",
            "last_login": "2026-01-01T00:00:00.000Z",
        },
        {
            "id": "never-old",
            "login": "never-old@example.com",
            "created": "2025-01-01T00:00:00.000Z",
            "last_login": None,
        },
        {
            "id": "never-new",
            "login": "never-new@example.com",
            "created": "2026-12-01T00:00:00.000Z",
            "last_login": None,
        },
        {
            "id": "unknown",
            "login": "unknown@example.com",
            "created": None,
            "last_login": None,
        },
    ]
    passed, observed = check_dormant_users(make_snapshot(users=users), now=NOW)
    assert passed is False
    dormant = {item["login"] for item in observed["dormant_active_users"]}
    assert dormant == {"old@example.com", "never-old@example.com", "unknown@example.com"}


class FakeOktaClient:
    org_url = "https://example.okta.com"

    def __init__(self):
        self.calls = []

    def paginate(self, path, params=None):
        self.calls.append((path, params))
        if path == "/api/v1/users":
            return [
                {
                    "id": "u1",
                    "status": "ACTIVE",
                    "profile": {"login": "alice@example.com"},
                    "created": "2025-01-01T00:00:00.000Z",
                    "lastLogin": "2026-12-10T00:00:00.000Z",
                }
            ]
        if path == "/api/v1/users/u1/factors":
            return [{"id": "f1", "factorType": "push", "provider": "OKTA", "status": "ACTIVE"}]
        return []


def test_collect_okta_normalizes_users_and_factors():
    client = FakeOktaClient()
    snapshot = collect_okta(org_url="https://example.okta.com", client=client)
    assert snapshot.users == [
        {
            "id": "u1",
            "login": "alice@example.com",
            "status": "ACTIVE",
            "created": "2025-01-01T00:00:00.000Z",
            "last_login": "2026-12-10T00:00:00.000Z",
        }
    ]
    assert snapshot.factors_by_user["u1"][0]["factor_type"] == "push"
    assert client.calls[0][1]["filter"] == 'status eq "ACTIVE"'


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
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

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, params))
        return self.responses.pop(0)


def test_okta_client_paginates_with_link_header():
    session = FakeSession(
        [
            FakeResponse(
                200,
                [{"id": "u1"}],
                headers={"Link": '<https://example.okta.com/api/v1/users?after=abc>; rel="next"'},
            ),
            FakeResponse(200, [{"id": "u2"}]),
        ]
    )
    client = OktaClient("https://example.okta.com", "api-token", session=session)
    users = client.paginate("/api/v1/users", params={"limit": 200})
    assert [user["id"] for user in users] == ["u1", "u2"]
    assert session.calls[0] == ("https://example.okta.com/api/v1/users", {"limit": 200})
    assert session.calls[1] == ("https://example.okta.com/api/v1/users?after=abc", None)
    assert session.headers["Authorization"] == "SSWS api-token"


def test_okta_client_raises_on_error_status():
    session = FakeSession([FakeResponse(401, {"errorSummary": "Invalid token"})])
    client = OktaClient("https://example.okta.com", "bad-token", session=session)
    with pytest.raises(OktaError, match="Invalid token"):
        client.paginate("/api/v1/users")


def test_collect_okta_requires_credentials_without_client():
    with pytest.raises(OktaError):
        collect_okta(org_url="https://example.okta.com", token=None)
