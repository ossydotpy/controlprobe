from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable

import requests

from ..models import EvidenceRecord, run_check

DEFAULT_TIMEOUT = 15
DORMANT_DAYS = 90
_LINK_PART = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


class OktaError(RuntimeError):
    pass


def _next_link(link_header: str | None) -> str | None:
    if not link_header:
        return None
    match = _LINK_PART.search(link_header)
    return match.group(1) if match else None


def _error_message(response: requests.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text[:160]
    if isinstance(body, dict):
        for key in ("errorSummary", "errorCode", "message"):
            value = body.get(key)
            if value:
                return str(value)[:200]
    return response.text[:160]


class OktaClient:
    """Read-only Okta API client with Link header pagination."""

    def __init__(
        self,
        org_url: str,
        token: str,
        timeout: int = DEFAULT_TIMEOUT,
        session: requests.Session | None = None,
        max_pages: int = 200,
    ) -> None:
        self.org_url = org_url.rstrip("/")
        self.timeout = timeout
        self.max_pages = max(1, max_pages)
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Authorization": f"SSWS {token}",
                "User-Agent": "controlprobe/0.1",
            }
        )

    def _get_page(self, target: str, params: dict[str, Any] | None) -> tuple[list[Any], str | None]:
        if target.startswith("http://") or target.startswith("https://"):
            url = target
            request_params = None
        else:
            url = f"{self.org_url}{target}"
            request_params = params
        try:
            response = self.session.get(url, params=request_params, timeout=self.timeout)
        except requests.RequestException as exc:
            raise OktaError(f"Okta request failed for {target}: {exc}") from exc
        if response.status_code >= 400:
            raise OktaError(
                f"Okta API returned {response.status_code} for {target}: {_error_message(response)}"
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise OktaError(f"Okta returned non-JSON content for {target}") from exc
        if not isinstance(body, list):
            raise OktaError(f"Okta returned an unexpected payload for {target}")
        return body, _next_link(response.headers.get("Link"))

    def paginate(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        items: list[Any] = []
        next_url: str | None = None
        for _ in range(self.max_pages):
            body, next_url = self._get_page(next_url or path, None if next_url else params)
            items.extend(body)
            if not next_url:
                break
        if next_url:
            raise OktaError(f"Okta pagination exceeded {self.max_pages} pages for {path}")
        return items


@dataclass
class OktaSnapshot:
    org_url: str
    users: list[dict[str, Any]]
    factors_by_user: dict[str, list[dict[str, Any]]]


def collect_okta(
    *,
    org_url: str | None = None,
    token: str | None = None,
    client: Any | None = None,
) -> OktaSnapshot:
    if client is None:
        if not org_url or not token:
            raise OktaError("Okta collection requires an org URL and API token")
        client = OktaClient(org_url, token)
        resolved_org = org_url
    else:
        resolved_org = org_url or str(getattr(client, "org_url", "okta"))

    raw_users = client.paginate(
        "/api/v1/users",
        params={"limit": 200, "filter": 'status eq "ACTIVE"'},
    )
    users: list[dict[str, Any]] = []
    factors_by_user: dict[str, list[dict[str, Any]]] = {}
    for raw in raw_users:
        if not isinstance(raw, dict):
            continue
        uid = str(raw.get("id") or "")
        if not uid:
            continue
        profile = raw.get("profile") if isinstance(raw.get("profile"), dict) else {}
        raw_factors = client.paginate(f"/api/v1/users/{uid}/factors", params={"limit": 200})
        factors: list[dict[str, Any]] = []
        for factor in raw_factors:
            if not isinstance(factor, dict):
                continue
            factors.append(
                {
                    "id": factor.get("id"),
                    "factor_type": factor.get("factorType") or factor.get("type"),
                    "provider": factor.get("provider"),
                    "status": factor.get("status"),
                }
            )
        factors_by_user[uid] = factors
        users.append(
            {
                "id": uid,
                "login": profile.get("login") or raw.get("login"),
                "status": raw.get("status"),
                "created": raw.get("created"),
                "last_login": raw.get("lastLogin"),
            }
        )
    return OktaSnapshot(org_url=resolved_org, users=users, factors_by_user=factors_by_user)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def check_mfa_enrollment(snapshot: OktaSnapshot) -> tuple[bool, dict[str, Any]]:
    missing: list[str] = []
    for user in snapshot.users:
        uid = str(user.get("id") or "")
        label = str(user.get("login") or uid)
        factors = snapshot.factors_by_user.get(uid, [])
        active_factors = [
            factor for factor in factors
            if str(factor.get("status") or "").upper() == "ACTIVE"
        ]
        if not active_factors:
            missing.append(label)
    return not missing, {
        "active_users_checked": len(snapshot.users),
        "missing_mfa": sorted(missing),
    }


def check_dormant_users(
    snapshot: OktaSnapshot,
    *,
    max_days: int = DORMANT_DAYS,
    now: datetime | None = None,
) -> tuple[bool, dict[str, Any]]:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    dormant: list[dict[str, Any]] = []
    for user in snapshot.users:
        login = user.get("login") or user.get("id")
        last_login = _parse_timestamp(user.get("last_login"))
        created = _parse_timestamp(user.get("created"))
        reference = last_login or created
        if reference is None:
            dormant.append(
                {
                    "login": login,
                    "last_login": user.get("last_login"),
                    "created": user.get("created"),
                    "days_inactive": None,
                }
            )
            continue
        days_inactive = max(0, (current - reference).days)
        if days_inactive > max_days:
            dormant.append(
                {
                    "login": login,
                    "last_login": user.get("last_login"),
                    "created": user.get("created"),
                    "days_inactive": days_inactive,
                }
            )
    return not dormant, {
        "max_days": max_days,
        "dormant_active_users": dormant,
    }


@dataclass(frozen=True)
class OktaCheckSpec:
    control_id: str
    title: str
    expected: str
    remediation: str
    fn: Callable[[OktaSnapshot], tuple[bool, dict[str, Any]]]


OKTA_CHECKS: tuple[OktaCheckSpec, ...] = (
    OktaCheckSpec(
        control_id="IDP-OKTA-001",
        title="Every active user has an enrolled MFA factor",
        expected="Each ACTIVE Okta user has at least one factor with status ACTIVE.",
        remediation="Require MFA enrollment for every active user and review the listed accounts.",
        fn=check_mfa_enrollment,
    ),
    OktaCheckSpec(
        control_id="IDP-OKTA-002",
        title="Dormant active users are deactivated",
        expected="Every ACTIVE Okta user has logged in within the last 90 days, or was created within the last 90 days.",
        remediation="Deactivate or review active accounts that have been inactive for more than 90 days.",
        fn=check_dormant_users,
    ),
)


def evaluate_okta(snapshot: OktaSnapshot, *, source: str = "okta") -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    for spec in OKTA_CHECKS:
        records.append(
            run_check(
                control_id=spec.control_id,
                title=spec.title,
                source=source,
                expected=spec.expected,
                remediation=spec.remediation,
                check=partial(spec.fn, snapshot),
            )
        )
    return records
