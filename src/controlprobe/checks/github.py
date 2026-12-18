from __future__ import annotations

import time
from dataclasses import dataclass
from functools import partial
from typing import Any, Callable
from urllib.parse import quote

import requests

from ..models import EvidenceRecord, run_check

API_VERSION = "2022-11-28"
DEFAULT_TIMEOUT = 15
RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


class GitHubError(RuntimeError):
    pass


def _error_message(response: requests.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text[:160]
    if isinstance(body, dict):
        message = body.get("message")
        if message:
            return str(message)[:200]
    return response.text[:160]


class GitHubClient:
    """Small read-only GitHub REST client with retries for rate limits and 5xx responses."""

    def __init__(
        self,
        token: str | None = None,
        base_url: str = "https://api.github.com",
        timeout: int = DEFAULT_TIMEOUT,
        session: requests.Session | None = None,
        retries: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = max(1, retries)
        self._sleep = sleep
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "controlprobe/0.1",
            }
        )
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def get(self, path: str, *, allow_not_found: bool = False) -> tuple[int, Any]:
        url = f"{self.base_url}{path}"
        last_error: Exception | None = None
        for attempt in range(1, self.retries + 1):
            try:
                response = self.session.get(url, timeout=self.timeout)
            except requests.RequestException as exc:
                last_error = exc
                if attempt == self.retries:
                    break
                self._sleep(0.5 * attempt)
                continue

            if response.status_code == 404 and allow_not_found:
                return 404, None

            if response.status_code in RETRYABLE_STATUSES and attempt < self.retries:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = float(retry_after) if retry_after else 0.5 * attempt
                except ValueError:
                    delay = 0.5 * attempt
                self._sleep(min(delay, 5.0))
                continue

            if response.status_code >= 400:
                raise GitHubError(
                    f"GitHub API returned {response.status_code} for {path}: {_error_message(response)}"
                )
            if response.status_code == 204 or not response.content:
                return response.status_code, None
            try:
                return response.status_code, response.json()
            except ValueError as exc:
                raise GitHubError(f"GitHub returned non-JSON content for {path}") from exc

        raise GitHubError(f"GitHub request failed for {path}: {last_error}")


@dataclass
class GitHubSnapshot:
    repo: str
    repository: dict[str, Any]
    default_branch: str
    branch: str
    branch_protection: dict[str, Any] | None
    workflow_permissions: dict[str, Any] | None


def collect_github(client: GitHubClient, repo: str, branch: str | None = None) -> GitHubSnapshot:
    parts = repo.split("/")
    if len(parts) != 2 or not all(parts):
        raise ValueError("repo must be in owner/name form")
    _, repository = client.get(f"/repos/{quote(repo, safe='/')}")
    if not isinstance(repository, dict):
        raise GitHubError(f"Unexpected repository payload for {repo}")
    default_branch = str(repository.get("default_branch") or "main")
    target_branch = branch or default_branch

    _, protection = client.get(
        f"/repos/{quote(repo, safe='/')}/branches/{quote(target_branch, safe='')}/protection",
        allow_not_found=True,
    )
    _, workflow = client.get(
        f"/repos/{quote(repo, safe='/')}/actions/permissions/workflow",
        allow_not_found=True,
    )
    return GitHubSnapshot(
        repo=repo,
        repository=repository,
        default_branch=default_branch,
        branch=target_branch,
        branch_protection=protection if isinstance(protection, dict) else None,
        workflow_permissions=workflow if isinstance(workflow, dict) else None,
    )


def _security_setting(snapshot: GitHubSnapshot, key: str) -> str | None:
    analysis = snapshot.repository.get("security_and_analysis")
    if not isinstance(analysis, dict):
        return None
    setting = analysis.get(key)
    if not isinstance(setting, dict):
        return None
    status = setting.get("status")
    return str(status) if status is not None else None


def _enabled_flag(protection: dict[str, Any], key: str) -> bool:
    value = protection.get(key)
    if isinstance(value, dict):
        return bool(value.get("enabled", False))
    return False


def check_branch_protection(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    protected = snapshot.branch_protection is not None
    return protected, {"repo": snapshot.repo, "branch": snapshot.branch, "protected": protected}


def check_required_reviews(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    protection = snapshot.branch_protection
    if protection is None:
        return False, {
            "repo": snapshot.repo,
            "branch": snapshot.branch,
            "protected": False,
            "required_approving_review_count": None,
        }
    reviews = protection.get("required_pull_request_reviews")
    if not isinstance(reviews, dict):
        reviews = {}
    count = reviews.get("required_approving_review_count")
    try:
        count_int = int(count) if count is not None else 0
    except (TypeError, ValueError):
        count_int = 0
    observed = {
        "repo": snapshot.repo,
        "branch": snapshot.branch,
        "protected": True,
        "required_approving_review_count": count_int,
        "dismiss_stale_reviews": reviews.get("dismiss_stale_reviews"),
        "require_code_owner_reviews": reviews.get("require_code_owner_reviews"),
    }
    return count_int >= 1, observed


def check_force_push_and_deletion(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    protection = snapshot.branch_protection
    if protection is None:
        return False, {
            "repo": snapshot.repo,
            "branch": snapshot.branch,
            "protected": False,
            "allow_force_pushes": None,
            "allow_deletions": None,
        }
    allow_force = _enabled_flag(protection, "allow_force_pushes")
    allow_delete = _enabled_flag(protection, "allow_deletions")
    observed = {
        "repo": snapshot.repo,
        "branch": snapshot.branch,
        "protected": True,
        "allow_force_pushes": allow_force,
        "allow_deletions": allow_delete,
    }
    return (not allow_force and not allow_delete), observed


def check_admin_enforcement(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    protection = snapshot.branch_protection
    if protection is None:
        return False, {
            "repo": snapshot.repo,
            "branch": snapshot.branch,
            "protected": False,
            "enforce_admins": None,
        }
    enforce = _enabled_flag(protection, "enforce_admins")
    return enforce, {
        "repo": snapshot.repo,
        "branch": snapshot.branch,
        "protected": True,
        "enforce_admins": enforce,
    }


def check_secret_scanning(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    status = _security_setting(snapshot, "secret_scanning")
    return status == "enabled", {
        "repo": snapshot.repo,
        "secret_scanning": status,
    }


def check_dependabot_updates(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    status = _security_setting(snapshot, "dependabot_security_updates")
    return status == "enabled", {
        "repo": snapshot.repo,
        "dependabot_security_updates": status,
    }


def check_workflow_permissions(snapshot: GitHubSnapshot) -> tuple[bool, dict[str, Any]]:
    permissions = snapshot.workflow_permissions
    if permissions is None:
        return False, {
            "repo": snapshot.repo,
            "default_workflow_permissions": None,
            "reason": "workflow permissions endpoint was unavailable",
        }
    default = permissions.get("default_workflow_permissions")
    observed = {
        "repo": snapshot.repo,
        "default_workflow_permissions": default,
        "can_approve_pull_request_reviews": permissions.get("can_approve_pull_request_reviews"),
    }
    return default == "read", observed


@dataclass(frozen=True)
class GitHubCheckSpec:
    control_id: str
    title: str
    expected: str
    remediation: str
    fn: Callable[[GitHubSnapshot], tuple[bool, dict[str, Any]]]


GITHUB_CHECKS: tuple[GitHubCheckSpec, ...] = (
    GitHubCheckSpec(
        control_id="GH-BRANCH-001",
        title="Default branch is protected",
        expected="Branch protection is enabled on the default branch.",
        remediation="Enable branch protection for the default branch in repository settings.",
        fn=check_branch_protection,
    ),
    GitHubCheckSpec(
        control_id="GH-BRANCH-002",
        title="Pull requests require at least one approval",
        expected="Pull requests require at least one approving review before merge.",
        remediation="Require pull request reviews with a minimum of one approving review.",
        fn=check_required_reviews,
    ),
    GitHubCheckSpec(
        control_id="GH-BRANCH-003",
        title="Force pushes and branch deletion are blocked",
        expected="Force pushes and deletions are disabled on the default branch.",
        remediation="Disable force pushes and branch deletion in branch protection settings.",
        fn=check_force_push_and_deletion,
    ),
    GitHubCheckSpec(
        control_id="GH-BRANCH-004",
        title="Branch protection applies to administrators",
        expected="Administrators are subject to the default branch protection rules.",
        remediation="Enable the enforce administrators option on the default branch protection rule.",
        fn=check_admin_enforcement,
    ),
    GitHubCheckSpec(
        control_id="GH-SEC-001",
        title="Secret scanning is enabled",
        expected="GitHub secret scanning is enabled for the repository.",
        remediation="Enable secret scanning in the repository code security settings.",
        fn=check_secret_scanning,
    ),
    GitHubCheckSpec(
        control_id="GH-SEC-002",
        title="Dependabot security updates are enabled",
        expected="Dependabot security updates are enabled for the repository.",
        remediation="Enable Dependabot security updates in the repository code security settings.",
        fn=check_dependabot_updates,
    ),
    GitHubCheckSpec(
        control_id="GH-ACTIONS-001",
        title="Default workflow token permissions are read-only",
        expected="The default GITHUB_TOKEN permission is read.",
        remediation="Set default workflow permissions to read-only in Actions settings.",
        fn=check_workflow_permissions,
    ),
)


def evaluate_github(snapshot: GitHubSnapshot) -> list[EvidenceRecord]:
    source = f"github:{snapshot.repo}"
    records: list[EvidenceRecord] = []
    for spec in GITHUB_CHECKS:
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
