from __future__ import annotations

import csv
import io
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable
from urllib.parse import unquote

from ..models import EvidenceRecord, run_check

KEY_MAX_AGE_DAYS = 90
PASSWORD_MIN_LENGTH = 14
PASSWORD_REUSE_PREVENTION = 24


class AwsError(RuntimeError):
    pass


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _is_no_such_entity(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code == "NoSuchEntity":
            return True
    return type(exc).__name__ in {"NoSuchEntity", "NoSuchEntityException"}


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value or value in {"N/A", "not_supported"}:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_policy_document(document: Any) -> dict[str, Any]:
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        try:
            parsed = json.loads(unquote(document))
        except (TypeError, ValueError) as exc:
            raise AwsError("IAM policy document could not be decoded") from exc
        if isinstance(parsed, dict):
            return parsed
    raise AwsError("IAM policy document was not a JSON object")


def _parse_credential_report(content: Any) -> list[dict[str, str]]:
    if isinstance(content, bytes):
        text = content.decode("utf-8")
    elif isinstance(content, str):
        text = content
    else:
        raise AwsError("Credential report content had unexpected type")
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        raise AwsError("Credential report was empty")
    return rows


@dataclass
class AwsSnapshot:
    account_summary: dict[str, Any]
    password_policy: dict[str, Any] | None
    credential_report: list[dict[str, str]]
    trails: list[dict[str, Any]]
    local_policies: list[dict[str, Any]]


def collect_aws(
    *,
    session: Any | None = None,
    profile: str | None = None,
    region: str | None = None,
    report_attempts: int = 10,
    sleep: Callable[[float], None] = time.sleep,
) -> AwsSnapshot:
    if session is None:
        try:
            import boto3
        except ImportError as exc:
            raise AwsError(
                "boto3 is required for AWS collection. Install with: pip install 'controlprobe[aws]'"
            ) from exc
        session = boto3.Session(profile_name=profile, region_name=region)

    iam = session.client("iam")
    cloudtrail = session.client("cloudtrail")

    summary_response = iam.get_account_summary()
    summary = summary_response.get("SummaryMap", {})
    if not isinstance(summary, dict):
        raise AwsError("Unexpected response from IAM get_account_summary")

    password_policy: dict[str, Any] | None
    try:
        password_policy = iam.get_account_password_policy().get("PasswordPolicy")
        if not isinstance(password_policy, dict):
            password_policy = None
    except Exception as exc:
        if not _is_no_such_entity(exc):
            raise
        password_policy = None

    for attempt in range(1, max(1, report_attempts) + 1):
        state_response = iam.generate_credential_report()
        if state_response.get("State") == "COMPLETE":
            break
        if attempt == report_attempts:
            raise AwsError("Credential report did not finish generating")
        sleep(1.0)
    report_response = iam.get_credential_report()
    credential_report = _parse_credential_report(report_response.get("Content"))

    trails: list[dict[str, Any]] = []
    trail_response = cloudtrail.describe_trails(includeShadowTrails=False)
    for trail in trail_response.get("trailList", []):
        name = trail.get("Name")
        if not name:
            continue
        status = cloudtrail.get_trail_status(Name=name)
        trails.append(
            {
                "name": name,
                "home_region": trail.get("HomeRegion"),
                "is_multi_region": bool(trail.get("IsMultiRegionTrail")),
                "log_file_validation": bool(trail.get("LogFileValidationEnabled")),
                "is_logging": bool(status.get("IsLogging")),
                "s3_bucket": trail.get("S3BucketName"),
            }
        )

    local_policies: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Scope": "Local", "MaxItems": 200}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_policies(**kwargs)
        for item in page.get("Policies", []):
            version_id = item.get("DefaultVersionId")
            if not version_id:
                continue
            version = iam.get_policy_version(PolicyArn=item["Arn"], VersionId=version_id)
            document = _parse_policy_document(version.get("PolicyVersion", {}).get("Document"))
            local_policies.append(
                {
                    "arn": item.get("Arn"),
                    "name": item.get("PolicyName"),
                    "document": document,
                }
            )
        if not page.get("IsTruncated"):
            break
        marker = page.get("Marker")
        if not marker:
            break

    return AwsSnapshot(
        account_summary=summary,
        password_policy=password_policy,
        credential_report=credential_report,
        trails=trails,
        local_policies=local_policies,
    )


def check_root_mfa(snapshot: AwsSnapshot) -> tuple[bool, dict[str, Any]]:
    enabled = snapshot.account_summary.get("AccountMFAEnabled") == 1
    return enabled, {"AccountMFAEnabled": snapshot.account_summary.get("AccountMFAEnabled")}


def check_root_access_keys(snapshot: AwsSnapshot) -> tuple[bool, dict[str, Any]]:
    present = snapshot.account_summary.get("AccountAccessKeysPresent")
    return present == 0, {"AccountAccessKeysPresent": present}


def check_access_key_rotation(
    snapshot: AwsSnapshot, *, max_age_days: int = KEY_MAX_AGE_DAYS, now: datetime | None = None
) -> tuple[bool, dict[str, Any]]:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    active_keys: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for row in snapshot.credential_report:
        user = row.get("user") or ""
        if not user or user == "<root_account>":
            continue
        for key_number in (1, 2):
            active = (row.get(f"access_key_{key_number}_active") or "").strip().lower() == "true"
            if not active:
                continue
            rotated = row.get(f"access_key_{key_number}_last_rotated")
            parsed = _parse_timestamp(rotated)
            age_days: int | None = None
            if parsed is not None:
                age_days = max(0, (current - parsed).days)
            entry = {
                "user": user,
                "key_slot": key_number,
                "last_rotated": rotated,
                "age_days": age_days,
            }
            active_keys.append(entry)
            if age_days is None or age_days > max_age_days:
                violations.append(entry)
    observed = {
        "max_age_days": max_age_days,
        "active_keys_checked": len(active_keys),
        "violations": violations,
    }
    return not violations, observed


def check_console_users_mfa(snapshot: AwsSnapshot) -> tuple[bool, dict[str, Any]]:
    console_users = [
        row for row in snapshot.credential_report
        if (row.get("user") or "") not in {"", "<root_account>"}
        and (row.get("password_enabled") or "").strip().lower() == "true"
    ]
    missing = sorted(
        row.get("user") or ""
        for row in console_users
        if (row.get("mfa_active") or "").strip().lower() != "true"
    )
    return not missing, {
        "console_users_checked": len(console_users),
        "missing_mfa": missing,
    }


def check_password_policy(snapshot: AwsSnapshot) -> tuple[bool, dict[str, Any]]:
    policy = snapshot.password_policy
    if not policy:
        return False, {"policy": None}
    observed = {
        "MinimumPasswordLength": policy.get("MinimumPasswordLength"),
        "RequireUppercaseCharacters": policy.get("RequireUppercaseCharacters"),
        "RequireLowercaseCharacters": policy.get("RequireLowercaseCharacters"),
        "RequireNumbers": policy.get("RequireNumbers"),
        "RequireSymbols": policy.get("RequireSymbols"),
        "PasswordReusePrevention": policy.get("PasswordReusePrevention"),
    }
    length_ok = int(policy.get("MinimumPasswordLength") or 0) >= PASSWORD_MIN_LENGTH
    reuse_ok = int(policy.get("PasswordReusePrevention") or 0) >= PASSWORD_REUSE_PREVENTION
    passed = (
        length_ok
        and reuse_ok
        and bool(policy.get("RequireUppercaseCharacters"))
        and bool(policy.get("RequireLowercaseCharacters"))
        and bool(policy.get("RequireNumbers"))
        and bool(policy.get("RequireSymbols"))
    )
    return passed, observed


def check_wildcard_admin_policies(snapshot: AwsSnapshot) -> tuple[bool, dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for policy in snapshot.local_policies:
        document = policy.get("document")
        statements = _as_list(document.get("Statement")) if isinstance(document, dict) else []
        for statement in statements:
            if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                continue
            actions = [str(action) for action in _as_list(statement.get("Action"))]
            resources = [str(resource) for resource in _as_list(statement.get("Resource"))]
            has_wildcard_admin = "*" in actions and "*" in resources and not statement.get("Condition")
            if has_wildcard_admin:
                violations.append(
                    {
                        "policy": policy.get("name"),
                        "policy_arn": policy.get("arn"),
                        "action": actions,
                        "resource": resources,
                    }
                )
                break
    observed = {
        "local_policies_scanned": len(snapshot.local_policies),
        "violations": violations,
    }
    return not violations, observed


def check_cloudtrail(snapshot: AwsSnapshot) -> tuple[bool, dict[str, Any]]:
    compliant = [
        trail for trail in snapshot.trails
        if trail.get("is_multi_region") and trail.get("log_file_validation") and trail.get("is_logging")
    ]
    return bool(compliant), {"compliant_trails": [t.get("name") for t in compliant], "trails": snapshot.trails}


@dataclass(frozen=True)
class AwsCheckSpec:
    control_id: str
    title: str
    expected: str
    remediation: str
    fn: Callable[[AwsSnapshot], tuple[bool, dict[str, Any]]]


AWS_CHECKS: tuple[AwsCheckSpec, ...] = (
    AwsCheckSpec(
        control_id="AWS-IAM-001",
        title="Root account has MFA enabled",
        expected="The AWS account root user has multi-factor authentication enabled.",
        remediation="Enable MFA on the root user and store the device securely.",
        fn=check_root_mfa,
    ),
    AwsCheckSpec(
        control_id="AWS-IAM-002",
        title="Root account has no access keys",
        expected="The AWS account root user has no active access keys.",
        remediation="Delete root access keys and use roles or federated access instead.",
        fn=check_root_access_keys,
    ),
    AwsCheckSpec(
        control_id="AWS-IAM-003",
        title="Active access keys are rotated within 90 days",
        expected="Every active IAM user access key is 90 days old or newer, or has been deactivated.",
        remediation="Rotate or deactivate access keys older than 90 days.",
        fn=check_access_key_rotation,
    ),
    AwsCheckSpec(
        control_id="AWS-IAM-004",
        title="Console users have MFA enabled",
        expected="Every IAM user with console password access also has MFA active.",
        remediation="Enforce MFA for every IAM user with a console password.",
        fn=check_console_users_mfa,
    ),
    AwsCheckSpec(
        control_id="AWS-IAM-005",
        title="Account password policy meets baseline",
        expected="Passwords require 14 or more characters, upper and lower case, numbers, symbols, and no reuse of the last 24 passwords.",
        remediation="Update the IAM account password policy to meet the baseline.",
        fn=check_password_policy,
    ),
    AwsCheckSpec(
        control_id="AWS-IAM-006",
        title="No unconstrained wildcard administrator policy",
        expected="No customer-managed IAM policy allows Action:* on Resource:* without a Condition.",
        remediation="Scope the policy to required actions and resources, or add a restrictive Condition.",
        fn=check_wildcard_admin_policies,
    ),
    AwsCheckSpec(
        control_id="AWS-CT-001",
        title="CloudTrail is multi-region with log file validation",
        expected="At least one active CloudTrail trail covers all regions and has log file validation enabled.",
        remediation="Enable log file validation on a multi-region CloudTrail trail and keep it logging.",
        fn=check_cloudtrail,
    ),
)


def evaluate_aws(snapshot: AwsSnapshot, *, source: str = "aws") -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    for spec in AWS_CHECKS:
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
