from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import quote

from controlprobe.checks.aws import (
    AwsSnapshot,
    check_access_key_rotation,
    check_cloudtrail,
    check_password_policy,
    check_wildcard_admin_policies,
    collect_aws,
    evaluate_aws,
)
from controlprobe.models import Status

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def credential_row(**overrides):
    row = {
        "user": "alice",
        "arn": "arn:aws:iam::123456789012:user/alice",
        "password_enabled": "true",
        "mfa_active": "true",
        "access_key_1_active": "true",
        "access_key_1_last_rotated": "2026-11-01T00:00:00+00:00",
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
    }
    row.update(overrides)
    return row


def compliant_policy():
    return {
        "MinimumPasswordLength": 14,
        "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True,
        "RequireNumbers": True,
        "RequireSymbols": True,
        "PasswordReusePrevention": 24,
    }


def make_snapshot(**overrides):
    values = {
        "account_summary": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
        "password_policy": compliant_policy(),
        "credential_report": [credential_row()],
        "trails": [
            {
                "name": "org-trail",
                "home_region": "us-east-1",
                "is_multi_region": True,
                "log_file_validation": True,
                "is_logging": True,
                "s3_bucket": "audit-logs",
            }
        ],
        "local_policies": [],
    }
    values.update(overrides)
    return AwsSnapshot(**values)


def by_id(records):
    return {record.control_id: record for record in records}


def test_all_aws_checks_pass_with_compliant_snapshot():
    records = evaluate_aws(make_snapshot())
    assert len(records) == 7
    assert all(record.status is Status.PASS for record in records)


def test_root_account_checks_fail_when_unprotected():
    records = by_id(
        evaluate_aws(
            make_snapshot(account_summary={"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1})
        )
    )
    assert records["AWS-IAM-001"].status is Status.FAIL
    assert records["AWS-IAM-002"].status is Status.FAIL


def test_old_access_key_and_missing_rotation_date_fail():
    old_row = credential_row(**{"access_key_1_last_rotated": "2026-08-01T00:00:00+00:00"})
    passed, observed = check_access_key_rotation(make_snapshot(credential_report=[old_row]), now=NOW)
    assert passed is False
    assert observed["violations"][0]["age_days"] == 139

    missing_date = credential_row(**{"access_key_1_last_rotated": "N/A"})
    passed, observed = check_access_key_rotation(make_snapshot(credential_report=[missing_date]), now=NOW)
    assert passed is False
    assert observed["violations"][0]["age_days"] is None


def test_recent_access_key_passes_and_root_rows_are_ignored():
    root_row = credential_row(
        user="<root_account>",
        **{"access_key_1_last_rotated": "2020-01-01T00:00:00+00:00"}
    )
    passed, observed = check_access_key_rotation(
        make_snapshot(credential_report=[credential_row(), root_row]), now=NOW
    )
    assert passed is True
    assert observed["active_keys_checked"] == 1


def test_console_user_without_mfa_fails():
    rows = [credential_row(user="bob", mfa_active="false")]
    records = by_id(evaluate_aws(make_snapshot(credential_report=rows)))
    assert records["AWS-IAM-004"].status is Status.FAIL
    assert records["AWS-IAM-004"].observed["missing_mfa"] == ["bob"]


def test_missing_or_weak_password_policy_fails():
    passed, observed = check_password_policy(make_snapshot(password_policy=None))
    assert passed is False
    assert observed == {"policy": None}

    weak = compliant_policy()
    weak["MinimumPasswordLength"] = 8
    weak["PasswordReusePrevention"] = 5
    passed, observed = check_password_policy(make_snapshot(password_policy=weak))
    assert passed is False
    assert observed["MinimumPasswordLength"] == 8


def test_wildcard_admin_policy_fails_unless_conditioned():
    wildcard_policy = {
        "arn": "arn:aws:iam::123456789012:policy/Admin",
        "name": "Admin",
        "document": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        },
    }
    passed, observed = check_wildcard_admin_policies(make_snapshot(local_policies=[wildcard_policy]))
    assert passed is False
    assert observed["violations"][0]["policy"] == "Admin"

    conditioned = dict(wildcard_policy)
    conditioned["document"] = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }
        ],
    }
    passed, _ = check_wildcard_admin_policies(make_snapshot(local_policies=[conditioned]))
    assert passed is True


def test_scoped_policy_passes():
    scoped = {
        "arn": "arn:aws:iam::123456789012:policy/ReadOnly",
        "name": "ReadOnly",
        "document": {
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
        },
    }
    passed, _ = check_wildcard_admin_policies(make_snapshot(local_policies=[scoped]))
    assert passed is True


def test_cloudtrail_requires_multi_region_validation_and_logging():
    snapshot = make_snapshot()
    snapshot.trails[0]["is_logging"] = False
    assert check_cloudtrail(snapshot)[0] is False
    snapshot = make_snapshot(trails=[])
    assert check_cloudtrail(snapshot)[0] is False


class FakeNoSuchEntity(Exception):
    response = {"Error": {"Code": "NoSuchEntity"}}


class FakeIam:
    def __init__(self, policy_document):
        self.policy_document = policy_document

    def get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}}

    def get_account_password_policy(self):
        raise FakeNoSuchEntity("no policy")

    def generate_credential_report(self):
        return {"State": "COMPLETE"}

    def get_credential_report(self):
        header = "user,arn,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active,access_key_2_last_rotated\n"
        line = "alice,arn:aws:iam::1:user/alice,true,true,false,N/A,false,N/A\n"
        return {"Content": (header + line).encode("utf-8")}

    def list_policies(self, **kwargs):
        return {
            "Policies": [{"Arn": "arn:aws:iam::1:policy/Admin", "PolicyName": "Admin", "DefaultVersionId": "v1"}],
            "IsTruncated": False,
        }

    def get_policy_version(self, PolicyArn, VersionId):
        return {"PolicyVersion": {"Document": self.policy_document}}


class FakeCloudTrail:
    def describe_trails(self, includeShadowTrails=False):
        return {
            "trailList": [
                {
                    "Name": "org-trail",
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                    "S3BucketName": "audit-logs",
                }
            ]
        }

    def get_trail_status(self, Name):
        return {"IsLogging": True}


class FakeAwsSession:
    def __init__(self, policy_document):
        self.policy_document = policy_document

    def client(self, service):
        if service == "iam":
            return FakeIam(self.policy_document)
        if service == "cloudtrail":
            return FakeCloudTrail()
        raise AssertionError(f"unexpected service {service}")


def test_collect_aws_handles_url_encoded_policy_and_missing_password_policy():
    document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    encoded = quote(json.dumps(document))
    snapshot = collect_aws(session=FakeAwsSession(encoded), sleep=lambda _: None)
    assert snapshot.password_policy is None
    assert snapshot.credential_report[0]["user"] == "alice"
    assert snapshot.local_policies[0]["document"] == document
    assert snapshot.trails[0]["is_logging"] is True
