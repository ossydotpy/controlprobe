from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Sequence

import yaml

from .checks.aws import AwsSnapshot, collect_aws, evaluate_aws
from .checks.github import GitHubClient, collect_github, evaluate_github
from .checks.okta import OktaClient, collect_okta, evaluate_okta
from .models import EvidenceRecord, Status, run_check, utc_now
from .report import summarize, write_bundle


def _token(cli_token: str | None, *env_names: str) -> str | None:
    if cli_token:
        return cli_token
    for name in env_names:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _github_records(repos: list[dict[str, str | None]], token: str | None) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    client = GitHubClient(token=token)
    records: list[EvidenceRecord] = []
    sources: dict[str, Any] = {}
    for entry in repos:
        repo = str(entry.get("repo") or "")
        if not repo:
            raise ValueError("github repo entry is missing the repo field")
        branch = entry.get("branch")
        snapshot = collect_github(client, repo, str(branch) if branch else None)
        records.extend(evaluate_github(snapshot))
        sources[f"github:{repo}"] = {
            "branch": snapshot.branch,
            "default_branch": snapshot.default_branch,
            "collected_at": utc_now(),
        }
    return records, sources


def _aws_records(config: dict[str, Any]) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    snapshot = collect_aws(
        profile=config.get("profile"),
        region=config.get("region"),
    )
    source_label = config.get("label") or "aws"
    records = evaluate_aws(snapshot, source=str(source_label))
    return records, {
        str(source_label): {
            "region": config.get("region") or "from profile or environment",
            "collected_at": utc_now(),
        }
    }


def _okta_records(config: dict[str, Any], token: str | None) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    org_url = str(config.get("org_url") or "")
    if not org_url:
        raise ValueError("okta org_url is required")
    if not token:
        raise ValueError("Okta API token is required (set OKTA_API_TOKEN or pass --token)")
    client = OktaClient(org_url, token)
    snapshot = collect_okta(org_url=org_url, client=client)
    records = evaluate_okta(snapshot, source="okta")
    return records, {
        "okta": {
            "org_url": org_url.rstrip("/"),
            "active_users": len(snapshot.users),
            "collected_at": utc_now(),
        }
    }


def _collector_failure(source: str, exc: Exception) -> EvidenceRecord:
    return run_check(
        control_id="SOURCE-" + source.upper(),
        title=f"{source} collector completed",
        source=source,
        expected="The collector authenticates and returns a snapshot for every configured target.",
        remediation="Check credentials, permissions, network access and the source configuration.",
        check=lambda: (_ for _ in ()).throw(exc),
    )


def _print_records(records: list[EvidenceRecord]) -> None:
    for record in records:
        line = f"{record.status.value.upper():<5}  {record.control_id:<15}  {record.source:<28}  {record.title}"
        print(line)
        if record.status is Status.ERROR and record.error:
            print(f"       error: {record.error}")


def _finish(records: list[EvidenceRecord], sources: dict[str, Any], out_dir: str, fail_on_fail: bool) -> int:
    paths = write_bundle(records, out_dir, sources)
    _print_records(records)
    summary = summarize(records)
    print(
        f"{summary['total']} checks: {summary['pass']} pass, {summary['fail']} fail, "
        f"{summary['error']} error, {summary['skip']} skip"
    )
    print(
        "Wrote "
        + ", ".join(str(path) for path in (paths["evidence"], paths["report"], paths["checksums"]))
    )
    if fail_on_fail and summary["fail"] + summary["error"] > 0:
        return 1
    return 0


def _load_config(path: str) -> dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a YAML mapping")
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="controlprobe",
        description="Run control checks against live systems and write an evidence bundle.",
    )
    parser.add_argument(
        "--out",
        default="evidence",
        help="Directory for evidence.json, report.md and checksums.json (default: evidence).",
    )
    parser.add_argument(
        "--fail-on-fail",
        action="store_true",
        help="Exit with code 1 when any check fails or errors.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    github = subparsers.add_parser("github", help="Run GitHub repository control checks.")
    github.add_argument("--repo", required=True, help="Repository in owner/name form.")
    github.add_argument("--branch", help="Branch to inspect (default: repository default branch).")
    github.add_argument("--token", help="GitHub token (or set GITHUB_TOKEN or GH_TOKEN).")

    aws = subparsers.add_parser("aws", help="Run AWS IAM and CloudTrail control checks.")
    aws.add_argument("--profile", help="AWS CLI profile to use.")
    aws.add_argument("--region", help="AWS region for the CloudTrail client.")
    aws.add_argument("--label", default="aws", help="Source label stored in the evidence.")

    okta = subparsers.add_parser("okta", help="Run Okta identity control checks.")
    okta.add_argument("--org-url", required=True, help="Okta organization URL, for example https://example.okta.com.")
    okta.add_argument("--token", help="Okta API token (or set OKTA_API_TOKEN).")

    all_parser = subparsers.add_parser("all", help="Run every source enabled in a YAML config file.")
    all_parser.add_argument("--config", required=True, help="Path to a controlprobe YAML config file.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    records: list[EvidenceRecord] = []
    sources: dict[str, Any] = {}

    if args.command == "github":
        token = _token(args.token, "GITHUB_TOKEN", "GH_TOKEN")
        if not token:
            print("error: GitHub token required; set GITHUB_TOKEN or pass --token", file=sys.stderr)
            return 2
        try:
            records, sources = _github_records([{"repo": args.repo, "branch": args.branch}], token)
        except Exception as exc:
            print(f"error: github collector failed: {exc}", file=sys.stderr)
            return 2
        return _finish(records, sources, args.out, args.fail_on_fail)

    if args.command == "aws":
        try:
            records, sources = _aws_records({"profile": args.profile, "region": args.region, "label": args.label})
        except Exception as exc:
            print(f"error: aws collector failed: {exc}", file=sys.stderr)
            return 2
        return _finish(records, sources, args.out, args.fail_on_fail)

    if args.command == "okta":
        token = _token(args.token, "OKTA_API_TOKEN")
        if not token:
            print("error: Okta API token required; set OKTA_API_TOKEN or pass --token", file=sys.stderr)
            return 2
        try:
            records, sources = _okta_records({"org_url": args.org_url}, token)
        except Exception as exc:
            print(f"error: okta collector failed: {exc}", file=sys.stderr)
            return 2
        return _finish(records, sources, args.out, args.fail_on_fail)

    if args.command == "all":
        try:
            config = _load_config(args.config)
        except Exception as exc:
            print(f"error: could not load config: {exc}", file=sys.stderr)
            return 2
        if "github" in config:
            try:
                github_config = config.get("github") or {}
                raw_repos = github_config.get("repos") or []
                repos = [{"repo": item} if isinstance(item, str) else item for item in raw_repos]
                if not repos:
                    raise ValueError("github.repos must contain at least one repository")
                token = _token(None, "GITHUB_TOKEN", "GH_TOKEN")
                if not token:
                    raise ValueError("GitHub token is required in GITHUB_TOKEN or GH_TOKEN")
                github_records, github_sources = _github_records(repos, token)
                records.extend(github_records)
                sources.update(github_sources)
            except Exception as exc:
                print(f"warning: github collector failed: {exc}", file=sys.stderr)
                records.append(_collector_failure("github", exc))
        if "aws" in config:
            try:
                aws_records, aws_sources = _aws_records(config.get("aws") or {})
                records.extend(aws_records)
                sources.update(aws_sources)
            except Exception as exc:
                print(f"warning: aws collector failed: {exc}", file=sys.stderr)
                records.append(_collector_failure("aws", exc))
        if "okta" in config:
            try:
                token = _token(None, "OKTA_API_TOKEN")
                if not token:
                    raise ValueError("Okta API token is required in OKTA_API_TOKEN")
                okta_records, okta_sources = _okta_records(config.get("okta") or {}, token)
                records.extend(okta_records)
                sources.update(okta_sources)
            except Exception as exc:
                print(f"warning: okta collector failed: {exc}", file=sys.stderr)
                records.append(_collector_failure("okta", exc))
        if not records:
            print("error: config enabled no sources", file=sys.stderr)
            return 2
        return _finish(records, sources, args.out, args.fail_on_fail)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
