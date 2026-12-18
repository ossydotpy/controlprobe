# controlprobe

Read-only control checks for GitHub, AWS and Okta. Each check runs against the live API, records what it observed, and writes an evidence bundle: JSON for machines, Markdown for people, and SHA-256 checksums for both files.

I built this as a work sample for Afranta's Backend Developer role. The posting asks for integrations with cloud, identity and code tools and for checks that collect audit evidence. This repo is a small working version of that: one collector per system, pure check functions, explicit control IDs, normalized evidence and tests.

## What it checks

| Control | Source | Check |
| --- | --- | --- |
| GH-BRANCH-001 | GitHub | Default branch is protected |
| GH-BRANCH-002 | GitHub | Pull requests require at least one approval |
| GH-BRANCH-003 | GitHub | Force pushes and branch deletion are blocked |
| GH-BRANCH-004 | GitHub | Branch protection applies to administrators |
| GH-SEC-001 | GitHub | Secret scanning is enabled |
| GH-SEC-002 | GitHub | Dependabot security updates are enabled |
| GH-ACTIONS-001 | GitHub | Default workflow token permissions are read-only |
| AWS-IAM-001 | AWS | Root account has MFA enabled |
| AWS-IAM-002 | AWS | Root account has no access keys |
| AWS-IAM-003 | AWS | Active access keys are rotated within 90 days |
| AWS-IAM-004 | AWS | Console users have MFA enabled |
| AWS-IAM-005 | AWS | Account password policy meets baseline |
| AWS-IAM-006 | AWS | No unconstrained wildcard administrator policy |
| AWS-CT-001 | AWS | CloudTrail is multi-region with log file validation |
| IDP-OKTA-001 | Okta | Every active user has an enrolled MFA factor |
| IDP-OKTA-002 | Okta | Dormant active users are deactivated |

## Live example

Output from running the GitHub collector against `ossydotpy/noti` on 18 December 2026:

```text
FAIL   GH-BRANCH-001    github:ossydotpy/noti         Default branch is protected
FAIL   GH-BRANCH-002    github:ossydotpy/noti         Pull requests require at least one approval
FAIL   GH-BRANCH-003    github:ossydotpy/noti         Force pushes and branch deletion are blocked
FAIL   GH-BRANCH-004    github:ossydotpy/noti         Branch protection applies to administrators
FAIL   GH-SEC-001       github:ossydotpy/noti         Secret scanning is enabled
FAIL   GH-SEC-002       github:ossydotpy/noti         Dependabot security updates are enabled
PASS   GH-ACTIONS-001   github:ossydotpy/noti         Default workflow token permissions are read-only
7 checks: 1 pass, 6 fail, 0 error, 0 skip
```

The six failures are real gaps in that repository's settings. I left them as they are so the sample output can be checked against the live API. The full report and raw evidence are in `examples/noti-report.md` and `examples/noti-evidence.json`.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

Run the GitHub checks:

```bash
export GITHUB_TOKEN="$(gh auth token)"
controlprobe --out evidence github --repo ossydotpy/noti
```

Run the AWS checks with a read-only role or profile:

```bash
pip install -e '.[aws]'
controlprobe --out evidence aws --profile audit --region us-east-1
```

Run the Okta checks:

```bash
export OKTA_API_TOKEN="..."
controlprobe --out evidence okta --org-url https://example.okta.com
```

Run every source enabled in a config file:

```bash
controlprobe --out evidence all --config controlprobe.example.yaml
```

Use `--fail-on-fail` to return exit code 1 when any check fails or errors. That makes the command usable in CI.

## Output

Each run writes three files to the output directory:

- `evidence.json`: schema version, tool version, source metadata, summary counts and one record per check. Each record carries the control ID, source, status, expected state, observed values, remediation text, timestamp and duration.
- `report.md`: a summary table, every check in one table, and a failed-checks section with the expected state and remediation.
- `checksums.json`: SHA-256 hash and byte size for `evidence.json` and `report.md`.

Statuses are `pass`, `fail`, `error` and `skip`. If one check throws while reading its snapshot, it is recorded as `error` with the exception message. The rest of the checks still run.

## Design

- Collectors fetch a snapshot from one system: `collect_github`, `collect_aws`, `collect_okta`.
- Checks are pure functions over a snapshot. They return `(passed, observed)` and do not make network calls. This makes each control easy to test with fixtures.
- A check that raises becomes an `error` record instead of aborting the run.
- The report writer is separate from collection and evaluation.
- Retries are limited to GitHub rate limits and transient server errors, with a cap on the wait time.
- Requests use explicit timeouts.

## Access and sensitivity

- GitHub and Okta collectors send GET requests only.
- The AWS collector uses IAM and CloudTrail read APIs, including `GenerateCredentialReport`. It does not change account settings.
- Tokens come from environment variables or CLI flags and are not written to evidence files.
- Evidence contains repository settings, IAM user names, key ages, Okta logins and factor metadata. Treat the bundle as sensitive audit data.

## Current limits

- The 16 controls are a baseline, not a mapping to SOC 2, ISO 27001 or another framework.
- The Okta collector makes one factors request per active user. That is fine for a small directory; a large directory should read the system log or use bulk exports.
- AWS policy inspection covers customer-managed local policies only. It does not yet scan inline policies, permission boundaries or attached AWS-managed policies.
- GitHub checks assume the token can read repository administration settings. A token without that access gets an `error` record.
- Evidence is checksummed but not signed.

## What I would add next

- More collectors: Google Workspace, Microsoft Entra ID, Terraform state and cloud asset inventory.
- Framework mappings that attach SOC 2 and ISO 27001 references to each control ID.
- SARIF and CSV output for existing security dashboards.
- Signed bundles and a small scheduler for continuous evidence collection.
- Snapshot fixtures recorded from live APIs so tests can replay real payloads.
