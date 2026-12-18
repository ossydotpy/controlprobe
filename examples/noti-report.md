# Control evidence report

Generated: 2026-12-18T14:10:29Z
Tool: controlprobe 0.1.0

## Summary

| Status | Count |
| --- | --- |
| PASS | 1 |
| FAIL | 6 |
| ERROR | 0 |
| SKIP | 0 |
| TOTAL | 7 |

## Sources

- github:ossydotpy/noti: {"branch": "main", "collected_at": "2026-12-18T14:10:29Z", "default_branch": "main"}

## Checks

| Control | Status | Source | Check | Observed |
| --- | --- | --- | --- | --- |
| GH-BRANCH-001 | FAIL | github:ossydotpy/noti | Default branch is protected | {"branch": "main", "protected": false, "repo": "ossydotpy/noti"} |
| GH-BRANCH-002 | FAIL | github:ossydotpy/noti | Pull requests require at least one approval | {"branch": "main", "protected": false, "repo": "ossydotpy/noti", "required_approving_review_count": null} |
| GH-BRANCH-003 | FAIL | github:ossydotpy/noti | Force pushes and branch deletion are blocked | {"allow_deletions": null, "allow_force_pushes": null, "branch": "main", "protected": false, "repo": "ossydotpy/noti"} |
| GH-BRANCH-004 | FAIL | github:ossydotpy/noti | Branch protection applies to administrators | {"branch": "main", "enforce_admins": null, "protected": false, "repo": "ossydotpy/noti"} |
| GH-SEC-001 | FAIL | github:ossydotpy/noti | Secret scanning is enabled | {"repo": "ossydotpy/noti", "secret_scanning": "disabled"} |
| GH-SEC-002 | FAIL | github:ossydotpy/noti | Dependabot security updates are enabled | {"dependabot_security_updates": "disabled", "repo": "ossydotpy/noti"} |
| GH-ACTIONS-001 | PASS | github:ossydotpy/noti | Default workflow token permissions are read-only | {"can_approve_pull_request_reviews": false, "default_workflow_permissions": "read", "repo": "ossydotpy/noti"} |

## Failed checks

### GH-BRANCH-001: Default branch is protected

- Source: github:ossydotpy/noti
- Expected: Branch protection is enabled on the default branch.
- Remediation: Enable branch protection for the default branch in repository settings.

### GH-BRANCH-002: Pull requests require at least one approval

- Source: github:ossydotpy/noti
- Expected: Pull requests require at least one approving review before merge.
- Remediation: Require pull request reviews with a minimum of one approving review.

### GH-BRANCH-003: Force pushes and branch deletion are blocked

- Source: github:ossydotpy/noti
- Expected: Force pushes and deletions are disabled on the default branch.
- Remediation: Disable force pushes and branch deletion in branch protection settings.

### GH-BRANCH-004: Branch protection applies to administrators

- Source: github:ossydotpy/noti
- Expected: Administrators are subject to the default branch protection rules.
- Remediation: Enable the enforce administrators option on the default branch protection rule.

### GH-SEC-001: Secret scanning is enabled

- Source: github:ossydotpy/noti
- Expected: GitHub secret scanning is enabled for the repository.
- Remediation: Enable secret scanning in the repository code security settings.

### GH-SEC-002: Dependabot security updates are enabled

- Source: github:ossydotpy/noti
- Expected: Dependabot security updates are enabled for the repository.
- Remediation: Enable Dependabot security updates in the repository code security settings.
