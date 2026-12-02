# SecureOps policy

## Scan and gate behavior

SecureOps uses Semgrep, Gitleaks, Trivy, and compiler diagnostics. Missing tools, timeouts, invalid output, and partial scans fail closed; they never produce a clean result. Repository scans exclude `.git`, build/cache directories, generated security reports, and `demo/security_fixtures`. Fixture-specific tests scan the controlled vulnerable examples directly.

The security workflow blocks on any Gitleaks finding, any CRITICAL/HIGH finding from source/dependency scanners, dependency audit failures, or incomplete scanner results. The container image is scanned for CRITICAL/HIGH vulnerabilities. Exact container package/CVE pairs with no fix published by Trivy may use a temporary exception in `project3-devsecops/policies/container_exceptions.json`; exceptions expire, remain visible in reports, fail once a fix is published, and cannot cover new or different packages. The gate rejects expired, stale, duplicate, or unreasoned exceptions. Reports are uploaded even when a gate fails.

## Remediation policy

READ_ONLY is the default CLI mode. APPROVAL_GATED runs may create proposals, but cannot apply them until an authenticated reviewer approves them. Application occurs in an isolated Git worktree and requires passing tests, complete rescans, and removal of the target finding. Failed validation rolls back the worktree. The agent never merges. High-risk findings, secrets, workflow/permission changes, deployments, and merges require human approval.

The current container report has exact package/CVE exceptions for Debian 13 findings with no fixed version reported by Trivy. They expire on 2027-02-01 and remain visible in the JSON artifact. A stale setuptools finding in the base image has an exception only when CI separately verifies the final runtime's installed version is at least Trivy's fixed version. The gate requires exact package and CVE matches, rejects fixable findings without runtime proof, and fails for expired or stale entries. New exceptions require documented justification and an expiration date.

## Untrusted pull requests

Pull request workflows use read-only repository permissions, disable persisted checkout credentials, and do not access deployment secrets. Agent runs in CI use READ_ONLY mode. No `pull_request_target` or agent-triggered workflow is used.
