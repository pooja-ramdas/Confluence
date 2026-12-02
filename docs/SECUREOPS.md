# SecureOps policy

## Scan and gate behavior

SecureOps uses Semgrep, Gitleaks, Trivy, and compiler diagnostics. Missing tools, timeouts, invalid output, and partial scans fail closed; they never produce a clean result. Repository scans exclude `.git`, build/cache directories, generated security reports, and `demo/security_fixtures`. Fixture-specific tests scan the controlled vulnerable examples directly.

The security workflow blocks on any Gitleaks finding, any CRITICAL/HIGH finding from another scanner, dependency audit failures, or incomplete scanner results. The container image is scanned for CRITICAL/HIGH vulnerabilities. Reports are uploaded even when a gate fails.

## Remediation policy

READ_ONLY is the default CLI mode. APPROVAL_GATED runs may create proposals, but cannot apply them until an authenticated reviewer approves them. Application occurs in an isolated Git worktree and requires passing tests, complete rescans, and removal of the target finding. Failed validation rolls back the worktree. The agent never merges. High-risk findings, secrets, workflow/permission changes, deployments, and merges require human approval.

No CI security exceptions are configured. Any future exception must identify the finding/rule and owner, include a documented justification, and have an expiration date; expired exceptions fail the gate.

## Untrusted pull requests

Pull request workflows use read-only repository permissions, disable persisted checkout credentials, and do not access deployment secrets. Agent runs in CI use READ_ONLY mode. No `pull_request_target` or agent-triggered workflow is used.
