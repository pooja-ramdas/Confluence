# SecureOps verified demonstration

The real scanner and agent run below used the isolated `demo/security_fixtures` directory. It did not put vulnerable examples into the production application code.

## Run record

- Agent run: `25da5713-d058-4f6d-9604-099a525d0a43`
- Started: 2026-12-02 07:04:46 UTC; completed: 07:06:34 UTC (108 seconds)
- Final state: `COMPLETED`; 25 deduplicated findings; 14 audited tool calls.
- Scanner results: Semgrep 2, Gitleaks 2, Trivy 19, compiler 2; all four scanners completed successfully. Deduplication/provenance is retained in the run database.
- Investigations: five findings investigated using the clearly labeled rule-based fallback. No AI provider credentials were configured; actual LLM use was zero (estimated budget accounting: 1,208 units).
- Remediation: proposal `244f2f84-41e9-4902-a56d-cf12c85739ec` was explicitly approved for the isolated fixture's CWE-134 format-string issue. The change ran in a dedicated worktree and passed its targeted GCC validation and complete changed-file rescan. The matching finding fell from 4 findings to 2; no new high severity finding was introduced.
- Result branch: `remediation/244f2f8441e9`, commit `d0841d2553f147b8d59bd7176ae1c509bd41f3a9`. No default-branch merge occurred.
- Review PR: [#1](https://github.com/pooja-ramdas/Confluence/pull/1), created for the same minimal fixture remediation from an earlier successful run. It is review-only; no merge was performed.

Two earlier validation attempts were rejected and rolled back; neither failed patch was retained. The final attempt above passed. This records observed agent outcomes, not a claim that every detected vulnerability is fixed: the fixture's separate CWE-120 `strcpy` finding remains.

## Reproduce

Install the pinned tools documented in [SECUREOPS.md](SECUREOPS.md), then run `python demo/secureops_demo.py` from the repository root. Scanner absence, timeout, invalid output, or incomplete scanning is reported as failure, never as a clean result. For an authorized local checkout, `python project3-devsecops/cli.py --help` documents the read-only default and approval-gated mode.

The run database and scanner caches are local execution artifacts and are intentionally not committed.
