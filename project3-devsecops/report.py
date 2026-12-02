"""Run the real scanner suite and emit a machine-readable report."""
import argparse
import json
import sys
from pathlib import Path

from scanners.orchestrator import ScanOrchestrator
from tools.security_validator import validate_safe_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    repo = Path(args.repo).resolve(strict=True)
    target = validate_safe_path(".", str(repo))
    result = ScanOrchestrator().run_all(str(target), options={"exclude_dirs": [
        ".cache", "demo/security_fixtures", ".git", "build", "node_modules", ".venv", "security-reports"
    ]})
    report = {key: value for key, value in result.items() if key != "findings"}
    report["findings"] = [
        finding.model_dump() if hasattr(finding, "model_dump") else finding.dict()
        for finding in result["findings"]
    ]
    output = validate_safe_path(args.output, str(repo))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    blockers = []
    for finding in result["findings"]:
        severity = finding.severity.upper()
        if finding.scanner_name == "gitleaks" or severity in ("CRITICAL", "HIGH"):
            blockers.append("{} {} {}:{}".format(finding.scanner_name, severity, finding.file_path, finding.line_number or 0))
    if result["status"] != "SUCCESS":
        blockers.append("incomplete scanner run: {}".format(result["scanner_statuses"]))
    if blockers:
        print("Security gate failed:\n- " + "\n- ".join(blockers), file=sys.stderr)
        return 2
    print("Security gate passed: {} findings, all scanners complete.".format(result["total_findings_deduped"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
