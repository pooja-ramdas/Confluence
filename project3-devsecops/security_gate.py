"""Enforce container severity thresholds with exact, expiring exceptions."""

import argparse
import json
import sys
from datetime import date, timezone, datetime
from pathlib import Path
from typing import List, Optional


def evaluate(
    report_path: Path,
    exceptions_path: Path,
    today: Optional[date] = None,
    runtime_inventory_path: Optional[Path] = None,
) -> List[str]:
    today = today or datetime.now(timezone.utc).date()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    policy = json.loads(exceptions_path.read_text(encoding="utf-8"))
    runtime_packages = {}
    if runtime_inventory_path:
        runtime_packages = json.loads(runtime_inventory_path.read_text(encoding="utf-8")).get("packages", {})
    exceptions = {}
    errors = []
    for item in policy.get("exceptions", []):
        key = (item.get("vulnerability_id"), item.get("package"))
        if not all(key) or key in exceptions or not item.get("rationale"):
            errors.append(f"invalid or duplicate exception: {key}")
            continue
        try:
            expiry = date.fromisoformat(item["expires"])
        except (KeyError, TypeError, ValueError):
            errors.append(f"invalid exception expiry: {key}")
            continue
        if expiry <= today:
            errors.append(f"expired exception: {key} ({expiry})")
        exceptions[key] = {**item, "expiry": expiry, "used": False}

    for result in report.get("Results", []):
        for finding in result.get("Vulnerabilities", []):
            if finding.get("Severity") not in {"HIGH", "CRITICAL"}:
                continue
            key = (finding.get("VulnerabilityID"), finding.get("PkgName"))
            exception = exceptions.get(key)
            fixed_version = finding.get("FixedVersion")
            runtime_version = runtime_packages.get(key[1], "")
            runtime_is_fixed = False
            if fixed_version and runtime_version:
                try:
                    runtime_is_fixed = tuple(map(int, runtime_version.split("."))) >= tuple(map(int, fixed_version.split(".")))
                except ValueError:
                    runtime_is_fixed = False
            if fixed_version and not (
                exception
                and exception.get("minimum_runtime_version") == fixed_version
                and runtime_is_fixed
            ):
                errors.append(f"fix available for {key}: {fixed_version}")
            elif exception and exception["expiry"] > today:
                exception["used"] = True
            else:
                errors.append(f"unexcepted HIGH/CRITICAL finding: {key}")
    for key, item in exceptions.items():
        if not item["used"]:
            errors.append(f"stale exception must be removed: {key}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--exceptions", type=Path, required=True)
    parser.add_argument("--runtime-inventory", type=Path, required=True)
    args = parser.parse_args()
    errors = evaluate(args.report, args.exceptions, runtime_inventory_path=args.runtime_inventory)
    if errors:
        print("Container security gate failed:")
        print("\n".join(f"- {error}" for error in errors))
        return 1
    print("Container security gate passed; HIGH/CRITICAL findings are excepted or verified fixed in the runtime.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
