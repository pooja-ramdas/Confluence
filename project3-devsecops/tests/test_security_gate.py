import json
from datetime import date

from security_gate import evaluate


def write_inputs(tmp_path, vulnerability, exception):
    report = tmp_path / "trivy.json"
    policy = tmp_path / "exceptions.json"
    report.write_text(json.dumps({"Results": [{"Vulnerabilities": [vulnerability]}]}), encoding="utf-8")
    policy.write_text(json.dumps({"exceptions": exception}), encoding="utf-8")
    return report, policy


def test_high_finding_requires_exact_active_unfixed_exception(tmp_path):
    finding = {"Severity": "HIGH", "VulnerabilityID": "CVE-1", "PkgName": "pkg", "FixedVersion": ""}
    exception = [{"vulnerability_id": "CVE-1", "package": "pkg", "expires": "2027-02-01", "rationale": "No upstream fix."}]
    report, policy = write_inputs(tmp_path, finding, exception)
    assert evaluate(report, policy, today=date(2026, 12, 2)) == []


def test_new_high_finding_without_exception_fails(tmp_path):
    finding = {"Severity": "HIGH", "VulnerabilityID": "CVE-2", "PkgName": "pkg", "FixedVersion": ""}
    report, policy = write_inputs(tmp_path, finding, [])
    assert any("unexcepted" in error for error in evaluate(report, policy))


def test_expired_exception_fails(tmp_path):
    finding = {"Severity": "HIGH", "VulnerabilityID": "CVE-1", "PkgName": "pkg", "FixedVersion": ""}
    exception = [{"vulnerability_id": "CVE-1", "package": "pkg", "expires": "2026-12-01", "rationale": "No upstream fix."}]
    report, policy = write_inputs(tmp_path, finding, exception)
    assert any("expired" in error for error in evaluate(report, policy, today=date(2026, 12, 2)))


def test_exception_cannot_cover_finding_with_published_fix(tmp_path):
    finding = {"Severity": "HIGH", "VulnerabilityID": "CVE-1", "PkgName": "pkg", "FixedVersion": "2.0"}
    exception = [{"vulnerability_id": "CVE-1", "package": "pkg", "expires": "2027-02-01", "rationale": "Old rationale."}]
    report, policy = write_inputs(tmp_path, finding, exception)
    assert any("fix available" in error for error in evaluate(report, policy, today=date(2026, 12, 2)))
