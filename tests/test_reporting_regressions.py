import json

import pytest

from src.reporting.json_report import write_json_report
from src.reporting.summary import build_report
from src.security.finding import SecurityFinding


def test_security_finding_normalizes_severity():
    finding = SecurityFinding(
        resource_id="bucket-a",
        issue="PUBLIC_ACCESS",
        severity="high",
        description="Review public access",
    )

    assert finding.severity == "HIGH"


@pytest.mark.parametrize(
    "resource_id,issue,severity",
    [
        (" ", "ISSUE", "HIGH"),
        ("resource", " ", "HIGH"),
        ("resource", "ISSUE", "INFO"),
    ],
)
def test_security_finding_rejects_invalid_required_fields(
    resource_id, issue, severity
):
    with pytest.raises(ValueError):
        SecurityFinding(
            resource_id=resource_id,
            issue=issue,
            severity=severity,
            description="Invalid finding",
        )


def test_build_report_counts_all_severities_and_preserves_finding_data():
    findings = [
        SecurityFinding("r1", "ISSUE_1", "critical", "Critical issue"),
        SecurityFinding("r2", "ISSUE_2", "HIGH", "High issue"),
        SecurityFinding("r3", "ISSUE_3", "medium", "Medium issue"),
        SecurityFinding("r4", "ISSUE_4", "low", "Low issue"),
    ]

    report = build_report(findings)

    assert report["total_findings"] == 4
    assert report["severity_counts"] == {
        "CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1,
    }
    assert report["findings"][0] == {
        "resource_id": "r1",
        "issue": "ISSUE_1",
        "severity": "CRITICAL",
        "description": "Critical issue",
    }
    assert report["compliance_results"] == {}


def test_build_report_preserves_compliance_results():
    compliance = {"missing_tags": ["Owner"], "checked_resources": 3}

    report = build_report([], compliance_results=compliance)

    assert report["total_findings"] == 0
    assert report["severity_counts"] == {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
    }
    assert report["compliance_results"] == compliance


def test_write_json_report_creates_nested_directory_and_round_trips(tmp_path):
    output = tmp_path / "nested" / "reports" / "security.json"
    payload = {
        "total_findings": 1,
        "findings": [{"resource_id": "r-1", "description": "Café"}],
    }

    result = write_json_report(payload, output)

    assert result == output
    assert json.loads(output.read_text(encoding="utf-8")) == payload
