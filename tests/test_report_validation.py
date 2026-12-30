import pytest

from src.reporting.validation import validate_report


def valid_report():
    return {
        "schema_version": "1.0",
        "total_findings": 1,
        "severity_counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
        "findings": [{"resource_id": "i-123", "issue": "REVIEW", "severity": "HIGH", "description": "Review resource"}],
        "compliance_results": {},
        "scan_metadata": {"generated_at": "2026-01-01T00:00:00+00:00", "region": "eu-central-1", "scanner": "AWS Infrastructure Guardian"},
    }


def test_validate_report_accepts_consistent_report():
    assert validate_report(valid_report()) is True


@pytest.mark.parametrize("mutation, message", [
    (lambda report: report.update(schema_version="2.0"), "Unsupported report schema_version"),
    (lambda report: report.pop("schema_version"), "schema_version"),
    (lambda report: report.update(total_findings=2), "total_findings"),
    (lambda report: report["severity_counts"].update(HIGH=0), "severity count"),
    (lambda report: report["findings"][0].update(severity="UNKNOWN"), "unsupported severity"),
    (lambda report: report["scan_metadata"].update(generated_at="not-a-date"), "ISO-8601"),
    (lambda report: report.pop("scan_metadata"), "scan_metadata"),
])
def test_validate_report_rejects_invalid_report(mutation, message):
    report = valid_report()
    mutation(report)
    with pytest.raises(ValueError, match=message):
        validate_report(report)


def test_validate_report_rejects_non_dictionary():
    with pytest.raises(ValueError, match="dictionary"):
        validate_report([])
