from src.reporting.html_report import write_html_report


def test_write_html_report_creates_parent_directory_and_summary(tmp_path):
    output = tmp_path / "nested" / "report.html"
    report = {
        "total_findings": 1,
        "severity_counts": {
            "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0,
        },
        "findings": [{
            "resource_id": "i-123",
            "issue": "Public IP assigned",
            "severity": "HIGH",
            "description": "Review network access",
        }],
        "compliance_results": {},
    }

    result = write_html_report(report, output)

    content = output.read_text(encoding="utf-8")
    assert result == output
    assert "<!doctype html>" in content
    assert "Total findings:" in content
    assert "i-123" in content
    assert "Public IP assigned" in content
    assert "HIGH" in content


def test_write_html_report_escapes_untrusted_finding_text(tmp_path):
    output = tmp_path / "report.html"
    report = {
        "total_findings": 1,
        "severity_counts": {"HIGH": 1},
        "findings": [{
            "resource_id": "<script>alert(1)</script>",
            "issue": "Unsafe <tag>",
            "severity": "HIGH",
            "description": "A & B",
        }],
    }

    write_html_report(report, output)
    content = output.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
    assert "Unsafe &lt;tag&gt;" in content
    assert "A &amp; B" in content


def test_write_html_report_handles_empty_findings(tmp_path):
    output = tmp_path / "empty.html"
    write_html_report({
        "total_findings": 0,
        "severity_counts": {},
        "findings": [],
    }, output)

    assert "No security findings were reported." in output.read_text(
        encoding="utf-8"
    )


def test_write_html_report_includes_compliance_results(tmp_path):
    output = tmp_path / "compliance.html"
    write_html_report({
        "total_findings": 0,
        "severity_counts": {},
        "findings": [],
        "compliance_results": {"missing_tags": ["Project"]},
    }, output)

    content = output.read_text(encoding="utf-8")
    assert "Compliance results" in content
    assert "Project" in content
