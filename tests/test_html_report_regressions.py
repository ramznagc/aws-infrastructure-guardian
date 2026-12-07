from src.reporting.html_report import write_html_report


def test_html_report_escapes_compliance_content_and_unknown_severity(tmp_path):
    output = tmp_path / "report.html"
    write_html_report({
        "total_findings": 1,
        "severity_counts": {},
        "findings": [{
            "resource_id": "resource-1",
            "issue": "REVIEW",
            "severity": 'HIGH"><script>alert(1)</script>',
            "description": "Review",
        }],
        "compliance_results": {"note": "<img src=x onerror=alert(1)>"},
    }, output)

    content = output.read_text(encoding="utf-8")

    assert '<script>alert(1)</script>' not in content
    assert '<img src=x onerror=alert(1)>' not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
    assert "&lt;img src=x onerror=alert(1)&gt;" in content


def test_html_report_uses_empty_compliance_as_no_section(tmp_path):
    output = tmp_path / "report.html"
    write_html_report({
        "total_findings": 0,
        "severity_counts": {},
        "findings": [],
        "compliance_results": {},
    }, output)

    assert "Compliance results" not in output.read_text(encoding="utf-8")
