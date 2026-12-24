import csv

from src.reporting.csv_report import write_csv_report


def test_csv_report_writes_headers_and_findings(tmp_path):
    data = {
        "findings": [
            {
                "resource_id": "i-123",
                "issue": "PUBLIC_IPV4",
                "severity": "MEDIUM",
                "description": "Instance has a public address",
            },
            {
                "resource_id": "db-1",
                "issue": "PUBLIC_RDS",
                "severity": "CRITICAL",
                "description": "Database is publicly accessible",
            },
        ]
    }
    output = tmp_path / "nested" / "report.csv"

    returned_path = write_csv_report(data, output)

    assert returned_path == output
    with output.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert rows == data["findings"]


def test_csv_report_writes_headers_for_empty_findings(tmp_path):
    output = tmp_path / "empty.csv"

    write_csv_report({"findings": []}, output)

    with output.open(encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        assert reader.fieldnames == [
            "resource_id", "issue", "severity", "description"
        ]
        assert list(reader) == []
