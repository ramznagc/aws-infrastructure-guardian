import csv
from pathlib import Path


FIELDNAMES = ("resource_id", "issue", "severity", "description")


def write_csv_report(data, output_path):
    """Write consolidated findings to a CSV file for spreadsheet/CI workflows."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8", newline="") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(data.get("findings", []))

    return path
