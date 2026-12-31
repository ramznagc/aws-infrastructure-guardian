from datetime import datetime


REQUIRED_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
REQUIRED_FINDING_FIELDS = ("resource_id", "issue", "severity", "description")
REQUIRED_METADATA_FIELDS = ("generated_at", "region", "scanner")


def validate_report(report):
    """Validate the consolidated report shape before writing artifacts.

    Raises ValueError with a concise explanation when required report data is
    missing or inconsistent. Returns True for a valid report.
    """
    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    missing = {"schema_version", "total_findings", "severity_counts", "findings", "compliance_results", "scan_metadata"} - report.keys()
    if missing:
        raise ValueError(f"Report is missing required fields: {', '.join(sorted(missing))}.")

    if report["schema_version"] != "1.0":
        raise ValueError(f"Unsupported report schema_version: {report['schema_version']}.")

    findings = report["findings"]
    counts = report["severity_counts"]
    metadata = report["scan_metadata"]
    if not isinstance(findings, list):
        raise ValueError("Report findings must be a list.")
    if report["total_findings"] != len(findings):
        raise ValueError("Report total_findings does not match findings length.")
    if not isinstance(counts, dict) or any(severity not in counts for severity in REQUIRED_SEVERITIES):
        raise ValueError("Report severity_counts must include all severity levels.")

    actual_counts = {severity: 0 for severity in REQUIRED_SEVERITIES}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict) or any(field not in finding for field in REQUIRED_FINDING_FIELDS):
            raise ValueError(f"Finding at index {index} is missing required fields.")
        severity = str(finding["severity"]).upper()
        if severity not in actual_counts:
            raise ValueError(f"Finding at index {index} has unsupported severity: {severity}.")
        actual_counts[severity] += 1
    for severity, count in actual_counts.items():
        if counts[severity] != count:
            raise ValueError(f"Report severity count for {severity} is inconsistent.")

    if not isinstance(metadata, dict) or any(field not in metadata for field in REQUIRED_METADATA_FIELDS):
        raise ValueError("Report scan_metadata is missing required fields.")
    try:
        datetime.fromisoformat(metadata["generated_at"])
    except (TypeError, ValueError):
        raise ValueError("Report generated_at must be an ISO-8601 timestamp.") from None
    if not all(isinstance(metadata[field], str) and metadata[field] for field in ("region", "scanner")):
        raise ValueError("Report metadata region and scanner must be non-empty strings.")
    return True
