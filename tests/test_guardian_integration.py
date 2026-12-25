import json
from datetime import datetime

from src import guardian
from src.security.finding import SecurityFinding


def _finding(resource_id, issue):
    return SecurityFinding(
        resource_id=resource_id,
        issue=issue,
        severity="HIGH",
        description=f"Review {resource_id}",
    )


def test_guardian_runs_mocked_scanners_and_writes_consolidated_reports(
    monkeypatch, tmp_path
):
    region = "eu-central-1"
    calls = []
    finding_sources = (
        "s3",
        "ebs",
        "rds",
        "ec2",
        "imds",
        "security-groups",
        "vpc-flow-logs",
        "subnets",
        "iam",
    )
    findings = {
        source: [_finding(f"resource-{source}", f"ISSUE_{source.upper()}")]
        for source in finding_sources
    }

    def discovery(name, result):
        def fake(*args, **kwargs):
            calls.append((name, kwargs.get("region_name")))
            return result
        return fake

    monkeypatch.setattr(
        guardian, "scan_bucket_security",
        discovery("s3-discovery", [{"Name": "bucket-a"}]),
    )
    monkeypatch.setattr(
        guardian, "scan_ebs_security",
        discovery("ebs-discovery", {"Volumes": [], "Snapshots": []}),
    )
    monkeypatch.setattr(
        guardian, "scan_rds_security",
        discovery("rds-discovery", [{"DBInstanceIdentifier": "db-a"}]),
    )
    monkeypatch.setattr(
        guardian, "list_instances",
        discovery("ec2-discovery", [{"InstanceId": "i-a"}]),
    )
    monkeypatch.setattr(
        guardian, "list_security_groups",
        discovery("security-group-discovery", [{"GroupId": "sg-a"}]),
    )
    monkeypatch.setattr(
        guardian, "discover_vpc_flow_logs",
        discovery("vpc-discovery", {"Vpcs": [], "FlowLogs": []}),
    )
    monkeypatch.setattr(
        guardian, "list_subnets",
        discovery("subnet-discovery", [{"SubnetId": "subnet-a"}]),
    )

    scanner_bindings = (
        ("scan_s3_buckets", "s3"),
        ("scan_ebs_resources", "ebs"),
        ("scan_rds_instances", "rds"),
        ("scan_ec2_instances", "ec2"),
        ("scan_ec2_metadata_options", "imds"),
        ("scan_security_groups", "security-groups"),
        ("scan_vpc_flow_logs", "vpc-flow-logs"),
        ("scan_subnets", "subnets"),
        ("scan_iam_security", "iam"),
    )
    for function_name, source in scanner_bindings:
        monkeypatch.setattr(
            guardian,
            function_name,
            discovery(f"{source}-scanner", findings[source]),
        )

    json_path = tmp_path / "nested" / "security.json"
    html_path = tmp_path / "nested" / "security.html"
    csv_path = tmp_path / "nested" / "security.csv"

    guardian.main([
        "--region", region,
        "--output", str(json_path),
        "--html-output", str(html_path),
        "--csv-output", str(csv_path),
    ])

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["total_findings"] == len(finding_sources)
    assert {
        item["resource_id"] for item in report["findings"]
    } == {f"resource-{source}" for source in finding_sources}
    assert report["severity_counts"]["HIGH"] == len(finding_sources)
    metadata = report["scan_metadata"]
    assert metadata["region"] == region
    assert metadata["scanner"] == "AWS Infrastructure Guardian"
    datetime.fromisoformat(metadata["generated_at"])
    assert csv_path.exists()

    html = html_path.read_text(encoding="utf-8")
    assert "AWS Infrastructure Guardian" in html
    assert "resource-s3" in html
    assert "resource-iam" in html

    regional_calls = [
        region_name for name, region_name in calls
        if name.endswith("-discovery") or name == "iam-scanner"
    ]
    assert len(regional_calls) == 8
    assert all(region_name == region for region_name in regional_calls)


def test_guardian_handles_empty_inventory_and_writes_empty_reports(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(guardian, "scan_bucket_security", lambda **kwargs: [])
    monkeypatch.setattr(
        guardian, "scan_ebs_security",
        lambda **kwargs: {"Volumes": [], "Snapshots": []},
    )
    monkeypatch.setattr(guardian, "scan_rds_security", lambda **kwargs: [])
    monkeypatch.setattr(guardian, "list_instances", lambda **kwargs: [])
    monkeypatch.setattr(guardian, "list_security_groups", lambda **kwargs: [])
    monkeypatch.setattr(
        guardian, "discover_vpc_flow_logs",
        lambda **kwargs: {"Vpcs": [], "FlowLogs": []},
    )
    monkeypatch.setattr(guardian, "list_subnets", lambda **kwargs: [])

    for name in (
        "scan_s3_buckets",
        "scan_ebs_resources",
        "scan_rds_instances",
        "scan_ec2_instances",
        "scan_ec2_metadata_options",
        "scan_security_groups",
        "scan_subnets",
        "scan_iam_security",
    ):
        monkeypatch.setattr(guardian, name, lambda *args, **kwargs: [])

    json_path = tmp_path / "empty.json"
    html_path = tmp_path / "empty.html"
    csv_path = tmp_path / "empty.csv"

    guardian.main([
        "--output-path", str(json_path),
        "--html-output-path", str(html_path),
        "--csv-output", str(csv_path),
    ])

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["total_findings"] == 0
    assert report["findings"] == []
    assert report["scan_metadata"]["region"] == "boto3-default"
    assert csv_path.exists()
    assert "No security findings were reported." in html_path.read_text(
        encoding="utf-8"
    )
