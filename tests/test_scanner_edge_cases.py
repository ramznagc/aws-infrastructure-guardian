from src.security.ebs_scanner import scan_ebs_resources
from src.security.rds_scanner import scan_rds_instances
from src.security.s3_scanner import scan_s3_buckets


def test_s3_scanner_handles_missing_optional_sections_conservatively():
    findings = scan_s3_buckets([{"Name": "partial-bucket"}])

    assert {finding.issue for finding in findings} == {
        "S3 public access block disabled",
        "S3 bucket encryption disabled",
    }
    assert all(finding.resource_id == "partial-bucket" for finding in findings)


def test_s3_scanner_does_not_flag_fully_protected_bucket():
    findings = scan_s3_buckets([{
        "Name": "private-bucket",
        "PublicAccessBlock": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        "PolicyStatus": {"IsPublic": False},
        "Policy": {"Statement": []},
        "Encryption": True,
    }])

    assert findings == []


def test_ebs_scanner_reports_missing_snapshot_visibility_as_unknown():
    findings = scan_ebs_resources({
        "Volumes": [{"VolumeId": "vol-1", "Encrypted": True}],
        "Snapshots": [{"SnapshotId": "snap-1", "Encrypted": True}],
    })

    assert len(findings) == 1
    assert findings[0].resource_id == "snap-1"
    assert findings[0].issue == "EBS snapshot permissions not verified"
    assert findings[0].severity == "MEDIUM"


def test_ebs_scanner_handles_empty_and_partial_inventory():
    assert scan_ebs_resources({"Volumes": [], "Snapshots": []}) == []

    findings = scan_ebs_resources({
        "Volumes": [{"VolumeId": "vol-unknown"}],
    })

    assert len(findings) == 1
    assert findings[0].resource_id == "vol-unknown"
    assert findings[0].severity == "HIGH"


def test_rds_scanner_reports_missing_security_configuration():
    findings = scan_rds_instances([{"DBInstanceIdentifier": "partial-db"}])

    assert {finding.issue for finding in findings} == {
        "RDS storage encryption disabled",
        "RDS backup retention below 7 days",
        "RDS deletion protection disabled",
    }
    assert all(finding.resource_id == "partial-db" for finding in findings)


def test_rds_backup_retention_boundary_is_seven_days():
    assert scan_rds_instances([{
        "DBInstanceIdentifier": "baseline-db",
        "PubliclyAccessible": False,
        "StorageEncrypted": True,
        "BackupRetentionPeriod": 7,
        "DeletionProtection": True,
    }]) == []
