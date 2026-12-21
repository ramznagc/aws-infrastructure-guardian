from src.security.s3_scanner import scan_s3_buckets


def _secure_bucket(**overrides):
    bucket = {
        "Name": "test-bucket",
        "PublicAccessBlock": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
        "PublicAccessBlockAccessible": True,
        "PolicyStatus": {"IsPublic": False},
        "PolicyStatusAccessible": True,
        "Policy": {"Statement": []},
        "PolicyAccessible": True,
        "Encryption": True,
        "EncryptionAccessible": True,
    }
    bucket.update(overrides)
    return bucket


def test_detects_public_bucket():
    bucket = _secure_bucket(PolicyStatus={"IsPublic": True})

    findings = scan_s3_buckets([bucket])

    assert any(finding.issue == "Public S3 bucket" for finding in findings)


def test_detects_disabled_public_access_block():
    bucket = _secure_bucket(
        PublicAccessBlock={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    )

    findings = scan_s3_buckets([bucket])

    assert any(
        finding.issue == "S3 public access block disabled"
        for finding in findings
    )


def test_detects_risky_bucket_policy():
    bucket = _secure_bucket(
        Policy={
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                }
            ]
        }
    )

    findings = scan_s3_buckets([bucket])

    assert any(
        finding.issue == "Risky S3 bucket policy"
        for finding in findings
    )


def test_detects_missing_bucket_encryption():
    bucket = _secure_bucket(Encryption=False)

    findings = scan_s3_buckets([bucket])

    assert any(
        finding.issue == "S3 bucket encryption disabled"
        for finding in findings
    )


def test_access_denied_public_access_block_is_not_reported_disabled():
    bucket = _secure_bucket(
        PublicAccessBlock={},
        PublicAccessBlockAccessible=False,
    )

    findings = scan_s3_buckets([bucket])
    issues = {finding.issue for finding in findings}

    assert "S3 public access block not verified" in issues
    assert "S3 public access block disabled" not in issues


def test_access_denied_policy_status_is_not_reported_as_private():
    bucket = _secure_bucket(
        PolicyStatus={},
        PolicyStatusAccessible=False,
    )

    findings = scan_s3_buckets([bucket])
    issues = {finding.issue for finding in findings}

    assert "S3 public exposure status not verified" in issues
    assert "Public S3 bucket" not in issues


def test_access_denied_bucket_policy_is_not_reported_as_safe():
    bucket = _secure_bucket(
        Policy={},
        PolicyAccessible=False,
    )

    findings = scan_s3_buckets([bucket])
    issues = {finding.issue for finding in findings}

    assert "S3 bucket policy not verified" in issues
    assert "Risky S3 bucket policy" not in issues


def test_access_denied_encryption_is_not_reported_disabled():
    bucket = _secure_bucket(
        Encryption=False,
        EncryptionAccessible=False,
    )

    findings = scan_s3_buckets([bucket])
    issues = {finding.issue for finding in findings}

    assert "S3 bucket encryption not verified" in issues
    assert "S3 bucket encryption disabled" not in issues


def test_unavailable_check_does_not_hide_other_real_findings():
    bucket = _secure_bucket(
        PublicAccessBlock={},
        PublicAccessBlockAccessible=False,
        Encryption=False,
        EncryptionAccessible=True,
    )

    findings = scan_s3_buckets([bucket])
    issues = {finding.issue for finding in findings}

    assert "S3 public access block not verified" in issues
    assert "S3 bucket encryption disabled" in issues
