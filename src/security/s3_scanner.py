from src.security.finding import SecurityFinding


def scan_s3_buckets(buckets):
    findings = []

    for bucket in buckets:
        bucket_name = bucket.get("Name", "unknown")

        # Each control is evaluated only when its API response was readable.
        # Missing accessibility flags default to True for backward-compatible
        # callers and unit-test fixtures that provide complete data directly.
        if bucket.get("PolicyStatusAccessible", True) is True:
            policy_status = bucket.get("PolicyStatus", {})
            if policy_status.get("IsPublic", False):
                findings.append(
                    SecurityFinding(
                        resource_id=bucket_name,
                        issue="Public S3 bucket",
                        severity="CRITICAL",
                        description=(
                            "S3 bucket is publicly accessible. "
                            "Review its access policy and permissions."
                        ),
                    )
                )
        else:
            findings.append(
                SecurityFinding(
                    resource_id=bucket_name,
                    issue="S3 public exposure status not verified",
                    severity="MEDIUM",
                    description=(
                        "Could not verify whether the S3 bucket is public. "
                        "Check the s3:GetBucketPolicyStatus permission."
                    ),
                )
            )

        if bucket.get("PublicAccessBlockAccessible", True) is True:
            public_access_block = bucket.get("PublicAccessBlock", {})
            protection_settings = [
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            ]
            protection_disabled = any(
                public_access_block.get(setting) is not True
                for setting in protection_settings
            )

            if protection_disabled:
                findings.append(
                    SecurityFinding(
                        resource_id=bucket_name,
                        issue="S3 public access block disabled",
                        severity="HIGH",
                        description=(
                            "One or more S3 Public Access Block settings "
                            "are disabled or missing."
                        ),
                    )
                )
        else:
            findings.append(
                SecurityFinding(
                    resource_id=bucket_name,
                    issue="S3 public access block not verified",
                    severity="MEDIUM",
                    description=(
                        "Could not read the bucket's Public Access Block "
                        "configuration. Check the "
                        "s3:GetPublicAccessBlock permission."
                    ),
                )
            )

        if bucket.get("PolicyAccessible", True) is True:
            bucket_policy = bucket.get("Policy", {})
            for statement in bucket_policy.get("Statement", []):
                principal = statement.get("Principal")
                effect = statement.get("Effect")

                if effect == "Allow" and principal == "*":
                    findings.append(
                        SecurityFinding(
                            resource_id=bucket_name,
                            issue="Risky S3 bucket policy",
                            severity="HIGH",
                            description=(
                                "Bucket policy grants access to all "
                                "principals. Review the policy."
                            ),
                        )
                    )
                    break
        else:
            findings.append(
                SecurityFinding(
                    resource_id=bucket_name,
                    issue="S3 bucket policy not verified",
                    severity="MEDIUM",
                    description=(
                        "Could not read the bucket policy. Check the "
                        "s3:GetBucketPolicy permission before treating "
                        "the bucket policy as safe."
                    ),
                )
            )

        if bucket.get("EncryptionAccessible", True) is True:
            if bucket.get("Encryption") is not True:
                findings.append(
                    SecurityFinding(
                        resource_id=bucket_name,
                        issue="S3 bucket encryption disabled",
                        severity="HIGH",
                        description=(
                            "S3 bucket does not have default encryption "
                            "enabled."
                        ),
                    )
                )
        else:
            findings.append(
                SecurityFinding(
                    resource_id=bucket_name,
                    issue="S3 bucket encryption not verified",
                    severity="MEDIUM",
                    description=(
                        "Could not verify the bucket's default encryption. "
                        "Check the s3:GetEncryptionConfiguration permission."
                    ),
                )
            )

    return findings
