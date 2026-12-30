import argparse
import sys
from datetime import datetime, timezone

from src.aws.s3 import scan_bucket_security
from src.aws.ebs import scan_ebs_security
from src.aws.rds import scan_rds_security
from src.aws.ec2 import list_instances, list_security_groups
from src.aws.vpc import scan_vpc_flow_logs as discover_vpc_flow_logs, list_subnets
from src.security.s3_scanner import scan_s3_buckets
from src.security.ebs_scanner import scan_ebs_resources
from src.security.rds_scanner import scan_rds_instances
from src.security.iam_scanner import scan_iam_security
from src.security.scanner import scan_ec2_instances, scan_ec2_metadata_options
from src.security.security_group_scanner import scan_security_groups
from src.security.vpc_scanner import scan_vpc_flow_logs
from src.security.subnet_scanner import scan_subnets
from src.reporting.summary import build_report
from src.reporting.json_report import write_json_report
from src.reporting.html_report import write_html_report
from src.reporting.csv_report import write_csv_report
from src.reporting.validation import validate_report


DEFAULT_OUTPUT_PATH = "reports/security_report.json"
DEFAULT_HTML_OUTPUT_PATH = "reports/security_report.html"
DEFAULT_CSV_OUTPUT_PATH = "reports/security_report.csv"


def build_parser():
    """Build the command-line interface for an AWS Guardian scan."""
    parser = argparse.ArgumentParser(
        description="Read-only security inventory and configuration scan for AWS."
    )
    parser.add_argument(
        "--region",
        help="AWS region to scan (for example: eu-central-1). "
        "If omitted, the normal Boto3 region configuration is used.",
    )
    parser.add_argument(
        "--output",
        "--output-path",
        dest="output_path",
        default=DEFAULT_OUTPUT_PATH,
        help=f"Path for the JSON report (default: {DEFAULT_OUTPUT_PATH}).",
    )
    parser.add_argument(
        "--csv-output",
        default=DEFAULT_CSV_OUTPUT_PATH,
        help=f"Path for the CSV report (default: {DEFAULT_CSV_OUTPUT_PATH}).",
    )
    parser.add_argument(
        "--fail-on-severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        help="Exit with status 1 if any finding meets this severity or higher.",
    )
    parser.add_argument(
        "--html-output",
        "--html-output-path",
        dest="html_output_path",
        default=DEFAULT_HTML_OUTPUT_PATH,
        help=f"Path for the HTML report (default: {DEFAULT_HTML_OUTPUT_PATH}).",
    )
    return parser


SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def has_finding_at_or_above(findings, threshold):
    """Return whether any finding meets the requested severity threshold."""
    threshold_rank = SEVERITY_ORDER[threshold]
    return any(
        SEVERITY_ORDER.get(str(finding.severity).upper(), 0) >= threshold_rank
        for finding in findings
    )


def main(argv=None):
    args = build_parser().parse_args(argv)
    region_name = args.region
    print("AWS Infrastructure Guardian")
    print(f"Region: {region_name or 'Boto3 default'}")

    all_findings = []

    print("\nScanning S3 buckets...")
    bucket_details = scan_bucket_security(region_name=region_name)
    s3_findings = scan_s3_buckets(bucket_details)
    all_findings.extend(s3_findings)
    print(f"S3 buckets scanned: {len(bucket_details)}")
    print(f"S3 security findings: {len(s3_findings)}")

    print("\nScanning EBS volumes and snapshots...")
    ebs_resources = scan_ebs_security(region_name=region_name)
    ebs_findings = scan_ebs_resources(ebs_resources)
    all_findings.extend(ebs_findings)
    print(f"EBS volumes scanned: {len(ebs_resources['Volumes'])}")
    print(f"EBS snapshots scanned: {len(ebs_resources['Snapshots'])}")
    print(f"EBS security findings: {len(ebs_findings)}")

    print("\nScanning RDS DB instances...")
    rds_instances = scan_rds_security(region_name=region_name)
    rds_findings = scan_rds_instances(rds_instances)
    all_findings.extend(rds_findings)
    print(f"RDS instances scanned: {len(rds_instances)}")
    print(f"RDS security findings: {len(rds_findings)}")

    print("\nScanning EC2 instances...")
    ec2_instances = list_instances(region_name=region_name)
    ec2_instance_findings = scan_ec2_instances(ec2_instances)
    all_findings.extend(ec2_instance_findings)
    print(f"EC2 instances scanned: {len(ec2_instances)}")
    print(f"EC2 instance findings: {len(ec2_instance_findings)}")

    print("\nChecking EC2 Instance Metadata Service settings...")
    metadata_findings = scan_ec2_metadata_options(ec2_instances)
    all_findings.extend(metadata_findings)
    print(f"IMDSv2 configuration findings: {len(metadata_findings)}")

    print("\nScanning EC2 security groups...")
    security_groups = list_security_groups(region_name=region_name)
    security_group_findings = scan_security_groups(security_groups)
    all_findings.extend(security_group_findings)
    print(f"Security groups scanned: {len(security_groups)}")
    print(f"Security group findings: {len(security_group_findings)}")

    print("\nChecking VPC Flow Logs coverage...")
    vpc_resources = discover_vpc_flow_logs(region_name=region_name)
    vpc_findings = scan_vpc_flow_logs(vpc_resources)
    all_findings.extend(vpc_findings)
    print(f"VPCs scanned: {len(vpc_resources['Vpcs'])}")
    print(f"VPC Flow Logs findings: {len(vpc_findings)}")

    print("\nChecking subnet public IPv4 assignment settings...")
    subnets = list_subnets(region_name=region_name)
    subnet_findings = scan_subnets(subnets)
    all_findings.extend(subnet_findings)
    print(f"Subnets scanned: {len(subnets)}")
    print(f"Subnet configuration findings: {len(subnet_findings)}")

    # IAM is a global AWS service; the session region does not scope IAM resources.
    print("\nScanning IAM users...")
    iam_findings = scan_iam_security(region_name=region_name)
    all_findings.extend(iam_findings)
    print(f"IAM security findings: {len(iam_findings)}")

    report = build_report(all_findings)
    report["schema_version"] = "1.0"
    report["scan_metadata"] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "region": region_name or "boto3-default",
        "scanner": "AWS Infrastructure Guardian",
    }
    validate_report(report)
    print("\nSecurity Scan Summary")
    print("---------------------")
    print(f"Total findings: {report['total_findings']}")
    for severity, count in report["severity_counts"].items():
        print(f"{severity}: {count}")

    print("\nSecurity Findings")
    for finding in all_findings:
        print(f"[{finding.severity}] {finding.resource_id}: {finding.issue}")

    json_path = write_json_report(report, args.output_path)
    html_path = write_html_report(report, args.html_output_path)
    csv_path = write_csv_report(report, args.csv_output)
    print(f"\nJSON report saved to {json_path}")
    print(f"HTML report saved to {html_path}")
    print(f"CSV report saved to {csv_path}")

    if args.fail_on_severity and has_finding_at_or_above(
        all_findings, args.fail_on_severity
    ):
        print(f"\nFailing scan: findings at or above {args.fail_on_severity}.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
