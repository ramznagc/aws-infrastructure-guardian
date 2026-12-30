# AWS Infrastructure Guardian

A Python and Boto3 learning project for discovering AWS resources and identifying selected infrastructure security risks. The repository contains AWS access modules, security scanners, finding/reporting components, Terraform material, a Dockerfile and automated tests.

> **Project status:** This is an evolving portfolio project. The README describes capabilities present in the repository and commit history; it is not a claim of a certified compliance product or production security service.

## Current security checks

- **IAM user security**
  - Users without MFA
  - High-privilege managed policies such as `AdministratorAccess` and `PowerUserAccess`
  - Directly attached and inline policies requiring review
  - Active access keys older than 90 days
- **EBS security**
  - Unencrypted EBS volumes and snapshots
  - Publicly shared snapshots
  - Snapshot permissions that could not be verified
- **S3 security**
  - S3 bucket discovery and security scanning
- **RDS security**
  - Publicly accessible database instances
  - Storage encryption disabled
  - Automated backup retention below 7 days
  - Deletion protection disabled
- **EC2 instance security**
  - Instances with a public IPv4 address (MEDIUM)
  - Instances that allow IMDSv1 because IMDSv2 is not enforced (HIGH)
- **EC2 security groups**
  - SSH (TCP/22) exposed to all IPv4 or IPv6 addresses (HIGH)
  - Unrestricted protocol access exposed to all IPv4 or IPv6 addresses (HIGH)
- **VPC network visibility**
  - VPCs without an active Flow Log delivering records successfully (MEDIUM)
- **Subnet network configuration**
  - Subnets configured to automatically assign public IPv4 addresses at launch (MEDIUM)

Findings include resource identifiers, issue descriptions and severity levels, then flow into consolidated JSON and HTML reports. A public IP or automatic public-IP assignment is a network-exposure signal, not proof that an instance is reachable: effective reachability also depends on subnet routing, security groups and network ACLs.

## Architecture

```text
AWS Account
   |
   +-- Boto3 discovery
   |      +-- IAM
   |      +-- EC2 instances / security groups
   |      +-- VPCs / Flow Logs / subnets
   |      +-- EBS volumes / snapshots
   |      +-- S3 buckets
   |      +-- RDS DB instances
   |
   +-- Security scanners
   +-- Consolidated findings
   +-- Summary and JSON / HTML reporting
```

## Technology

- Python and Boto3 / Botocore
- Pytest-style unit tests with mocked AWS clients
- Docker
- Terraform material in `terraform/`
- GitHub Actions CI

## Run locally

1. Clone the repository:
   ```bash
   git clone https://github.com/ramznagc/aws-infrastructure-guardian.git
   cd aws-infrastructure-guardian
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   ```
   On Windows PowerShell: `\.venv\Scripts\Activate.ps1`
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Configure AWS credentials using a secure local profile, environment or attached IAM role. Never put access keys in source code or commit them.
5. Run the Guardian:
   ```bash
   # Use the AWS region configured in your Boto3 profile/environment
   python -m src.guardian

   # Override region and both report destinations
   python -m src.guardian --region eu-central-1 \
     --output reports/eu-central-1.json \
     --html-output reports/eu-central-1.html

   # The output path aliases are also supported
   python -m src.guardian --output-path artifacts/security.json \
     --html-output-path artifacts/security.html
   ```

The `--region` option applies to regional services such as EC2, EBS, RDS and S3. IAM is a global service; the region does not scope IAM users. If omitted, Boto3's normal region configuration is used. Both report directories are created automatically when needed.

## IAM read permissions

For the IAM user checks, grant the scanning identity only these read/list actions (for example, in a dedicated policy): `iam:ListUsers`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, and `iam:ListAccessKeys`. These permissions inspect user inventory, MFA device presence, attached/inline policy names, and access-key metadata; this scanner does not retrieve policy documents or secret access-key material. IAM is account-global.

If IAM discovery or a user's detail request returns an AWS API/client error (including access denied or throttling), the report includes an `IAM_SCAN_INCOMPLETE` MEDIUM finding instead of treating missing data as secure. A per-user failure does not stop inspection of other users. Grant the missing read permissions or retry after transient errors.

## Reports

Every run writes a machine-readable JSON report and a self-contained HTML report by default:

- `reports/security_report.json`
- `reports/security_report.html`

The HTML report includes total findings, severity counts, resource IDs, issue descriptions and any compliance results included in the report data. It uses no external JavaScript, CSS or CDN dependencies. Open the HTML file in a browser to review the scan output.

## Tests

Run the test suite with:

```bash
pytest
```

AWS API calls in unit tests are mocked. The scanner is read-only: it discovers configuration and does not create, modify or delete AWS resources.

## Security principles

- Prefer IAM roles and least-privilege permissions.
- Do not commit AWS access keys, secret values, local environment files or Terraform state.
- Treat access-denied responses as incomplete visibility, not proof that a resource is safe.
- Review findings before making remediation changes.
- Run scans only against accounts where you have explicit authorization.

## Day 18 — RDS security scanner

The RDS discovery layer uses the `describe_db_instances` paginator. Checks cover public accessibility (CRITICAL), disabled storage encryption (HIGH), backup retention below 7 days (MEDIUM), and disabled deletion protection (MEDIUM).

## Day 19 — EC2 security-group scanner integration

The EC2 discovery layer retrieves security groups with the `describe_security_groups` paginator. The Guardian reports SSH exposed to `0.0.0.0/0` or `::/0`, and unrestricted protocol rules exposed to those ranges (HIGH).

## Day 20 — EC2 instance security scanner integration

EC2 instance discovery uses the `describe_instances` paginator to collect instances across all response pages. The Guardian flags instances with a public IPv4 address (MEDIUM).

A public IP alone does not establish that an instance is reachable from the internet; subnet routes, security-group rules and network ACLs also determine effective reachability. This check is an inventory signal for review, not a definitive exposure verdict.

## Day 21 — EC2 Instance Metadata Service security

EC2 discovery captures the instance metadata `HttpTokens` setting. The Guardian reports instances where the value is `optional`, meaning IMDSv1 is permitted and IMDSv2 is not enforced (HIGH). Instances configured with `required` are not flagged. Missing metadata settings are treated as unknown rather than assumed vulnerable.

## Day 22 — VPC Flow Logs coverage

The VPC discovery layer uses paginated `describe_vpcs` and `describe_flow_logs` calls. Each discovered VPC is checked for at least one Flow Log whose status is `ACTIVE` and delivery status is `SUCCESS`. VPCs without a healthy Flow Log are reported as MEDIUM because network traffic visibility may be incomplete.

This check evaluates Flow Log configuration and delivery status only; it does not inspect log contents or create Flow Logs. Unit tests mock EC2 clients and require no live AWS credentials.

## Day 23 — Subnet public IPv4 assignment review

The VPC discovery module uses the paginated `describe_subnets` API to inspect subnet settings. Subnets with `MapPublicIpOnLaunch=true` are reported as MEDIUM because instances launched there may automatically receive a public IPv4 address.

This is a configuration signal, not a definitive internet-reachability verdict. Route tables, security groups and network ACLs still determine effective reachability. The check is read-only and does not change subnet attributes.

## Day 24 — CLI region and report output options

The command-line interface accepts `--region` to select the AWS region used by regional scanners and `--output` (or `--output-path`) to choose where the JSON report is written. If no region is supplied, Boto3's configured default is used. IAM remains account-global and is not scoped by region.

## Day 25 — HTML security reporting

The Guardian now generates a self-contained HTML report alongside JSON. The report presents total findings, severity counters, resource identifiers, issue descriptions and optional compliance results. Use `--html-output` (or `--html-output-path`) to choose its destination. Dynamic report values are HTML-escaped before rendering.

## Release readiness

The project is prepared as a portfolio and learning tool. Before using it against an AWS account, review the scanner scope, grant only the documented read/list permissions, and confirm the account and region are authorized for inspection. Findings are configuration signals for human review, not automatic remediation instructions or a certification of compliance.

## Author

Ramazan Agac · [GitHub](https://github.com/ramznagc)


## Day 26 — IAM permissions and error handling

The IAM scanner now records incomplete visibility when account-wide or per-user IAM read calls fail. Per-user failures do not stop the remaining users from being checked. Incomplete scans are emitted as MEDIUM `IAM_SCAN_INCOMPLETE` findings and must not be interpreted as clean results.

The minimum IAM read actions used by the current user checks are `iam:ListUsers`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, and `iam:ListAccessKeys`. No IAM permissions are changed by the scanner.


## Day 27 — Test coverage and regression cases

Expanded the automated test suite with regression coverage for finding validation, severity normalization, consolidated report counts, compliance data, JSON output paths, and HTML escaping. Added scanner edge cases for incomplete S3/EBS/RDS data, secure configurations, unknown snapshot visibility, and the seven-day RDS backup-retention boundary.

The new tests use local temporary directories and mocked or in-memory data. They do not require AWS credentials and do not create or modify AWS resources.

## Day 28 — Guardian orchestration integration tests

Added mocked integration tests for the full Guardian command-line workflow. The tests exercise the scanner orchestration, verify that the selected region is passed to regional discovery and IAM scanning, and confirm that findings from the scanners are consolidated into JSON and HTML reports. An empty-inventory scenario verifies that both report formats are still generated with zero findings.

All AWS discovery boundaries are mocked. The tests use temporary local report paths and do not require AWS credentials or create, modify, or delete AWS resources.

## Day 29 — Docker runtime and packaging

The Docker image now installs only the runtime dependency set from `requirements-runtime.txt`, runs the Guardian as an unprivileged `guardian` user, and starts it through the package entry point (`python -m src.guardian`). The `.dockerignore` file keeps tests, Terraform working files, reports, local environments, AWS credential directories, and common secret/key files out of the build context.

Build the image from the repository root:

```bash
docker build -t aws-infrastructure-guardian:local .
```

On Linux or macOS, run a scan using your existing local AWS profile without copying credentials into the image:

```bash
mkdir -p reports
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/home/guardian \
  -e AWS_PROFILE=default \
  -e AWS_REGION=eu-central-1 \
  -v "$HOME/.aws:/home/guardian/.aws:ro" \
  -v "$PWD/reports:/app/reports" \
  aws-infrastructure-guardian:local \
  --region eu-central-1
```

Replace `default` with the profile you have configured. The AWS configuration directory is mounted read-only and remains on the host; the reports directory is mounted for output. Ensure the host reports directory is writable by the UID/GID passed to Docker. The container performs the same read-only inventory checks as the local CLI; it does not provision or remediate AWS resources.

The Docker build does not include test tooling. Run the full test suite on the host with `python -m pytest`; the CI workflow separately builds the Docker image.

## Day 30 — Final validation and v1.0 readiness

Completed the first 30-day implementation cycle with scanner coverage for IAM, S3, EBS, RDS, EC2, security groups, VPC Flow Logs and subnet public-IP assignment; consolidated JSON and HTML reporting; CLI region/output options; mocked scanner and orchestration regression tests; and a hardened Docker runtime.

The Day 30 review also corrected the Docker packaging regression assertion so it matches the non-root ownership-aware source copy in the Dockerfile. The project is considered a v1.0 portfolio milestone, not a claim of production certification. Review the open pull requests and their CI checks, merge the stacked changes in dependency order, and run the complete CI workflow on the resulting main branch before creating a release tag.

Final verification commands:

```bash
python -m pip install -r requirements.txt
python -m pytest -v
docker build -t aws-infrastructure-guardian:local .
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

These commands validate local tests, image construction and Terraform configuration. Running the scanner against AWS is a separate, explicitly authorized read-only operation; no live AWS scan is required for CI.


## Day 31 — CI-friendly severity threshold

The CLI accepts optional `--fail-on-severity` (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`). When any finding meets or exceeds the selected threshold, the scan still writes both JSON and HTML reports, then exits with status `1`; otherwise it exits with status `0`. Severity ranking is `LOW < MEDIUM < HIGH < CRITICAL`. Without the option, the CLI preserves its normal successful exit status regardless of findings.

Example for a pipeline that should fail on HIGH or CRITICAL findings:

```bash
python -m src.guardian --region eu-central-1 --fail-on-severity HIGH
```

This supports CI gating while retaining reports for investigation. The behavior is covered by local unit tests and does not require AWS credentials.


## Day 32 — CSV security report export

The Guardian now emits a third consolidated report format: CSV, suitable for spreadsheet review and downstream CI processing. By default it is written to `reports/security_report.csv`; override the destination with `--csv-output`. Each row contains `resource_id`, `issue`, `severity`, and `description`. The CSV contains the findings only (including a header row for an empty scan); JSON and HTML output remain available.

Example:

```bash
python -m src.guardian --region eu-central-1 \
  --output reports/security.json \
  --html-output reports/security.html \
  --csv-output reports/security.csv
```

Tests use local temporary files and do not require AWS credentials.


## Day 33 — Scan report metadata

Each consolidated report now includes a `scan_metadata` object with a UTC ISO-8601 `generated_at` timestamp, the selected `region` (or `boto3-default` when omitted), and the scanner name. The metadata is included consistently in JSON, HTML, and CSV workflows' shared report data; CSV remains a findings-row export. This helps identify when and where a report was produced when reviewing or archiving scan artifacts.

Mocked Guardian integration tests verify explicit and default region metadata and timestamp parseability. No AWS credentials or live scans are required.


## Day 34 — Consolidated report schema validation

Before report artifacts are written, the Guardian validates the consolidated report structure: required top-level fields, finding fields, supported severity values, total and severity counters, and scan metadata including an ISO-8601 timestamp. Invalid or inconsistent report data raises a clear `ValueError` rather than producing malformed JSON, HTML or CSV artifacts. Unit tests cover valid reports and common schema inconsistencies; they use local data and do not require AWS credentials or live scans.


## Day 35 — Report schema versioning

Consolidated JSON report data now includes a `schema_version` field (`1.0`). The report validator requires this field and rejects unsupported versions with a clear error, making the report structure explicit for downstream consumers and future compatibility changes. Tests cover accepted version `1.0`, missing version, and unsupported version values. Test cases use local data and do not require AWS credentials or live scans.
