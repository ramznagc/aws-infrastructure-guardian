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

Findings include resource identifiers, issue descriptions and severity levels, then flow into consolidated JSON, HTML and CSV reports. A public IP or automatic public-IP assignment is a network-exposure signal, not proof that an instance is reachable: effective reachability also depends on subnet routing, security groups and network ACLs.

## Reporting capabilities

The Guardian produces three report formats from consolidated scan data:

| Format | Default path | Purpose |
| --- | --- | --- |
| JSON | `reports/security_report.json` | Structured report for tools and downstream consumers |
| HTML | `reports/security_report.html` | Self-contained browser-readable summary |
| CSV | `reports/security_report.csv` | Findings export for spreadsheet review and pipelines |

The consolidated report includes scan metadata (UTC generation timestamp, selected region and scanner name), finding totals and severity counts. JSON reports carry `schema_version: "1.0"`; report data is validated before artifacts are written, and unsupported schema versions are rejected. CSV rows contain `resource_id`, `issue`, `severity` and `description`.

The CLI can also enforce a severity threshold with `--fail-on-severity`. If a finding meets or exceeds the selected level, report files are still written and the process exits with status `1`. Supported values are `CRITICAL`, `HIGH`, `MEDIUM` and `LOW`.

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
   +-- Validated JSON / HTML / CSV reporting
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

   # Override region and report destinations
   python -m src.guardian --region eu-central-1 \
     --output reports/eu-central-1.json \
     --html-output reports/eu-central-1.html \
     --csv-output reports/eu-central-1.csv

   # Fail the process for HIGH or CRITICAL findings, while retaining reports
   python -m src.guardian --region eu-central-1 --fail-on-severity HIGH
   ```

The `--region` option applies to regional services such as EC2, EBS, RDS and S3. IAM is a global service; the region does not scope IAM users. If omitted, Boto3's normal region configuration is used. Report directories are created automatically when needed.

## IAM read permissions

For the IAM user checks, grant the scanning identity only these read/list actions (for example, in a dedicated policy): `iam:ListUsers`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, and `iam:ListAccessKeys`. These permissions inspect user inventory, MFA device presence, attached/inline policy names, and access-key metadata; this scanner does not retrieve policy documents or secret access-key material. IAM is account-global.

If IAM discovery or a user's detail request returns an AWS API/client error (including access denied or throttling), the report includes an `IAM_SCAN_INCOMPLETE` MEDIUM finding instead of treating missing data as secure. A per-user failure does not stop inspection of other users. Grant the missing read permissions or retry after transient errors.

## Reports

Every run writes JSON, HTML and CSV report artifacts by default:

- `reports/security_report.json`
- `reports/security_report.html`
- `reports/security_report.csv`

The HTML report is self-contained and includes total findings, severity counts, resource IDs, issue descriptions and any compliance results included in the report data. It uses no external JavaScript, CSS or CDN dependencies. Open the HTML file in a browser to review the scan output.

The consolidated report data is validated before writing. JSON includes schema version `1.0` and scan metadata; the CSV is a findings-row export with a header even when there are no findings. Use `--output`, `--html-output` and `--csv-output` to choose output destinations.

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

## Implementation milestones

### Day 18 — RDS security scanner
The RDS discovery layer uses the `describe_db_instances` paginator. Checks cover public accessibility (CRITICAL), disabled storage encryption (HIGH), backup retention below 7 days (MEDIUM), and disabled deletion protection (MEDIUM).

### Day 19 — EC2 security-group scanner integration
The EC2 discovery layer retrieves security groups with the `describe_security_groups` paginator. The Guardian reports SSH exposed to `0.0.0.0/0` or `::/0`, and unrestricted protocol rules exposed to those ranges (HIGH).

### Day 20 — EC2 instance security scanner integration
EC2 instance discovery uses the `describe_instances` paginator to collect instances across all response pages. The Guardian flags instances with a public IPv4 address (MEDIUM). A public IP alone does not establish that an instance is reachable from the internet; subnet routes, security-group rules and network ACLs also determine effective reachability.

### Day 21 — EC2 Instance Metadata Service security
EC2 discovery captures the instance metadata `HttpTokens` setting. The Guardian reports instances where the value is `optional`, meaning IMDSv1 is permitted and IMDSv2 is not enforced (HIGH). Instances configured with `required` are not flagged. Missing metadata settings are treated as unknown rather than assumed vulnerable.

### Day 22 — VPC Flow Logs coverage
The VPC discovery layer uses paginated `describe_vpcs` and `describe_flow_logs` calls. Each discovered VPC is checked for at least one Flow Log whose status is `ACTIVE` and delivery status is `SUCCESS`. VPCs without a healthy Flow Log are reported as MEDIUM because network traffic visibility may be incomplete. This check does not inspect log contents or create Flow Logs.

### Day 23 — Subnet public IPv4 assignment review
The VPC discovery module uses the paginated `describe_subnets` API to inspect subnet settings. Subnets with `MapPublicIpOnLaunch=true` are reported as MEDIUM because instances launched there may automatically receive a public IPv4 address. This is a configuration signal, not a definitive internet-reachability verdict.

### Day 24 — CLI region and report output options
The command-line interface accepts `--region` to select the AWS region used by regional scanners and `--output` (or `--output-path`) to choose where the JSON report is written. If no region is supplied, Boto3's configured default is used. IAM remains account-global and is not scoped by region.

### Day 25 — HTML security reporting
The Guardian generates a self-contained HTML report alongside JSON. The report presents total findings, severity counters, resource identifiers, issue descriptions and optional compliance results. Use `--html-output` (or `--html-output-path`) to choose its destination. Dynamic report values are HTML-escaped before rendering.

### Day 26 — IAM permissions and error handling
The IAM scanner records incomplete visibility when account-wide or per-user IAM read calls fail. Per-user failures do not stop the remaining users from being checked. Incomplete scans are emitted as MEDIUM `IAM_SCAN_INCOMPLETE` findings and must not be interpreted as clean results. No IAM permissions are changed by the scanner.

### Day 27 — Test coverage and regression cases
Expanded the automated test suite with regression coverage for finding validation, severity normalization, consolidated report counts, compliance data, JSON output paths, and HTML escaping. Added scanner edge cases for incomplete S3/EBS/RDS data, secure configurations, unknown snapshot visibility, and the seven-day RDS backup-retention boundary.

### Day 28 — Guardian orchestration integration tests
Added mocked integration tests for the full Guardian command-line workflow. The tests exercise scanner orchestration, verify region propagation to regional discovery and IAM scanning, and confirm findings are consolidated into JSON and HTML reports. An empty-inventory scenario verifies report generation with zero findings.

### Day 29 — Docker runtime and packaging
The Docker image installs the runtime dependency set from `requirements-runtime.txt`, runs as an unprivileged `guardian` user, and starts through `python -m src.guardian`. The `.dockerignore` file excludes tests, Terraform working files, reports, local environments, AWS credential directories and common secret/key files from the build context.

Build the image from the repository root:

```bash
docker build -t aws-infrastructure-guardian:local .
```

Mount an existing AWS configuration directory read-only and a host reports directory for output. Do not copy credentials into the image. The container performs the same read-only inventory checks as the local CLI; it does not provision or remediate AWS resources.

### Day 30 — Final validation and v1.0 readiness
Completed the first 30-day implementation cycle with scanner coverage for IAM, S3, EBS, RDS, EC2, security groups, VPC Flow Logs and subnet public-IP assignment; consolidated reporting; CLI options; mocked regression tests; and a hardened Docker runtime. The project is a v1.0 portfolio milestone, not a claim of production certification. Review stacked pull requests and CI checks, merge changes in dependency order, and run CI on the resulting main branch before creating a release tag.

### Day 31 — CI-friendly severity threshold
The CLI accepts optional `--fail-on-severity` (`CRITICAL`, `HIGH`, `MEDIUM` or `LOW`). When any finding meets or exceeds the selected threshold, the scan still writes reports and exits with status `1`; otherwise it exits with status `0`. Severity ranking is `LOW < MEDIUM < HIGH < CRITICAL`.

### Day 32 — CSV security report export
The Guardian emits a consolidated CSV report at `reports/security_report.csv` by default; override the destination with `--csv-output`. Each row contains `resource_id`, `issue`, `severity` and `description`. The CSV contains findings only and includes a header row for an empty scan.

### Day 33 — Scan report metadata
Each consolidated report includes a `scan_metadata` object with a UTC ISO-8601 `generated_at` timestamp, the selected `region` (or `boto3-default` when omitted), and the scanner name. CSV remains a findings-row export from the shared report data.

### Day 34 — Consolidated report schema validation
Before report artifacts are written, the Guardian validates the consolidated report structure: required top-level fields, finding fields, supported severity values, total and severity counters, and scan metadata including an ISO-8601 timestamp. Invalid or inconsistent report data raises a clear `ValueError` rather than producing malformed artifacts.

### Day 35 — Report schema versioning
Consolidated JSON report data includes `schema_version: "1.0"`. The report validator requires this field and rejects unsupported versions with a clear error, making the report structure explicit for downstream consumers and future compatibility changes. Tests cover accepted version `1.0`, missing version and unsupported version values.

## Release readiness

Before using the scanner against an AWS account, review the scanner scope, grant only the documented read/list permissions, and confirm the account and region are authorized for inspection. Findings are configuration signals for human review, not automatic remediation instructions or a certification of compliance.

## Author

Ramazan Agac · [GitHub](https://github.com/ramznagc)
