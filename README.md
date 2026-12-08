# AWS Infrastructure Guardian

A Python and Boto3 learning project for discovering AWS resources and identifying selected infrastructure security risks. The repository contains AWS access modules, security scanners, finding/reporting components, Terraform material, a Dockerfile and automated tests.

> **Project status:** This is an evolving portfolio project. The README describes capabilities present in the repository and commit history; it is not a claim of a certified compliance product or production security service.

## Current security checks

The implementation currently includes work on:

- **IAM user security**
  - Users without MFA
  - High-privilege managed policies such as `AdministratorAccess` and `PowerUserAccess`
  - Directly attached and inline policies requiring review
  - Active access keys older than 90 days
- **EBS security**
  - Unencrypted EBS volumes
  - Unencrypted EBS snapshots
  - Publicly shared snapshots
  - Snapshot permissions that could not be verified
- **S3 security**
  - S3 bucket discovery and security scanning are integrated into the guardian workflow. See `src/security/s3_scanner.py` and its tests for the current rule details.

Findings are represented with resource identifiers, issue descriptions and severity levels, then combined by the guardian entry point. The EBS scanner assigns high severity to missing encryption and critical severity to public snapshots; permission checks that cannot be verified are surfaced as medium severity.

## Architecture

```text
AWS Account
   |
   +-- Boto3 AWS access modules
   |      +-- IAM discovery
   |      +-- EBS volume / snapshot discovery
   |      +-- S3 discovery
   |
   +-- Security scanners
   |      +-- IAM scanner
   |      +-- EBS scanner
   |      +-- S3 scanner
   |
   +-- Security findings
   |
   +-- Summary / JSON reporting
```

## Technology

- Python
- Boto3 / Botocore
- Pytest-style unit tests with mocks
- Docker
- Terraform material in the `terraform/` directory
- GitHub repository and source control

## Repository layout

```text
.
├── src/
│   ├── aws/          # AWS API access and resource discovery
│   ├── security/     # Security checks and finding models
│   ├── reporting/    # Summary and JSON reporting
│   └── guardian.py   # Scan orchestration
├── tests/            # Automated tests
├── terraform/        # Infrastructure-as-Code material
├── Dockerfile
└── requirements.txt
```

The source tree and tests show the current implementation. The CI workflow is available in `.github/workflows/ci.yml`.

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

   On Windows PowerShell:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

3. Install the dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Configure AWS credentials using a secure local profile, environment or an attached IAM role. Do not put access keys in source code or commit them.

5. Run the guardian entry point from the repository root:

   \`\`\`bash
   python -m src.guardian
   \`\`\`

## Tests

The repository includes mocked tests for AWS API behavior and security rule evaluation. Run the test suite with:

```bash
pytest
```

Tests that mock AWS clients help validate scanner logic without requiring live AWS resources. They do not replace integration tests against a dedicated test account.

## Security principles

- Prefer IAM roles and least-privilege permissions.
- Do not commit AWS access keys, secret values, local environment files or Terraform state.
- Treat access-denied responses as incomplete visibility, not proof that a resource is safe.
- Review findings before making remediation changes.
- Run scans against accounts where you have explicit authorization.

## Day 26 — IAM permissions and error handling

The IAM scanner now reports incomplete visibility when account-wide or per-user IAM read calls fail. A failure for one user does not stop the remaining users from being checked. Incomplete scans produce a MEDIUM `IAM_SCAN_INCOMPLETE` finding and must not be interpreted as clean results.

The current IAM user checks use these read/list actions: `iam:ListUsers`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, and `iam:ListAccessKeys`. The scanner does not modify IAM permissions.

## Day 27 — Test coverage and regression cases

Expanded regression tests cover finding validation, severity normalization, consolidated report counts, compliance data, JSON output paths, and HTML escaping. Scanner edge cases cover incomplete S3/EBS/RDS data, secure configurations, unknown snapshot visibility, and the seven-day RDS backup-retention boundary.

These tests use local temporary directories and mocked or in-memory data. They do not require AWS credentials and do not create or modify AWS resources.

## Day 28 — Safe integration coverage

The integration test layer exercises Guardian orchestration and consolidated reporting with mocked AWS discovery and scanner responses. It verifies how region configuration and findings flow through the report pipeline without contacting AWS or requiring credentials.

Routine CI tests keep cloud access isolated: AWS clients and discovery boundaries are mocked, and report files are written to temporary test directories.

## Author

Ramazan Agac · [GitHub](https://github.com/ramznagc)
