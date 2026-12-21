# AWS Infrastructure Guardian

**A read-only Python/Boto3 security scanner for selected AWS IAM, EBS, and S3 misconfigurations.**

[![CI](https://github.com/ramznagc/aws-infrastructure-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/ramznagc/aws-infrastructure-guardian/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![AWS](https://img.shields.io/badge/AWS-Boto3-FF9900?logo=amazonaws&logoColor=white)](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html)
[![Tests](https://img.shields.io/badge/Tests-Pytest-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Docker](https://img.shields.io/badge/Container-Docker-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![IaC](https://img.shields.io/badge/IaC-Terraform-844FBA?logo=terraform&logoColor=white)](https://developer.hashicorp.com/terraform)

AWS Infrastructure Guardian brings together resource discovery, focused security checks, and structured findings in one scan workflow. I built it to practice cloud security engineering with an emphasis on visibility, explainable results, and safe testing—not to make automatic changes to customer infrastructure.

> **Project scope:** This is an evolving portfolio and learning project, not a certified compliance platform or a production-managed security service. The checks below describe the implementation in this repository.

## What it checks

| Area | Checks currently represented in the code |
|---|---|
| IAM users | Users without MFA, high-privilege managed policies (including `AdministratorAccess` and `PowerUserAccess`), attached and inline policies for review, and active access keys older than 90 days |
| EBS | Unencrypted volumes and snapshots, publicly shared snapshots, and snapshot permissions that could not be verified |
| S3 | Public bucket status, all four S3 Block Public Access settings, bucket policies allowing the wildcard principal, and default bucket encryption |

Findings include resource context, a description, and a severity. The EBS checks, for example, classify missing encryption as high severity and public snapshots as critical. An inability to verify snapshot permissions is surfaced as a medium-severity finding rather than being treated as safe. S3 checks now follow the same principle: a denied read produces a medium-severity verification finding instead of a false “disabled” or “safe” conclusion.

## How it is structured

```text
AWS account
   |
   +--> AWS access / discovery (Boto3)
   |      +--> IAM users and policies
   |      +--> EBS volumes and snapshots
   |      +--> S3 buckets
   |
   +--> Security scanners
   |      +--> IAM scanner
   |      +--> EBS scanner
   |      +--> S3 scanner
   |
   +--> Finding model and scan orchestration
   |
   +--> Summary and JSON reporting
```

The code is organized so AWS API access, security rules, finding models, orchestration, and reporting have separate responsibilities. This makes individual rules easier to test and makes incomplete visibility explicit.

## Engineering practices

- **Read-only assessment:** The documented IAM checks use list/read operations; the scanner does not change IAM permissions.
- **Least privilege:** Use a dedicated IAM role or profile with only the permissions required for the checks you intend to run.
- **Honest scan results:** Access-denied responses are represented as incomplete visibility for the affected S3 checks. A failed check is not evidence that a resource is secure.
- **Automated tests:** Pytest tests use mocks and in-memory data to exercise scanner and reporting behavior without creating or changing AWS resources.
- **Container and IaC practice:** The repository includes a Dockerfile and Terraform material.
- **CI:** GitHub Actions runs the test suite, builds the Docker image, and validates Terraform.

## Technology

Python 3.12 · Boto3 · Botocore · Pytest · Docker · Terraform · GitHub Actions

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
├── .github/
│   └── workflows/
│       └── ci.yml
├── Dockerfile
└── requirements.txt
```

## Run locally

```bash
git clone https://github.com/ramznagc/aws-infrastructure-guardian.git
cd aws-infrastructure-guardian

python -m venv .venv
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1

pip install -r requirements.txt
python -m src.guardian
```

Configure AWS credentials through a secure AWS CLI profile, environment, or attached IAM role before running a scan. Never add access keys, secret values, local environment files, or Terraform state to the repository.

Run the automated tests:

```bash
pytest
```

The mocked test suite validates scanner logic and reporting without requiring live AWS resources. It is not a substitute for controlled integration testing in a dedicated AWS test account.

## Current implementation notes

- IAM scan failures are surfaced as a medium-severity `IAM_SCAN_INCOMPLETE` finding. A failure for one user does not prevent the scanner from continuing with other users.
- Current IAM read/list calls include `iam:ListUsers`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, and `iam:ListAccessKeys`.
- S3 checks distinguish an inaccessible control from a control confirmed to be disabled. The affected check is reported as a medium-severity verification finding.
- Regression tests cover finding validation, severity normalization, consolidated report counts, compliance data, JSON output paths, HTML escaping, and scanner edge cases, including S3 access-denied handling.
- The integration test layer exercises Guardian orchestration and consolidated reporting with mocked AWS discovery. Routine CI tests do not need AWS credentials and do not create or modify cloud resources.

## Safe usage

1. Run scans only in AWS accounts where you have explicit authorization.
2. Prefer IAM roles and least-privilege policies over long-lived access keys.
3. Treat denied API calls and unknown resource states as incomplete coverage.
4. Review findings in context before taking remediation action.
5. Keep credentials, secrets, and Terraform state out of Git.

## Why I built it

I wanted a hands-on way to connect Python development with practical AWS security concepts. The project has helped me work through AWS resource discovery, IAM and storage controls, error handling, test design, and the difference between a genuinely clean result and a scan that simply could not see everything.

---

**Author:** [Ramazan Agac](https://github.com/ramznagc)
