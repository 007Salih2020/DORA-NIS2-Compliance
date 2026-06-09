# DORA DevOps Scanner Report

- Scanner: `dora-devops-scanner 0.1.0`
- Scanned at: `2026-03-20T00:00:00Z`
- Azure DevOps org: `https://dev.azure.com/example-org`
- Azure DevOps project: `payments-platform`
- Sample data: `True`
- Total findings: `3`

## Summary

### By severity
- high: 3

### By status
- fail: 3

### By category
- repo_branch_governance: 1
- pipeline_and_secrets_governance: 2

## Findings

### 1. Protected branch lacks policy protection

- Check ID: `protected_branch_policy_missing`
- Severity: `high`
- Status: `fail`
- Category: `repo_branch_governance`
- Resource: `repository-branch / payments-api:main`

Repository main branch does not have a blocking Azure DevOps branch policy attached.

#### Raw evidence
- `Azure DevOps Policy Configurations API` via `_apis/policy/configurations`: No policy configuration matched refs/heads/main for repository payments-api.

#### Compliance mapping
- DORA `Article 9` | supporting | Protection and prevention: Protected branches support software integrity and change-control discipline for ICT systems.
- ISO 27001:2022 `8.32` | supporting | Change management: Protected branch workflows reinforce formal control of production-impacting changes.

### 2. Potential hardcoded secret found in pipeline YAML

- Check ID: `hardcoded_secret_detected`
- Severity: `high`
- Status: `fail`
- Category: `pipeline_and_secrets_governance`
- Resource: `yaml-pipeline / prod-deploy`

The release pipeline YAML includes a plaintext secret-like variable definition.

#### Raw evidence
- `Azure DevOps Git Items API` via `_apis/git/repositories/{repositoryId}/items`: Line 18: clientSecret appears to contain a plaintext secret value.

#### Compliance mapping
- DORA `Article 9` | supporting | Protection and prevention: Embedded credentials increase the exposure of critical ICT assets and deployment pipelines.
- ISO 27001:2022 `8.24` | supporting | Use of cryptography: Hardcoded plaintext secrets weaken confidential handling of credentials and keys.

#### AI-generated enrichment
AI-generated content below supplements the deterministic scan evidence and is not source-of-truth.

- Risk: Plaintext credentials in pipeline code increase the chance of credential theft and unauthorized deployment activity.
- Remediation: Move the secret to Azure Key Vault or a protected Azure DevOps secret variable and rotate the exposed value.
- Auditor summary: The YAML scan flagged a secret-like key on line 18 with a visible plaintext value.
- Management summary: A production deployment secret appears to be embedded directly in pipeline code.

### 3. Production pipeline lacks visible approvals or checks

- Check ID: `production_approvals_missing`
- Severity: `high`
- Status: `fail`
- Category: `pipeline_and_secrets_governance`
- Resource: `yaml-pipeline / prod-deploy`

A production deployment environment is referenced but no checks or approvals were returned.

#### Raw evidence
- `Azure DevOps Checks API` via `_apis/pipelines/checks/configurations`: environment=production and checkCount=0

#### Compliance mapping
- DORA `Article 6` | supporting | ICT risk management framework: Production approvals are a supporting governance control over high-impact changes.
- ISO 27001:2022 `8.32` | direct | Change management: Missing production approvals directly weakens controlled change deployment.
