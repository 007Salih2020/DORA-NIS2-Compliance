# Executive Summary: Azure DevOps DORA / NIS2 Posture

- Organization: `https://dev.azure.com/example-org`
- Project: `payments-platform`
- Scan date: `2026-03-20T00:00:00Z`
- Findings: `3`

## Headline view

- high findings: 3

## Executive assessment

The sample posture indicates concentrated risk in protected-branch governance, pipeline secret handling, and production deployment controls. These findings are sufficient to justify immediate remediation planning before a broader rollout or audit readout.

## Top issues for immediate action

### 1. Protected branch lacks policy protection
- Severity: `high`
- Resource: `payments-api:main`
- Why it matters: A critical code branch can be updated without visible blocking policy coverage.

### 2. Potential hardcoded secret found in pipeline YAML
- Severity: `high`
- Resource: `prod-deploy`
- Why it matters: A production deployment secret appears to be embedded directly in pipeline code.

### 3. Production pipeline lacks visible approvals or checks
- Severity: `high`
- Resource: `prod-deploy`
- Why it matters: Production deployment can proceed without a visible approval checkpoint.

## Recommended action plan

1. Apply blocking branch policies to all production-bound branches.
2. Remove plaintext secrets from YAML and rotate exposed credentials.
3. Add environment approvals and checks to every production deployment path.
4. Repeat the scan after remediation and retain the evidence package for audit use.
