from __future__ import annotations

from models import (
    AIEnrichment,
    EvidenceItem,
    Finding,
    FindingStatus,
    ResourceRef,
    ScanMetadata,
    ScanResult,
    Severity,
)


def sample_scan_result() -> ScanResult:
    findings = [
        Finding(
            check_id="protected_branch_policy_missing",
            title="Protected branch lacks policy protection",
            severity=Severity.high,
            status=FindingStatus.fail,
            category="repo_branch_governance",
            description="Repository main branch does not have a blocking Azure DevOps branch policy attached.",
            resource=ResourceRef(
                resource_type="repository-branch",
                identifier="repo-001:refs/heads/main",
                name="payments-api:main",
            ),
            evidence=[
                EvidenceItem(
                    source="Azure DevOps Policy Configurations API",
                    endpoint="_apis/policy/configurations",
                    detail="No policy configuration matched refs/heads/main for repository payments-api.",
                )
            ],
        ),
        Finding(
            check_id="minimum_reviewers_missing",
            title="Minimum PR reviewers are not sufficiently enforced",
            severity=Severity.high,
            status=FindingStatus.fail,
            category="repo_branch_governance",
            description="The minimum reviewers policy is set below the target threshold for a critical branch.",
            resource=ResourceRef(
                resource_type="repository-branch",
                identifier="repo-001:refs/heads/main",
                name="payments-api:main",
            ),
            evidence=[
                EvidenceItem(
                    source="Azure DevOps Policy Configurations API",
                    endpoint="_apis/policy/configurations",
                    detail="Detected minimumApproverCount=1 and isBlocking=True.",
                )
            ],
            ai_enrichment=AIEnrichment(
                model_name="gpt-4o-mini",
                risk_description="Single-reviewer pull requests increase the likelihood of unauthorized or weakly reviewed changes entering production.",
                remediation_recommendation="Raise the minimum reviewer count to two or more and block PR completion until the threshold is met.",
                auditor_evidence_summary="The branch policy response showed a blocking minimum-reviewer rule with minimumApproverCount set to 1.",
                management_summary="Critical code changes can be merged with insufficient peer review.",
            ),
        ),
        Finding(
            check_id="hardcoded_secret_detected",
            title="Potential hardcoded secret found in pipeline YAML",
            severity=Severity.high,
            status=FindingStatus.fail,
            category="pipeline_and_secrets_governance",
            description="The release pipeline YAML includes a plaintext secret-like variable definition.",
            resource=ResourceRef(
                resource_type="yaml-pipeline",
                identifier="pipeline-014",
                name="prod-deploy",
            ),
            evidence=[
                EvidenceItem(
                    source="Azure DevOps Git Items API",
                    endpoint="_apis/git/repositories/{repositoryId}/items",
                    detail="Line 18: clientSecret appears to contain a plaintext secret value.",
                )
            ],
        ),
        Finding(
            check_id="production_approvals_missing",
            title="Production pipeline lacks visible approvals or checks",
            severity=Severity.high,
            status=FindingStatus.fail,
            category="pipeline_and_secrets_governance",
            description="A production deployment environment is referenced but no checks or approvals were returned.",
            resource=ResourceRef(
                resource_type="yaml-pipeline",
                identifier="pipeline-014",
                name="prod-deploy",
            ),
            evidence=[
                EvidenceItem(
                    source="Azure DevOps Checks API",
                    endpoint="_apis/pipelines/checks/configurations",
                    detail="environment=production and checkCount=0",
                )
            ],
        ),
        Finding(
            check_id="high_privilege_assignment",
            title="High-privilege Azure DevOps assignment detected",
            severity=Severity.medium,
            status=FindingStatus.warn,
            category="identity_and_access_governance",
            description="A named identity is associated with Project Administrators and should be periodically revalidated.",
            resource=ResourceRef(
                resource_type="identity",
                identifier="alice@example.com",
                name="alice@example.com",
            ),
            evidence=[
                EvidenceItem(
                    source="Azure DevOps User Entitlements API",
                    endpoint="_apis/userentitlements",
                    detail="group=Project Administrators",
                )
            ],
        ),
        Finding(
            check_id="retention_configured",
            title="Build retention rules are configured",
            severity=Severity.info,
            status=FindingStatus.pass_,
            category="pipeline_and_secrets_governance",
            description="The build definition includes retention rules that support audit evidence preservation.",
            resource=ResourceRef(
                resource_type="build-definition",
                identifier="pipeline-002",
                name="build-api",
            ),
            evidence=[
                EvidenceItem(
                    source="Azure DevOps Build Definitions API",
                    endpoint="_apis/build/definitions",
                    detail="retentionRuleCount=2",
                )
            ],
        ),
    ]
    metadata = ScanMetadata(
        org_url="https://dev.azure.com/example-org",
        project="payments-platform",
        sample_data=True,
    )
    return ScanResult.build(metadata=metadata, findings=findings)
