from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence

from models import Finding, FindingStatus, Severity
from scanners.base import BaseScanner
from services.secret_detection import SecretDetectionService


class PipelineScanner(BaseScanner):
    category = "pipeline_and_secrets_governance"

    PRODUCTION_HINTS = ("prod", "production", "live")

    def __init__(self, client: Any, config: Any):
        super().__init__(client, config)
        self.secret_detector = SecretDetectionService()

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        variable_groups = self.client.list_variable_groups()
        service_endpoints = self.client.list_service_endpoints()
        environments = self.client.list_environments()
        environment_lookup = {env.get("name", "").lower(): env for env in environments}
        environment_checks = {
            env.get("name", "").lower(): self.client.list_environment_checks(env.get("id"))
            for env in environments
            if env.get("id") is not None
        }

        findings.extend(self._scan_variable_groups(variable_groups))
        findings.extend(self._scan_service_connections(service_endpoints))
        findings.extend(self._scan_build_definitions(environment_lookup, environment_checks))
        findings.extend(self._scan_release_definitions())
        return findings

    def _scan_variable_groups(self, variable_groups: Sequence[Dict[str, Any]]) -> List[Finding]:
        findings: List[Finding] = []
        for group in variable_groups:
            group_id = str(group.get("id", "unknown"))
            group_name = group.get("name", f"variable-group-{group_id}")
            variables = group.get("variables", {})
            group_type = str(group.get("type") or "")
            provider_data = group.get("providerData") or {}

            if group_type.lower() == "azurekeyvault" or provider_data:
                findings.append(
                    self.build_finding(
                        check_id="key_vault_secret_source_present",
                        title="Variable group is backed by Azure Key Vault",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="The variable group appears to source secrets from Azure Key Vault.",
                        resource_type="variable-group",
                        resource_id=group_id,
                        resource_name=group_name,
                        evidence=self.evidence_items(
                            [f"type={group_type or 'unknown'}", f"providerDataKeys={sorted(provider_data.keys())}"],
                            source="Azure DevOps Variable Groups API",
                            endpoint="_apis/distributedtask/variablegroups",
                        ),
                        raw_data={"type": group_type, "provider_data": provider_data},
                    )
                )

            secret_like_count = 0
            insecure_secret_count = 0
            for variable_name, variable_value in variables.items():
                looks_sensitive = self.secret_detector.looks_like_secret_name(variable_name)
                if looks_sensitive:
                    secret_like_count += 1
                value = variable_value.get("value")
                is_secret = bool(variable_value.get("isSecret"))
                if looks_sensitive and value and not is_secret:
                    insecure_secret_count += 1

            if insecure_secret_count:
                findings.append(
                    self.build_finding(
                        check_id="hardcoded_secret_detected",
                        title="Variable group contains plaintext secret-like values",
                        severity=Severity.high,
                        status=FindingStatus.fail,
                        description=(
                            "At least one variable name looks secret-related and stores a visible value instead of a protected secret."
                        ),
                        resource_type="variable-group",
                        resource_id=group_id,
                        resource_name=group_name,
                        evidence=self.evidence_items(
                            [
                                f"secretLikeVariables={secret_like_count}",
                                f"plaintextSecretLikeVariables={insecure_secret_count}",
                            ],
                            source="Azure DevOps Variable Groups API",
                            endpoint="_apis/distributedtask/variablegroups",
                        ),
                        raw_data={"variable_names": sorted(variables.keys())},
                    )
                )
            elif secret_like_count:
                findings.append(
                    self.build_finding(
                        check_id="secret_variables_protected",
                        title="Secret-like variables are marked as protected secrets",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="Sensitive-looking variables exist and appear to be stored as Azure DevOps secret variables.",
                        resource_type="variable-group",
                        resource_id=group_id,
                        resource_name=group_name,
                        evidence=self.evidence_items(
                            [f"secretLikeVariables={secret_like_count}", "No plaintext secret-like values detected."],
                            source="Azure DevOps Variable Groups API",
                            endpoint="_apis/distributedtask/variablegroups",
                        ),
                    )
                )
            elif not provider_data:
                findings.append(
                    self.build_finding(
                        check_id="key_vault_not_used",
                        title="Variable group does not indicate Key Vault-backed secret sourcing",
                        severity=Severity.low,
                        status=FindingStatus.warn,
                        description=(
                            "The variable group is not visibly linked to Azure Key Vault. Manual review is recommended for higher-assurance secret handling."
                        ),
                        resource_type="variable-group",
                        resource_id=group_id,
                        resource_name=group_name,
                        evidence=self.evidence_items(
                            [f"type={group_type or 'Vsts'}", "providerData not present"],
                            source="Azure DevOps Variable Groups API",
                            endpoint="_apis/distributedtask/variablegroups",
                        ),
                        best_effort=True,
                    )
                )
        return findings

    def _scan_service_connections(self, service_endpoints: Sequence[Dict[str, Any]]) -> List[Finding]:
        findings: List[Finding] = []
        for endpoint in service_endpoints:
            endpoint_id = str(endpoint.get("id", "unknown"))
            endpoint_name = endpoint.get("name", endpoint_id)
            endpoint_type = str(endpoint.get("type") or "")
            authorization = endpoint.get("authorization") or {}
            data = endpoint.get("data") or {}
            scope_hints = {
                key: value
                for key, value in data.items()
                if "subscription" in key.lower() or "managementgroup" in key.lower()
            }
            shared = bool(endpoint.get("isShared"))

            if shared or scope_hints:
                findings.append(
                    self.build_finding(
                        check_id="overprivileged_service_connection",
                        title="Service connection may be broader than necessary",
                        severity=Severity.high if shared else Severity.medium,
                        status=FindingStatus.warn,
                        description=(
                            "The service connection is shared and/or appears scoped at subscription or management-group level, which can exceed least privilege."
                        ),
                        resource_type="service-connection",
                        resource_id=endpoint_id,
                        resource_name=endpoint_name,
                        evidence=self.evidence_items(
                            [
                                f"type={endpoint_type or 'unknown'}",
                                f"isShared={shared}",
                                f"authorizationScheme={authorization.get('scheme')}",
                                f"scopeHints={scope_hints or 'none'}",
                            ],
                            source="Azure DevOps Service Endpoints API",
                            endpoint="_apis/serviceendpoint/endpoints",
                        ),
                        raw_data={"type": endpoint_type, "scope_hints": scope_hints},
                        best_effort=True,
                    )
                )
            else:
                findings.append(
                    self.build_finding(
                        check_id="service_connection_scope_reviewed",
                        title="No obvious over-privilege marker on service connection",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="No shared flag or subscription/management-group scope marker was detected on the service connection.",
                        resource_type="service-connection",
                        resource_id=endpoint_id,
                        resource_name=endpoint_name,
                        evidence=self.evidence_items(
                            [
                                f"type={endpoint_type or 'unknown'}",
                                f"isShared={shared}",
                                f"authorizationScheme={authorization.get('scheme')}",
                            ],
                            source="Azure DevOps Service Endpoints API",
                            endpoint="_apis/serviceendpoint/endpoints",
                        ),
                        best_effort=True,
                    )
                )
        return findings

    def _scan_build_definitions(
        self,
        environment_lookup: Dict[str, Dict[str, Any]],
        environment_checks: Dict[str, List[Dict[str, Any]]],
    ) -> List[Finding]:
        findings: List[Finding] = []
        build_definitions = self.client.list_build_definitions()
        for definition in build_definitions:
            definition_id = str(definition.get("id", "unknown"))
            definition_name = definition.get("name", definition_id)
            resource_kwargs = {
                "resource_type": "build-definition",
                "resource_id": definition_id,
                "resource_name": definition_name,
            }
            retention_rules = definition.get("retentionRules") or []
            if retention_rules:
                findings.append(
                    self.build_finding(
                        check_id="retention_configured",
                        title="Build retention rules are configured",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="Retention rules are present for the build definition.",
                        evidence=self.evidence_items(
                            [f"retentionRuleCount={len(retention_rules)}"],
                            source="Azure DevOps Build Definitions API",
                            endpoint="_apis/build/definitions",
                        ),
                        raw_data={"retention_rules": retention_rules},
                        **resource_kwargs,
                    )
                )
            else:
                findings.append(
                    self.build_finding(
                        check_id="retention_not_configured",
                        title="Build retention rules are missing",
                        severity=Severity.medium,
                        status=FindingStatus.fail,
                        description="No build retention rule was detected, which weakens audit evidence preservation.",
                        evidence=self.evidence_items(
                            ["retentionRules field was empty or absent."],
                            source="Azure DevOps Build Definitions API",
                            endpoint="_apis/build/definitions",
                        ),
                        **resource_kwargs,
                    )
                )

            metadata_present = [key for key in ("createdDate", "revision", "path", "queueStatus") if definition.get(key) is not None]
            if len(metadata_present) >= 3:
                findings.append(
                    self.build_finding(
                        check_id="auditability_metadata_available",
                        title="Build metadata supports audit traceability",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="The build definition exposes multiple metadata attributes that support reproducible evidence capture.",
                        evidence=self.evidence_items(
                            [f"metadataFields={metadata_present}"],
                            source="Azure DevOps Build Definitions API",
                            endpoint="_apis/build/definitions",
                        ),
                        raw_data={"metadata_fields": metadata_present},
                        best_effort=True,
                        **resource_kwargs,
                    )
                )
            else:
                findings.append(
                    self.build_finding(
                        check_id="auditability_metadata_missing",
                        title="Build metadata is too thin for strong auditability",
                        severity=Severity.low,
                        status=FindingStatus.warn,
                        description="Only limited build-definition metadata was visible, so evidence collection may require manual augmentation.",
                        evidence=self.evidence_items(
                            [f"metadataFields={metadata_present}"],
                            source="Azure DevOps Build Definitions API",
                            endpoint="_apis/build/definitions",
                        ),
                        raw_data={"metadata_fields": metadata_present},
                        best_effort=True,
                        **resource_kwargs,
                    )
                )

            findings.extend(
                self._scan_yaml_definition(
                    definition,
                    environment_lookup=environment_lookup,
                    environment_checks=environment_checks,
                )
            )
        return findings

    def _scan_yaml_definition(
        self,
        definition: Dict[str, Any],
        *,
        environment_lookup: Dict[str, Dict[str, Any]],
        environment_checks: Dict[str, List[Dict[str, Any]]],
    ) -> List[Finding]:
        findings: List[Finding] = []
        process = definition.get("process") or {}
        repository = definition.get("repository") or {}
        if int(process.get("type") or 0) != 2:
            return findings

        definition_id = str(definition.get("id", "unknown"))
        definition_name = definition.get("name", definition_id)
        yaml_path = process.get("yamlFilename") or ""
        repo_id = str(repository.get("id") or "")
        default_branch = repository.get("defaultBranch")
        resource_kwargs = {
            "resource_type": "yaml-pipeline",
            "resource_id": definition_id,
            "resource_name": definition_name,
        }

        yaml_text = None
        if repo_id and yaml_path:
            yaml_text = self.client.get_repository_file_content(repo_id, yaml_path, version=default_branch)

        if not yaml_text:
            findings.append(
                self.build_finding(
                    check_id="pipeline_yaml_unavailable",
                    title="Pipeline YAML could not be retrieved",
                    severity=Severity.low,
                    status=FindingStatus.warn,
                    description="The YAML pipeline definition could not be fetched, so content-level checks are incomplete.",
                    evidence=self.evidence_items(
                        [f"repoId={repo_id or 'missing'}", f"yamlPath={yaml_path or 'missing'}"],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    best_effort=True,
                    **resource_kwargs,
                )
            )
            return findings

        secret_matches = self.secret_detector.find_hardcoded_secrets(yaml_text)
        if secret_matches:
            findings.append(
                self.build_finding(
                    check_id="hardcoded_secret_detected",
                    title="Potential hardcoded secret found in pipeline YAML",
                    severity=Severity.high,
                    status=FindingStatus.fail,
                    description="The YAML content contains one or more key/value pairs that resemble embedded secrets.",
                    evidence=self.evidence_items(
                        secret_matches[:8],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    raw_data={"yaml_path": yaml_path},
                    **resource_kwargs,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="pipeline_yaml_secret_scan_clean",
                    title="No obvious hardcoded secrets detected in pipeline YAML",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description="The static secret-pattern scan did not find obvious plaintext secrets in the YAML definition.",
                    evidence=self.evidence_items(
                        [f"yamlPath={yaml_path}", "Static regex scan completed with zero matches."],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    **resource_kwargs,
                )
            )

        if self.secret_detector.uses_secret_reference(yaml_text):
            findings.append(
                self.build_finding(
                    check_id="key_vault_or_secret_variable_reference_present",
                    title="Pipeline references externalized secrets",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description="The YAML pipeline contains patterns consistent with Azure Key Vault or secret-variable references.",
                    evidence=self.evidence_items(
                        ["Detected Key Vault or secret-variable reference syntax in YAML content."],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    **resource_kwargs,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="key_vault_not_used",
                    title="Pipeline does not visibly reference Key Vault or secret variables",
                    severity=Severity.low,
                    status=FindingStatus.warn,
                    description="The YAML definition does not visibly reference external secret sources, increasing the need for manual review.",
                    evidence=self.evidence_items(
                        ["No Key Vault task, variable-group secret reference, or secret-variable syntax was detected."],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    best_effort=True,
                    **resource_kwargs,
                )
            )

        stage_count = len(re.findall(r"^\s*-\s*stage\s*:", yaml_text, flags=re.MULTILINE))
        if stage_count >= 2:
            findings.append(
                self.build_finding(
                    check_id="resilience_pattern_present",
                    title="Pipeline uses multi-stage structure",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description="The YAML pipeline uses multiple stages, which supports stronger separation between build and deployment activities.",
                    evidence=self.evidence_items(
                        [f"stageCount={stage_count}"],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    raw_data={"stage_count": stage_count},
                    **resource_kwargs,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="resilience_pattern_missing",
                    title="Pipeline lacks obvious multi-stage resilience pattern",
                    severity=Severity.low,
                    status=FindingStatus.warn,
                    description="The YAML pipeline does not visibly separate work into multiple stages, which can reduce release resilience and control clarity.",
                    evidence=self.evidence_items(
                        [f"stageCount={stage_count}"],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    best_effort=True,
                    **resource_kwargs,
                )
            )

        environment_names = self._extract_environment_names(yaml_text)
        if environment_names:
            findings.append(
                self.build_finding(
                    check_id="deployment_environment_used",
                    title="YAML pipeline uses deployment environments",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description="The pipeline YAML references one or more deployment environments.",
                    evidence=self.evidence_items(
                        [f"environments={environment_names}"],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    raw_data={"environments": environment_names},
                    **resource_kwargs,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="deployment_environment_not_used",
                    title="YAML pipeline does not visibly use deployment environments",
                    severity=Severity.medium,
                    status=FindingStatus.warn,
                    description="No deployment environment reference was detected, limiting environment-scoped approvals and checks.",
                    evidence=self.evidence_items(
                        ["No 'environment:' declarations were detected in the YAML content."],
                        source="Azure DevOps Git Items API",
                        endpoint="_apis/git/repositories/{repositoryId}/items",
                    ),
                    best_effort=True,
                    **resource_kwargs,
                )
            )

        for environment_name in environment_names:
            if not self._is_production_name(environment_name):
                continue
            env = environment_lookup.get(environment_name.lower())
            checks = environment_checks.get(environment_name.lower(), [])
            approval_found = self._checks_include_approval(checks)
            if env and approval_found:
                findings.append(
                    self.build_finding(
                        check_id="production_approvals_configured",
                        title="Production environment has checks or approvals",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="The production environment appears to have at least one check or approval configuration.",
                        evidence=self.evidence_items(
                            [f"environment={environment_name}", f"checkCount={len(checks)}"],
                            source="Azure DevOps Checks API",
                            endpoint="_apis/pipelines/checks/configurations",
                        ),
                        raw_data={"environment_id": env.get("id"), "checks": checks},
                        best_effort=True,
                        **resource_kwargs,
                    )
                )
            else:
                findings.append(
                    self.build_finding(
                        check_id="production_approvals_missing",
                        title="Production pipeline lacks visible approvals or checks",
                        severity=Severity.high,
                        status=FindingStatus.fail,
                        description="A production-like environment is referenced, but no approval or check configuration was detected through the available APIs.",
                        evidence=self.evidence_items(
                            [f"environment={environment_name}", f"checkCount={len(checks)}"],
                            source="Azure DevOps Checks API",
                            endpoint="_apis/pipelines/checks/configurations",
                        ),
                        raw_data={"environment_name": environment_name},
                        best_effort=True,
                        **resource_kwargs,
                    )
                )

        return findings

    def _scan_release_definitions(self) -> List[Finding]:
        findings: List[Finding] = []
        for definition in self.client.list_release_definitions():
            definition_id = str(definition.get("id", "unknown"))
            definition_name = definition.get("name", definition_id)
            resource_kwargs = {
                "resource_type": "release-definition",
                "resource_id": definition_id,
                "resource_name": definition_name,
            }
            retention_policy = definition.get("retentionPolicy") or {}
            days_to_keep = retention_policy.get("daysToKeep")
            if days_to_keep:
                findings.append(
                    self.build_finding(
                        check_id="retention_configured",
                        title="Release retention policy is configured",
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description="The release definition specifies retention settings for deployment evidence.",
                        evidence=self.evidence_items(
                            [f"daysToKeep={days_to_keep}"],
                            source="Azure DevOps Release Definitions API",
                            endpoint="_apis/release/definitions",
                        ),
                        raw_data=retention_policy,
                        **resource_kwargs,
                    )
                )
            else:
                findings.append(
                    self.build_finding(
                        check_id="retention_not_configured",
                        title="Release retention policy is missing",
                        severity=Severity.medium,
                        status=FindingStatus.fail,
                        description="The release definition does not expose retention settings for release records.",
                        evidence=self.evidence_items(
                            ["daysToKeep missing or zero"],
                            source="Azure DevOps Release Definitions API",
                            endpoint="_apis/release/definitions",
                        ),
                        **resource_kwargs,
                    )
                )

            for environment in definition.get("environments") or []:
                env_name = environment.get("name", "")
                if not self._is_production_name(env_name):
                    continue
                approvals = ((environment.get("preDeployApprovals") or {}).get("approvals")) or []
                if approvals:
                    findings.append(
                        self.build_finding(
                            check_id="manual_approval_configured",
                            title="Classic release has manual pre-deployment approval",
                            severity=Severity.info,
                            status=FindingStatus.pass_,
                            description="The production release environment includes pre-deployment approvals.",
                            evidence=self.evidence_items(
                                [f"environment={env_name}", f"approvalCount={len(approvals)}"],
                                source="Azure DevOps Release Definitions API",
                                endpoint="_apis/release/definitions",
                            ),
                            raw_data={"environment": env_name, "approvals": approvals},
                            **resource_kwargs,
                        )
                    )
                else:
                    findings.append(
                        self.build_finding(
                            check_id="manual_approval_missing",
                            title="Classic production release lacks manual approval",
                            severity=Severity.high,
                            status=FindingStatus.fail,
                            description="The production-like release environment does not expose pre-deployment approvals.",
                            evidence=self.evidence_items(
                                [f"environment={env_name}", "approvalCount=0"],
                                source="Azure DevOps Release Definitions API",
                                endpoint="_apis/release/definitions",
                            ),
                            best_effort=True,
                            **resource_kwargs,
                        )
                    )
        return findings

    @staticmethod
    def _extract_environment_names(yaml_text: str) -> List[str]:
        names = re.findall(r"^\s*environment\s*:\s*['\"]?([A-Za-z0-9_.-]+)", yaml_text, flags=re.MULTILINE)
        deduped: List[str] = []
        for name in names:
            if name not in deduped:
                deduped.append(name)
        return deduped

    @classmethod
    def _is_production_name(cls, name: str) -> bool:
        lowered = name.lower()
        return any(hint in lowered for hint in cls.PRODUCTION_HINTS)

    @staticmethod
    def _checks_include_approval(checks: Sequence[Dict[str, Any]]) -> bool:
        for check in checks:
            check_type = str(check.get("type", {}).get("name") or check.get("settings", {}).get("displayName") or "").lower()
            if "approval" in check_type or "manual" in check_type:
                return True
        return False
