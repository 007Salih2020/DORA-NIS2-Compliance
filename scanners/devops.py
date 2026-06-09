from __future__ import annotations

from typing import List

from clients import AzureDevOpsClient
from config import AppConfig
from models import Finding, ScanMetadata, ScanResult
from scanners.permissions import PermissionScanner
from scanners.pipelines import PipelineScanner
from scanners.repositories import RepositoryScanner
from services.sample_data import sample_scan_result


class DevOpsScanner:
    def __init__(self, config: AppConfig):
        self.config = config

    def scan(self, *, use_sample_data: bool = False, include_passed: bool = True) -> ScanResult:
        if use_sample_data:
            result = sample_scan_result()
            if include_passed:
                return result
            findings = [finding for finding in result.findings if finding.status.value != "pass"]
            return ScanResult.build(metadata=result.metadata, findings=findings)

        if not self.config.has_azure_devops_credentials():
            raise ValueError(
                "Azure DevOps credentials are missing. Set AZDO_ORG_URL, AZDO_PROJECT, and AZDO_PAT, or use --sample-data."
            )

        if self.config.targets_all_projects():
            return self._scan_all_projects(include_passed=include_passed)

        return self._scan_single_project(self.config, include_passed=include_passed)

    def _scan_all_projects(self, *, include_passed: bool) -> ScanResult:
        with AzureDevOpsClient(self.config) as client:
            projects = client.list_projects()

        project_names = [
            str(project.get("name") or "").strip()
            for project in projects
            if str(project.get("name") or "").strip()
        ]
        if not project_names:
            raise ValueError(
                "AZDO_PROJECT=all was requested, but no Azure DevOps projects were returned. "
                "Verify AZDO_ORG_URL, PAT permissions, and organization access."
            )

        findings: List[Finding] = []
        for project_name in project_names:
            project_config = self.config.model_copy(update={"azdo_project": project_name})
            project_result = self._scan_single_project(project_config, include_passed=True)
            findings.extend(self._annotate_project_findings(project_name, project_result.findings))

        if not include_passed:
            findings = [finding for finding in findings if finding.status.value != "pass"]

        metadata = ScanMetadata(
            org_url=self.config.azdo_org_url,
            project="all",
            sample_data=False,
        )
        return ScanResult.build(metadata=metadata, findings=findings)

    def _scan_single_project(self, config: AppConfig, *, include_passed: bool) -> ScanResult:
        with AzureDevOpsClient(config) as client:
            scanners = [
                RepositoryScanner(client, config),
                PipelineScanner(client, config),
                PermissionScanner(client, config),
            ]
            findings: List[Finding] = []
            for scanner in scanners:
                findings.extend(scanner.scan())

        if not include_passed:
            findings = [finding for finding in findings if finding.status.value != "pass"]

        metadata = ScanMetadata(
            org_url=config.azdo_org_url,
            project=config.azdo_project,
            sample_data=False,
        )
        return ScanResult.build(metadata=metadata, findings=findings)

    @staticmethod
    def _annotate_project_findings(project_name: str, findings: List[Finding]) -> List[Finding]:
        for finding in findings:
            finding.raw_data.setdefault("project", project_name)
            if not finding.resource.name.startswith(f"{project_name}/"):
                finding.resource.name = f"{project_name}/{finding.resource.name}"
            if not finding.resource.identifier.startswith(f"{project_name}/"):
                finding.resource.identifier = f"{project_name}/{finding.resource.identifier}"
        return findings
