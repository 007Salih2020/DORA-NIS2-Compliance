from __future__ import annotations

from typing import Optional

from clients import AzureOpenAIClient
from config import AppConfig
from models import AIEnrichment, FindingStatus, ScanResult


class AIEnrichmentService:
    def __init__(self, config: AppConfig):
        self.config = config

    def enrich(self, scan_result: ScanResult, max_findings: Optional[int] = None) -> ScanResult:
        if not self.config.has_azure_openai_credentials():
            return scan_result

        cloned = scan_result.model_copy(deep=True)
        candidate_findings = [
            finding for finding in cloned.findings if finding.status in (FindingStatus.fail, FindingStatus.warn)
        ]
        if max_findings is not None:
            candidate_findings = candidate_findings[:max_findings]

        with AzureOpenAIClient(self.config) as client:
            for finding in candidate_findings:
                payload = {
                    "check_id": finding.check_id,
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "status": finding.status.value,
                    "category": finding.category,
                    "description": finding.description,
                    "resource": finding.resource.model_dump(mode="json"),
                    "evidence": [item.detail for item in finding.evidence[:5]],
                    "mappings": [mapping.model_dump(mode="json") for mapping in finding.mappings],
                }
                response = client.enrich_finding(payload)
                if not response:
                    continue
                finding.ai_enrichment = AIEnrichment(
                    model_name=self.config.azure_openai_deployment,
                    risk_description=response.get("risk_description", "").strip(),
                    remediation_recommendation=response.get("remediation_recommendation", "").strip(),
                    auditor_evidence_summary=response.get("auditor_evidence_summary", "").strip(),
                    management_summary=response.get("management_summary", "").strip(),
                )

        cloned.summary = cloned.summary.from_findings(cloned.findings)
        return cloned
