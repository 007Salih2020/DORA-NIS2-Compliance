from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from app_meta import __version__


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class FindingStatus(str, Enum):
    fail = "fail"
    warn = "warn"
    pass_ = "pass"
    info = "info"


class MappingType(str, Enum):
    direct = "direct"
    supporting = "supporting"
    inferred = "inferred"


class EvidenceItem(BaseModel):
    source: str
    detail: str
    endpoint: Optional[str] = None
    collected_at: datetime = Field(default_factory=utc_now)


class ResourceRef(BaseModel):
    resource_type: str
    identifier: str
    name: str
    url: Optional[str] = None


class FrameworkMapping(BaseModel):
    framework: str
    reference: str
    title: str
    mapping_type: MappingType
    rationale: str


class AIEnrichment(BaseModel):
    generated: bool = True
    model_name: Optional[str] = None
    risk_description: str
    remediation_recommendation: str
    auditor_evidence_summary: str
    management_summary: str
    generated_at: datetime = Field(default_factory=utc_now)


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid4()))
    check_id: str
    title: str
    severity: Severity
    status: FindingStatus
    category: str
    description: str
    resource: ResourceRef
    evidence: List[EvidenceItem] = Field(default_factory=list)
    mappings: List[FrameworkMapping] = Field(default_factory=list)
    ai_enrichment: Optional[AIEnrichment] = None
    raw_data: Dict[str, Any] = Field(default_factory=dict)
    best_effort: bool = False


class ScanMetadata(BaseModel):
    scanner_name: str = "dora-devops-scanner"
    scanner_version: str = __version__
    scanned_at: datetime = Field(default_factory=utc_now)
    org_url: str = ""
    project: str = ""
    source: str = "azure-devops"
    sample_data: bool = False


class ScanSummary(BaseModel):
    total_findings: int
    by_severity: Dict[str, int]
    by_status: Dict[str, int]
    by_category: Dict[str, int]

    @classmethod
    def from_findings(cls, findings: List[Finding]) -> "ScanSummary":
        severity_counter = Counter(item.severity.value for item in findings)
        status_counter = Counter(item.status.value for item in findings)
        category_counter = Counter(item.category for item in findings)
        return cls(
            total_findings=len(findings),
            by_severity=dict(severity_counter),
            by_status=dict(status_counter),
            by_category=dict(category_counter),
        )


class ScanResult(BaseModel):
    metadata: ScanMetadata
    findings: List[Finding]
    summary: ScanSummary

    @classmethod
    def build(cls, metadata: ScanMetadata, findings: List[Finding]) -> "ScanResult":
        return cls(metadata=metadata, findings=findings, summary=ScanSummary.from_findings(findings))
