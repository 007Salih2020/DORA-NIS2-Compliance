from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from config import AppConfig
from models import EvidenceItem, Finding, FindingStatus, ResourceRef, Severity


class BaseScanner:
    category = "general"

    def __init__(self, client: Any, config: AppConfig):
        self.client = client
        self.config = config

    @staticmethod
    def evidence_items(items: Iterable[str], source: str, endpoint: Optional[str] = None) -> List[EvidenceItem]:
        return [EvidenceItem(source=source, detail=item, endpoint=endpoint) for item in items]

    def build_finding(
        self,
        *,
        check_id: str,
        title: str,
        severity: Severity,
        status: FindingStatus,
        description: str,
        resource_type: str,
        resource_id: str,
        resource_name: str,
        resource_url: Optional[str] = None,
        evidence: Optional[List[EvidenceItem]] = None,
        raw_data: Optional[Dict[str, Any]] = None,
        best_effort: bool = False,
    ) -> Finding:
        return Finding(
            check_id=check_id,
            title=title,
            severity=severity,
            status=status,
            category=self.category,
            description=description,
            resource=ResourceRef(
                resource_type=resource_type,
                identifier=resource_id,
                name=resource_name,
                url=resource_url,
            ),
            evidence=evidence or [],
            raw_data=raw_data or {},
            best_effort=best_effort,
        )
