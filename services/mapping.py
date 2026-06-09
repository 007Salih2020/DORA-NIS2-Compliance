from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

import yaml

from models import FrameworkMapping, ScanResult


class ControlMappingService:
    def __init__(self, catalog_path: Optional[Path] = None):
        default_path = Path(__file__).resolve().parents[1] / "data" / "control_mapping.yml"
        self.catalog_path = catalog_path or default_path
        self.catalog = self._load_catalog()

    def _load_catalog(self) -> Dict[str, List[FrameworkMapping]]:
        raw_catalog = yaml.safe_load(self.catalog_path.read_text(encoding="utf-8")) or {}
        parsed: Dict[str, List[FrameworkMapping]] = {}
        for check_id, mappings in raw_catalog.items():
            parsed[check_id] = [FrameworkMapping.model_validate(item) for item in mappings]
        return parsed

    def apply(self, scan_result: ScanResult) -> ScanResult:
        cloned = scan_result.model_copy(deep=True)
        for finding in cloned.findings:
            finding.mappings = list(self.catalog.get(finding.check_id, []))
        cloned.summary = cloned.summary.from_findings(cloned.findings)
        return cloned
