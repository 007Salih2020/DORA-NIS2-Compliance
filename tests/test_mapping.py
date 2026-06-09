from services.mapping import ControlMappingService
from services.sample_data import sample_scan_result


def test_mapping_service_applies_catalog() -> None:
    scan_result = sample_scan_result()
    mapped = ControlMappingService().apply(scan_result)
    first = mapped.findings[0]
    assert first.mappings
    frameworks = {item.framework for item in first.mappings}
    assert "DORA" in frameworks
    assert "ISO 27001:2022" in frameworks
