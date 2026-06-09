from services.mapping import ControlMappingService
from services.reporting import ReportService
from services.sample_data import sample_scan_result


def test_render_markdown_contains_expected_sections() -> None:
    mapped = ControlMappingService().apply(sample_scan_result())
    markdown_text = ReportService().render_markdown(mapped)
    assert "# DORA DevOps Scanner Report" in markdown_text
    assert "Protected branch lacks policy protection" in markdown_text


def test_render_pdf_bytes_returns_binary_content() -> None:
    mapped = ControlMappingService().apply(sample_scan_result())
    markdown_text = ReportService().render_ciso_markdown(mapped)
    pdf_bytes = ReportService().render_pdf_bytes(markdown_text, title="Executive Report")
    assert pdf_bytes
