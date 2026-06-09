from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import Dict

from fpdf import FPDF
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markdown import markdown

from models import ScanResult
from services.io import write_json_file, write_text_file


class ReportService:
    def __init__(self) -> None:
        template_root = Path(__file__).resolve().parents[1] / "templates"
        self.environment = Environment(
            loader=FileSystemLoader(str(template_root)),
            autoescape=select_autoescape(enabled_extensions=("html", "xml")),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def render_markdown(self, scan_result: ScanResult) -> str:
        template = self.environment.get_template("report.md.j2")
        return template.render(scan=scan_result)

    def render_ciso_markdown(self, scan_result: ScanResult) -> str:
        template = self.environment.get_template("ciso_report.md.j2")
        return template.render(scan=scan_result, top_findings=self._top_findings(scan_result))

    def export_report_bundle(self, scan_result: ScanResult, output_dir: Path) -> Dict[str, Path]:
        output_dir.mkdir(parents=True, exist_ok=True)
        markdown_text = self.render_markdown(scan_result)
        json_path = write_json_file(output_dir / "scan_report.json", scan_result)
        markdown_path = write_text_file(output_dir / "scan_report.md", markdown_text)
        return {
            "json": json_path,
            "markdown": markdown_path,
        }

    def export_ciso_bundle(self, scan_result: ScanResult, output_dir: Path) -> Dict[str, Path]:
        output_dir.mkdir(parents=True, exist_ok=True)
        markdown_text = self.render_ciso_markdown(scan_result)
        markdown_path = write_text_file(output_dir / "ciso_report.md", markdown_text)
        pdf_path = output_dir / "ciso_report.pdf"
        pdf_path.write_bytes(self.render_pdf_bytes(markdown_text, title="DORA DevOps Executive Report"))
        return {
            "markdown": markdown_path,
            "pdf": pdf_path,
        }

    def render_pdf_bytes(self, markdown_text: str, title: str) -> bytes:
        html = markdown(markdown_text, extensions=["tables", "fenced_code"])
        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        pdf.set_font("Helvetica", size=11)
        pdf.write_html(f"<h1>{title}</h1>{html}")
        rendered = pdf.output()
        if isinstance(rendered, str):
            return rendered.encode("latin-1")
        output = BytesIO()
        output.write(bytes(rendered))
        return output.getvalue()

    @staticmethod
    def _top_findings(scan_result: ScanResult) -> list:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(scan_result.findings, key=lambda item: order.get(item.severity.value, 99))[:5]
