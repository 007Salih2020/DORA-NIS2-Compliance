from __future__ import annotations

from pathlib import Path

import typer

from config import AppConfig
from logging_config import configure_logging
from scanners import DevOpsScanner
from services import (
    AIEnrichmentService,
    ControlMappingService,
    ReportService,
    load_scan_result,
    write_json_file,
)

app = typer.Typer(help="DORA / NIS2 Azure DevOps compliance scanner")
scan_app = typer.Typer(help="Scan Azure DevOps resources")
map_app = typer.Typer(help="Apply framework mappings to findings")
export_app = typer.Typer(help="Generate executive exports")

app.add_typer(scan_app, name="scan")
app.add_typer(map_app, name="map")
app.add_typer(export_app, name="export")


def _config() -> AppConfig:
    config = AppConfig()
    configure_logging(config.log_level)
    return config


@scan_app.command("devops")
def scan_devops(
    output: Path = typer.Option(Path("reports/findings.json"), "--output", "-o"),
    sample_data: bool = typer.Option(False, "--sample-data", help="Use bundled sample findings instead of live Azure DevOps data."),
    include_passed: bool = typer.Option(True, "--include-passed/--exclude-passed", help="Include or exclude passed controls in the output."),
) -> None:
    """Run the Azure DevOps scan and write normalized findings JSON."""

    scanner = DevOpsScanner(_config())
    result = scanner.scan(use_sample_data=sample_data, include_passed=include_passed)
    write_json_file(output, result)
    typer.echo(f"Wrote findings to {output}")


@map_app.command("dora")
def map_dora(
    input_path: Path = typer.Option(..., "--input", "-i", exists=True, readable=True, help="Path to findings JSON."),
    output: Path = typer.Option(Path("reports/mapped_findings.json"), "--output", "-o"),
) -> None:
    """Apply DORA, NIS2, ISO 27001, and EBA mappings to existing findings."""

    scan_result = load_scan_result(input_path)
    mapped = ControlMappingService().apply(scan_result)
    write_json_file(output, mapped)
    typer.echo(f"Wrote mapped findings to {output}")


@app.command("report")
def report(
    input_path: Path = typer.Option(..., "--input", "-i", exists=True, readable=True, help="Path to findings JSON."),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir", "-o"),
    ai: bool = typer.Option(False, "--ai/--no-ai", help="Use Azure OpenAI to enrich fail/warn findings."),
) -> None:
    """Generate Markdown and JSON reports."""

    config = _config()
    scan_result = load_scan_result(input_path)
    mapped = ControlMappingService().apply(scan_result)
    enriched = AIEnrichmentService(config).enrich(mapped) if ai else mapped
    outputs = ReportService().export_report_bundle(enriched, output_dir)
    typer.echo(f"Wrote JSON report to {outputs['json']}")
    typer.echo(f"Wrote Markdown report to {outputs['markdown']}")


@export_app.command("ciso")
def export_ciso(
    input_path: Path = typer.Option(..., "--input", "-i", exists=True, readable=True, help="Path to findings JSON."),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir", "-o"),
    ai: bool = typer.Option(False, "--ai/--no-ai", help="Use Azure OpenAI to enrich fail/warn findings before export."),
) -> None:
    """Generate a CISO-oriented Markdown and PDF report."""

    config = _config()
    scan_result = load_scan_result(input_path)
    mapped = ControlMappingService().apply(scan_result)
    enriched = AIEnrichmentService(config).enrich(mapped) if ai else mapped
    outputs = ReportService().export_ciso_bundle(enriched, output_dir)
    typer.echo(f"Wrote CISO Markdown report to {outputs['markdown']}")
    typer.echo(f"Wrote CISO PDF report to {outputs['pdf']}")


@app.command("validate-config")
def validate_config() -> None:
    """Validate environment configuration and print a safe summary."""

    config = _config()
    typer.echo(config.safe_dict())
