from __future__ import annotations

import json
from collections import Counter
from typing import Iterable, List

import streamlit as st

from config import AppConfig
from models import Finding, ScanResult
from scanners import DevOpsScanner
from services import AIEnrichmentService, ControlMappingService, ReportService
from services.sample_data import sample_scan_result


st.set_page_config(
    page_title="DORA DevOps Scanner",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
    :root {
        --bg: #f3efe5;
        --panel: rgba(255, 252, 246, 0.78);
        --ink: #132238;
        --muted: #44566c;
        --accent: #0f766e;
        --accent-2: #1d4ed8;
        --danger: #b42318;
        --warn: #b54708;
        --success: #027a48;
        --border: rgba(19, 34, 56, 0.12);
    }
    .stApp {
        background:
            radial-gradient(circle at top left, rgba(29, 78, 216, 0.12), transparent 30%),
            radial-gradient(circle at top right, rgba(15, 118, 110, 0.14), transparent 34%),
            linear-gradient(180deg, #fbf7ef 0%, #f0ece2 100%);
        color: var(--ink);
    }
    .block-container {
        max-width: 1320px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }
    .hero {
        padding: 1.6rem 1.8rem;
        border: 1px solid var(--border);
        border-radius: 22px;
        background: linear-gradient(135deg, rgba(255,255,255,0.86), rgba(240,249,255,0.88));
        box-shadow: 0 18px 40px rgba(19, 34, 56, 0.08);
        margin-bottom: 1.2rem;
    }
    .hero h1 {
        margin: 0;
        font-family: "Avenir Next", "Helvetica Neue", sans-serif;
        font-size: 2.3rem;
        color: var(--ink);
        letter-spacing: -0.03em;
    }
    .hero p {
        margin-top: 0.6rem;
        color: var(--muted);
        max-width: 60rem;
        font-size: 1rem;
        line-height: 1.5;
    }
    .metric-card {
        padding: 1rem 1.1rem;
        border-radius: 18px;
        border: 1px solid var(--border);
        background: var(--panel);
        box-shadow: 0 10px 30px rgba(19, 34, 56, 0.06);
    }
    .finding-card {
        border: 1px solid var(--border);
        border-radius: 16px;
        background: rgba(255,255,255,0.72);
        padding: 0.9rem 1rem;
        margin-bottom: 0.8rem;
    }
    .pill {
        display: inline-block;
        margin-right: 0.4rem;
        padding: 0.2rem 0.55rem;
        border-radius: 999px;
        background: rgba(19, 34, 56, 0.08);
        font-size: 0.78rem;
        color: var(--muted);
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def initialize_state() -> None:
    if "scan_result" not in st.session_state:
        st.session_state["scan_result"] = sample_scan_result()
    if "source_label" not in st.session_state:
        st.session_state["source_label"] = "Bundled sample data"


def set_scan_result(scan_result: ScanResult, label: str) -> None:
    st.session_state["scan_result"] = scan_result
    st.session_state["source_label"] = label


def filtered_findings(
    findings: Iterable[Finding],
    severities: List[str],
    statuses: List[str],
    categories: List[str],
    projects: List[str],
    scan_result: ScanResult,
) -> List[Finding]:
    return [
        finding
        for finding in findings
        if finding.severity.value in severities
        and finding.status.value in statuses
        and finding.category in categories
        and finding_project_name(finding, scan_result) in projects
    ]


def severity_badge(severity: str) -> str:
    palette = {
        "critical": "#b42318",
        "high": "#b42318",
        "medium": "#b54708",
        "low": "#0f766e",
        "info": "#1d4ed8",
    }
    return f"<span class='pill' style='background:{palette.get(severity, '#132238')}12;color:{palette.get(severity, '#132238')};'>{severity}</span>"


def project_scope_label(scan_result: ScanResult) -> str:
    project_value = (scan_result.metadata.project or "").strip()
    if project_value.lower() == "all":
        project_count = len(project_names(scan_result))
        return f"all projects ({project_count})" if project_count else "all projects"
    return project_value or "not set"


def finding_project_name(finding: Finding, scan_result: ScanResult) -> str:
    project_value = str(finding.raw_data.get("project") or "").strip()
    if project_value:
        return project_value
    metadata_project = (scan_result.metadata.project or "").strip()
    if metadata_project and metadata_project.lower() != "all":
        return metadata_project
    return "unknown"


def project_names(scan_result: ScanResult) -> List[str]:
    names = sorted({finding_project_name(finding, scan_result) for finding in scan_result.findings})
    return names or [project_scope_label(scan_result)]


initialize_state()
config = AppConfig()
mapping_service = ControlMappingService()
report_service = ReportService()

current_result = mapping_service.apply(st.session_state["scan_result"])

st.markdown(
    f"""
    <div class="hero">
        <h1>DORA DevOps Scanner</h1>
        <p>
            Azure DevOps governance scanner for branch protection, pull requests, pipelines, secrets,
            approvals, retention, access rights, and evidence-heavy compliance reporting across DORA,
            NIS2, ISO 27001, and selected EBA-aligned themes.
        </p>
        <div style="margin-top:0.8rem;">
            <span class="pill" style="background:rgba(15,118,110,0.10);color:#0f766e;">Project scope: {project_scope_label(current_result)}</span>
            <span class="pill">Source: {st.session_state["source_label"]}</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.subheader("Run Options")
    include_passed = st.toggle("Include passed controls", value=True)
    uploaded_file = st.file_uploader("Upload findings JSON", type=["json"])
    if uploaded_file is not None:
        uploaded_scan = ScanResult.model_validate_json(uploaded_file.getvalue().decode("utf-8"))
        set_scan_result(uploaded_scan, "Uploaded findings JSON")
        current_result = mapping_service.apply(st.session_state["scan_result"])

    if st.button("Load Sample Demo", use_container_width=True):
        set_scan_result(sample_scan_result(), "Bundled sample data")
        current_result = mapping_service.apply(st.session_state["scan_result"])

    if st.button("Run Live Azure DevOps Scan", use_container_width=True):
        try:
            live_scan = DevOpsScanner(config).scan(use_sample_data=False, include_passed=include_passed)
            set_scan_result(live_scan, "Live Azure DevOps scan")
            current_result = mapping_service.apply(st.session_state["scan_result"])
        except Exception as exc:  # pragma: no cover - UI runtime fallback
            st.error(str(exc))

    if st.button("Apply Azure OpenAI Enrichment", use_container_width=True, disabled=not config.has_azure_openai_credentials()):
        enriched = AIEnrichmentService(config).enrich(current_result, max_findings=12)
        set_scan_result(enriched, f"{st.session_state['source_label']} + Azure OpenAI")
        current_result = mapping_service.apply(st.session_state["scan_result"])

    st.caption(f"Current source: {st.session_state['source_label']}")
    st.caption(f"Project scope: {project_scope_label(current_result)}")
    st.caption(f"Azure OpenAI configured: {config.has_azure_openai_credentials()}")

summary = current_result.summary
severity_counts = Counter(summary.by_severity)
status_counts = Counter(summary.by_status)

metric_columns = st.columns(4)
metric_columns[0].metric("Total Findings", summary.total_findings)
metric_columns[1].metric("High / Critical", severity_counts.get("high", 0) + severity_counts.get("critical", 0))
metric_columns[2].metric("Warnings", status_counts.get("warn", 0))
metric_columns[3].metric("Passed", status_counts.get("pass", 0))

overview_col, severity_col, status_col = st.columns((1.5, 1, 1))
with overview_col:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.subheader("Scan Context")
    st.write(
        {
            "scanner": current_result.metadata.scanner_name,
            "version": current_result.metadata.scanner_version,
            "org_url": current_result.metadata.org_url,
            "project_scope": project_scope_label(current_result),
            "project_count": len(project_names(current_result)),
            "sample_data": current_result.metadata.sample_data,
        }
    )
    st.markdown("</div>", unsafe_allow_html=True)
with severity_col:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.subheader("Severity Mix")
    st.table([{ "severity": key, "count": value } for key, value in summary.by_severity.items()])
    st.markdown("</div>", unsafe_allow_html=True)
with status_col:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.subheader("Status Mix")
    st.table([{ "status": key, "count": value } for key, value in summary.by_status.items()])
    st.markdown("</div>", unsafe_allow_html=True)

tab_dashboard, tab_findings, tab_exports, tab_raw = st.tabs(["Dashboard", "Findings", "Exports", "Raw Data"])

with tab_dashboard:
    st.subheader("Category Summary")
    st.table([{ "category": key, "count": value } for key, value in summary.by_category.items()])

    st.subheader("Project Summary")
    project_counts = Counter(finding_project_name(finding, current_result) for finding in current_result.findings)
    st.table([{ "project": key, "count": value } for key, value in sorted(project_counts.items())])

    st.subheader("Immediate Priorities")
    highest_risk = [
        finding
        for finding in current_result.findings
        if finding.severity.value in {"critical", "high", "medium"} and finding.status.value != "pass"
    ][:6]
    if not highest_risk:
        st.info("No fail or warn findings are currently loaded.")
    for finding in highest_risk:
        st.markdown(
            f"""
            <div class="finding-card">
                <strong>{finding.title}</strong><br/>
                {severity_badge(finding.severity.value)}
                <span class="pill">{finding.status.value}</span>
                <span class="pill">{finding.category}</span>
                <span class="pill">project: {finding_project_name(finding, current_result)}</span>
                <p style="margin-top:0.65rem;">{finding.description}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

with tab_findings:
    st.subheader("Finding Explorer")
    all_severities = sorted({finding.severity.value for finding in current_result.findings})
    all_statuses = sorted({finding.status.value for finding in current_result.findings})
    all_categories = sorted({finding.category for finding in current_result.findings})
    all_projects = project_names(current_result)

    filters_col1, filters_col2, filters_col3, filters_col4 = st.columns(4)
    selected_severities = filters_col1.multiselect("Severity", all_severities, default=all_severities)
    selected_statuses = filters_col2.multiselect("Status", all_statuses, default=all_statuses)
    selected_categories = filters_col3.multiselect("Category", all_categories, default=all_categories)
    selected_projects = filters_col4.multiselect("Project", all_projects, default=all_projects)

    visible_findings = filtered_findings(
        current_result.findings,
        severities=selected_severities,
        statuses=selected_statuses,
        categories=selected_categories,
        projects=selected_projects,
        scan_result=current_result,
    )
    st.caption(f"Showing {len(visible_findings)} findings")

    for finding in visible_findings:
        with st.expander(f"[{finding.severity.value}] {finding.title} | {finding.resource.name}", expanded=False):
            st.markdown(
                f"{severity_badge(finding.severity.value)} "
                f"<span class='pill'>{finding.status.value}</span> "
                f"<span class='pill'>{finding.category}</span> "
                f"<span class='pill'>project: {finding_project_name(finding, current_result)}</span>",
                unsafe_allow_html=True,
            )
            st.write(finding.description)
            st.write(
                {
                    "check_id": finding.check_id,
                    "project": finding_project_name(finding, current_result),
                    "resource": finding.resource.model_dump(mode="json"),
                    "best_effort": finding.best_effort,
                }
            )
            st.markdown("**Raw Evidence**")
            for item in finding.evidence:
                st.write(f"- {item.source}: {item.detail}")
            if finding.mappings:
                st.markdown("**Compliance Mapping**")
                for mapping in finding.mappings:
                    st.write(
                        f"- {mapping.framework} {mapping.reference} | {mapping.mapping_type.value} | {mapping.title}: {mapping.rationale}"
                    )
            if finding.ai_enrichment:
                st.markdown("**AI-Generated Enrichment**")
                st.write(
                    {
                        "risk_description": finding.ai_enrichment.risk_description,
                        "remediation_recommendation": finding.ai_enrichment.remediation_recommendation,
                        "auditor_evidence_summary": finding.ai_enrichment.auditor_evidence_summary,
                        "management_summary": finding.ai_enrichment.management_summary,
                    }
                )

with tab_exports:
    report_markdown = report_service.render_markdown(current_result)
    ciso_markdown = report_service.render_ciso_markdown(current_result)
    ciso_pdf = report_service.render_pdf_bytes(ciso_markdown, title="DORA DevOps Executive Report")
    json_payload = json.dumps(current_result.model_dump(mode="json"), indent=2)

    download_col1, download_col2, download_col3 = st.columns(3)
    download_col1.download_button(
        "Download Findings JSON",
        data=json_payload,
        file_name="findings.json",
        mime="application/json",
        use_container_width=True,
    )
    download_col2.download_button(
        "Download Markdown Report",
        data=report_markdown,
        file_name="scan_report.md",
        mime="text/markdown",
        use_container_width=True,
    )
    download_col3.download_button(
        "Download Executive PDF",
        data=ciso_pdf,
        file_name="ciso_report.pdf",
        mime="application/pdf",
        use_container_width=True,
    )

    st.subheader("Executive Preview")
    st.markdown(ciso_markdown)

with tab_raw:
    st.subheader("Normalized JSON")
    st.json(current_result.model_dump(mode="json"))
