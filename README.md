# dora-devops-scanner

`dora-devops-scanner` is a production-style Python CLI and Streamlit app that assesses Azure DevOps governance and DevSecOps controls against DORA, NIS2, ISO 27001:2022, and selected EBA-aligned themes. It performs deterministic Azure DevOps API scanning first, then optionally uses Azure OpenAI only for narrative enrichment.

## Project Overview

The scanner focuses on:

- Repositories and protected branches
- Pull request governance
- Build and release pipelines
- Variable groups and secret handling
- Service connections
- Environment approvals and checks
- Privileged role assignments and contributor breadth
- Retention and audit-evidence signals

Outputs include:

- Normalized findings JSON
- Compliance-mapped findings JSON
- Detailed Markdown report
- Executive CISO Markdown and PDF export
- Streamlit web UI for viewing, filtering, and downloading reports

## Architecture

The project is intentionally split into deterministic stages:

1. `scanners/`
   Deterministic Azure DevOps API inspection for repos, pipelines, and access.
2. `services/mapping.py`
   Structured control mapping from check IDs to DORA, NIS2, ISO 27001, and EBA references.
3. `services/enrichment.py`
   Optional Azure OpenAI enrichment for remediation and management language.
4. `services/reporting.py`
   Jinja2-based Markdown rendering and PDF export.
5. `ui.py`
   Streamlit dashboard for interactive review and report download.

Key design choices:

- Deterministic scan evidence is always the source of truth.
- AI-generated content is clearly marked and isolated from raw evidence.
- Best-effort checks are labeled where Azure DevOps API coverage is incomplete.
- Logging avoids direct secret output.
- The layout is ready for future containerization or scheduled execution.

## Folder Structure

```text
.
├── .env.example
├── .gitignore
├── .dockerignore
├── .streamlit
│   └── config.toml
├── Dockerfile
├── README.md
├── app_meta.py
├── initial_prompt.md
├── requirements.txt
├── start.sh
├── ui.py
├── dora_devops_scanner.py
├── __init__.py
├── __main__.py
├── cli.py
├── config.py
├── logging_config.py
├── clients
│   ├── __init__.py
│   ├── azdo.py
│   └── azure_openai.py
├── data
│   └── control_mapping.yml
├── models
│   ├── __init__.py
│   └── findings.py
├── scanners
│   ├── __init__.py
│   ├── base.py
│   ├── devops.py
│   ├── permissions.py
│   ├── pipelines.py
│   └── repositories.py
├── services
│   ├── __init__.py
│   ├── enrichment.py
│   ├── io.py
│   ├── mapping.py
│   ├── reporting.py
│   ├── sample_data.py
│   └── secret_detection.py
├── templates
│   ├── ciso_report.md.j2
│   └── report.md.j2
├── samples
│   ├── sample_ciso_report.md
│   ├── sample_findings.json
│   └── sample_report.md
└── tests
    ├── conftest.py
    ├── test_mapping.py
    ├── test_reporting.py
    └── test_secret_detection.py
```

## Setup

Supported target runtime: Python `3.11+`.

Quick start:

```bash
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

If `python3.11` is not available, `./start.sh` falls back to the system `python3`, but the intended runtime remains `3.11+`.

## Azure DevOps PAT Guidance

Use a dedicated read-only PAT where possible. Exact PAT scope names can vary in the Azure DevOps UI, so validate them against your tenant, but the scanner generally benefits from read access to:

- Code / repositories
- Policy configurations
- Build definitions
- Release definitions
- Variable groups
- Service connections
- Environments / checks
- User entitlements or identity metadata where available

Use the minimum scope set that allows your required evidence collection. Do not reuse a broad administrator PAT if a narrower read-only token is sufficient.

## Azure OpenAI Configuration

Azure OpenAI is optional and only used for enrichment. It does not perform scanning or determine findings.

Set:

- `AZURE_OPENAI_ENDPOINT`
- `AZURE_OPENAI_API_KEY`
- `AZURE_OPENAI_DEPLOYMENT`
- `AZURE_OPENAI_API_VERSION`

Example CLI usage with AI enrichment:

```bash
python -m dora_devops_scanner report --input reports/mapped_findings.json --output-dir reports --ai
python -m dora_devops_scanner export ciso --input reports/mapped_findings.json --output-dir reports --ai
```

## Usage Examples

Run a sample scan:

```bash
python -m dora_devops_scanner scan devops --sample-data --output reports/findings.json
python -m dora_devops_scanner map dora --input reports/findings.json --output reports/mapped_findings.json
python -m dora_devops_scanner report --input reports/mapped_findings.json --output-dir reports
python -m dora_devops_scanner export ciso --input reports/mapped_findings.json --output-dir reports
```

Run a live scan:

```bash
python -m dora_devops_scanner scan devops --output reports/findings.json
```

Start the web UI:

```bash
chmod +x start.sh
./start.sh
```

## Streamlit UI

`ui.py` provides:

- Sample-data demo mode
- Live Azure DevOps scan trigger
- Upload of normalized findings JSON
- Severity, status, and category filtering
- Inline compliance mappings
- Optional Azure OpenAI enrichment trigger
- Direct download of JSON, Markdown, and PDF outputs

## Azure Deployment Path

The repo now includes a `Dockerfile` and `.streamlit/config.toml`, which gives you a clean path to Azure later.

- Azure App Service: best when you want a managed web app with minimal container operations overhead.
- Azure Container Apps: better when you want container-native deployment, revisions, and more flexibility around future background jobs or API sidecars.

Both Azure App Service and Azure Container Apps support containerized Python web apps. Streamlit's own deployment guidance also recommends containerizing for self-hosted deployments.

## Security Notes

- PATs and API keys are loaded from environment variables or `.env`.
- Logging intentionally avoids printing tokens.
- Findings include evidence text but should still be reviewed before external sharing.
- Secret detection is pattern-based and should be complemented with repository-native secret scanning.

## Limitations

- Several Azure DevOps permission and approval details are only partially exposed through stable REST endpoints.
- Force-push and policy-bypass checks are best-effort and may require manual validation.
- YAML parsing is heuristically pattern-based rather than a full pipeline execution model.
- Service-connection least-privilege analysis is inferential unless deeper ARM or Entra evidence is added.
- PDF rendering uses lightweight HTML conversion and is optimized for portability rather than pixel-perfect formatting.

## Samples

Sample deliverables are included under `samples/`:

- `sample_findings.json`
- `sample_report.md`
- `sample_ciso_report.md`

## TODO / Future Enhancements

- Add first-class Azure DevOps pagination and continuation-token handling.
- Expand security-role discovery with deeper project and pipeline permission endpoints.
- Add repository file traversal to scan multiple YAML templates and referenced pipeline templates.
- Add scheduled scan mode and historical diffing between runs.
- Export evidence packages as zipped JSON, Markdown, and PDF bundles.
- Add container image, CI pipeline, and Azure deployment manifests.
- Add richer charts and trend views in the Streamlit UI.
- Add optional Entra ID and Azure RBAC correlation for service principals behind service connections.


# # # # #. #

- calisiyor

# # # #
- next :
1. Connect to a Real Azure DevOps Org
Right now it runs on sample data. First real step:

# .env
AZDO_ORG_URL=https://dev.azure.com/your-actual-org
AZDO_PROJECT=your-project   # or "all" to scan everything
AZDO_PAT=your-pat-token
Your PAT needs these scopes:

Code (Read) — repos, branch policies
Build (Read) — pipelines, definitions
Release (Read) — release pipelines
Project and Team (Read) — permissions, members
Identity (Read) — user entitlements
Then hit "Run Live Azure DevOps Scan" in the sidebar — that's already wired up in ui.py.

2. Wire Up Azure OpenAI Enrichment
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com
AZURE_OPENAI_API_KEY=your-key
AZURE_OPENAI_DEPLOYMENT=gpt-4o
Once set, the "Apply Azure OpenAI Enrichment" button in the sidebar activates. It enriches each fail/warn finding with risk descriptions, remediation steps, and CISO-ready summaries.

3. Real-World Deployment Options
Option A — Azure Container Apps (recommended)

Cheapest, serverless, scales to zero:

# Dockerfile is already in the project
# Just push to Azure Container Registry and deploy
az containerapp create \
  --name dora-scanner \
  --resource-group your-rg \
  --image your-acr.azurecr.io/dora-scanner:latest \
  --env-vars AZDO_ORG_URL=... AZDO_PAT=secretref:pat ...
Option B — Azure App Service

If you want a persistent URL with custom domain + SSL, App Service (B1 tier ~$13/mo) is the simplest path from the Azure Portal.

Option C — Azure DevOps Pipeline job

Run the CLI scanner as a scheduled pipeline step, export JSON findings, and publish them as pipeline artifacts. No hosting needed.

4. Improvements Worth Making
Security

Move secrets to Azure Key Vault — never pass PAT as plain env var in production
Add --read-only PAT with minimal scopes, document it in README
Add auth to the Streamlit app (Azure AD / Entra ID via msal-streamlit or a reverse proxy)
Scanning depth

repositories.py
 — add checks for signed commits, CODEOWNERS files
pipelines.py
 — detect pipeline runs that skipped approvals
Add a 
service_connections.py
 for over-privileged service principals
UI

Replace st.table with st.dataframe for sortable/filterable tables
Add a trend chart — store scan results in a SQLite or Cosmos DB and plot severity over time
Add a "Schedule Scan" button that writes a cron config
Reporting

The PDF export works but fpdf2's HTML renderer is basic — swap to weasyprint for proper CSS-styled PDFs
Add an email export via Azure Communication Services
CI/CD

Add a GitHub Actions or Azure Pipelines workflow that runs pytest on every PR
Add ruff linting and mypy type checking to the pipeline
5. LangChain — Worth It?
For this project specifically: not yet. Here's the honest breakdown:

Need	Current approach	LangChain adds value?
AI enrichment per finding	Direct Azure OpenAI call	No — overkill
Multi-step reasoning chains	Not needed	Maybe later
RAG over compliance docs	Not implemented	Yes — good fit
Agent that auto-remediates	Not in scope	Yes — future
Where LangChain would genuinely help is if you want to add a "chat with your findings" feature — e.g. "show me all DORA Article 9 gaps" as a natural language query over the scan results. That's a solid v2 feature.

Quick wins you can do today
Fill in .env with real credentials and run a live scan
Run 
start.sh
 with PORT=8502 if you want a second instance
Try AZDO_PROJECT=all to scan your entire org at once
Hit "Download Executive PDF" and send it to a stakeholder — it's already formatted for that
The bones are solid. The biggest gap between demo and production is auth on the web app and secrets management via Key Vault.