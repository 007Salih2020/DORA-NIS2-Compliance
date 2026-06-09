from config import AppConfig
from models import Finding, FindingStatus, ResourceRef, ScanMetadata, ScanResult, Severity
from scanners.devops import DevOpsScanner


def test_scan_all_projects_aggregates_and_tags_findings(monkeypatch) -> None:
    class FakeClient:
        def __init__(self, config):
            self.config = config

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return None

        def list_projects(self):
            return [{"name": "proj-a"}, {"name": "proj-b"}]

    def fake_single_project_scan(self, config, *, include_passed):
        finding = Finding(
            check_id="protected_branch_policy_missing",
            title="Protected branch lacks policy protection",
            severity=Severity.high,
            status=FindingStatus.fail,
            category="repo_branch_governance",
            description="test finding",
            resource=ResourceRef(
                resource_type="repository-branch",
                identifier="repo-1:refs/heads/main",
                name="payments-api:main",
            ),
        )
        metadata = ScanMetadata(org_url=config.azdo_org_url, project=config.azdo_project)
        return ScanResult.build(metadata=metadata, findings=[finding])

    monkeypatch.setattr("scanners.devops.AzureDevOpsClient", FakeClient)
    monkeypatch.setattr(DevOpsScanner, "_scan_single_project", fake_single_project_scan)

    config = AppConfig(
        azdo_org_url="https://dev.azure.com/example-org",
        azdo_project="all",
        azdo_pat="fake-pat",
    )
    result = DevOpsScanner(config).scan()

    assert result.metadata.project == "all"
    assert len(result.findings) == 2
    assert {finding.raw_data["project"] for finding in result.findings} == {"proj-a", "proj-b"}
    assert {finding.resource.name for finding in result.findings} == {
        "proj-a/payments-api:main",
        "proj-b/payments-api:main",
    }
