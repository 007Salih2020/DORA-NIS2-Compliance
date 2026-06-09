from __future__ import annotations

import base64
import logging
from typing import Any, Dict, List, Optional, Union
from urllib.parse import quote, urlparse

import httpx

from config import AppConfig

logger = logging.getLogger(__name__)


class AzureDevOpsClient:
    """Minimal Azure DevOps REST wrapper with safe failure semantics."""

    api_version = "7.1-preview.1"

    def __init__(self, config: AppConfig):
        self.config = config
        self.org_url = config.azdo_org_url.rstrip("/")
        self.project = config.azdo_project
        token = config.azdo_pat.get_secret_value() if config.azdo_pat else ""
        encoded = base64.b64encode(f":{token}".encode("utf-8")).decode("utf-8")
        self.headers = {
            "Authorization": f"Basic {encoded}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        self.client = httpx.Client(timeout=config.request_timeout_seconds, headers=self.headers)

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> "AzureDevOpsClient":
        return self

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()

    def _org_name(self) -> str:
        return urlparse(self.org_url).path.strip("/")

    def _rewrite_base(self, prefix: str) -> str:
        parsed = urlparse(self.org_url)
        org_name = parsed.path.strip("/")
        return f"{parsed.scheme}://{prefix}.{parsed.netloc}/{org_name}"

    @property
    def release_base_url(self) -> str:
        return self._rewrite_base("vsrm")

    @property
    def entitlement_base_url(self) -> str:
        return self._rewrite_base("vsaex")

    def _build_url(self, path: str, project_scoped: bool = True, base_url: Optional[str] = None) -> str:
        normalized = path.lstrip("/")
        root = base_url or self.org_url
        if project_scoped:
            return f"{root}/{self.project}/{normalized}"
        return f"{root}/{normalized}"

    def _request_json(
        self,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        project_scoped: bool = True,
        base_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        url = self._build_url(path, project_scoped=project_scoped, base_url=base_url)
        response = self.client.get(url, params=params)
        response.raise_for_status()
        return response.json()

    def _request_text(
        self,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        project_scoped: bool = True,
        base_url: Optional[str] = None,
    ) -> str:
        url = self._build_url(path, project_scoped=project_scoped, base_url=base_url)
        response = self.client.get(url, params=params)
        response.raise_for_status()
        return response.text

    @staticmethod
    def _values(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        values = payload.get("value", [])
        return values if isinstance(values, list) else []

    def _safe_values(
        self,
        label: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        project_scoped: bool = True,
        base_url: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        try:
            payload = self._request_json(
                path,
                params=params,
                project_scoped=project_scoped,
                base_url=base_url,
            )
            return self._values(payload)
        except httpx.HTTPError as exc:
            logger.warning("Azure DevOps API call failed for %s: %s", label, exc)
            return []

    def list_repositories(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "repositories",
            "_apis/git/repositories",
            params={"api-version": "7.1-preview.1"},
        )

    def list_projects(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "projects",
            "_apis/projects",
            params={"$top": 1000, "api-version": "7.1-preview.4"},
            project_scoped=False,
        )

    def list_repository_refs(self, repository_id: str) -> List[Dict[str, Any]]:
        encoded_repo = quote(repository_id, safe="")
        return self._safe_values(
            "repository refs",
            f"_apis/git/repositories/{encoded_repo}/refs",
            params={"filter": "heads/", "api-version": "7.1-preview.1"},
        )

    def list_policy_configurations(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "policy configurations",
            "_apis/policy/configurations",
            params={"api-version": "7.1-preview.1"},
        )

    def list_build_definitions(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "build definitions",
            "_apis/build/definitions",
            params={
                "includeAllProperties": "true",
                "api-version": "7.1-preview.7",
            },
        )

    def list_release_definitions(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "release definitions",
            "_apis/release/definitions",
            params={"api-version": "7.1-preview.4"},
            base_url=self.release_base_url,
        )

    def list_variable_groups(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "variable groups",
            "_apis/distributedtask/variablegroups",
            params={"api-version": "7.1-preview.2"},
        )

    def list_service_endpoints(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "service endpoints",
            "_apis/serviceendpoint/endpoints",
            params={
                "includeDetails": "true",
                "api-version": "7.1-preview.4",
            },
        )

    def list_environments(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "environments",
            "_apis/distributedtask/environments",
            params={"api-version": "7.1-preview.1"},
        )

    def list_environment_checks(self, environment_id: Union[int, str]) -> List[Dict[str, Any]]:
        return self._safe_values(
            "environment checks",
            "_apis/pipelines/checks/configurations",
            params={
                "resourceType": "environment",
                "resourceId": str(environment_id),
                "api-version": "7.1-preview.1",
            },
        )

    def list_user_entitlements(self) -> List[Dict[str, Any]]:
        return self._safe_values(
            "user entitlements",
            "_apis/userentitlements",
            params={"top": 1000, "api-version": "7.1-preview.3"},
            project_scoped=False,
            base_url=self.entitlement_base_url,
        )

    def get_repository_file_content(
        self,
        repository_id: str,
        file_path: str,
        version: Optional[str] = None,
    ) -> Optional[str]:
        encoded_repo = quote(repository_id, safe="")
        params: Dict[str, Any] = {
            "path": file_path,
            "includeContent": "true",
            "resolveLfs": "true",
            "api-version": "7.1-preview.1",
        }
        if version:
            params["versionDescriptor.version"] = version.replace("refs/heads/", "")
            params["versionDescriptor.versionType"] = "branch"
        try:
            return self._request_text(
                f"_apis/git/repositories/{encoded_repo}/items",
                params=params,
            )
        except httpx.HTTPError as exc:
            logger.warning("Could not fetch repository file %s from %s: %s", file_path, repository_id, exc)
            return None
