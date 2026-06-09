from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppConfig(BaseSettings):
    """Application configuration loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    azdo_org_url: str = ""
    azdo_project: str = ""
    azdo_pat: Optional[SecretStr] = None

    azure_openai_endpoint: str = ""
    azure_openai_api_key: Optional[SecretStr] = None
    azure_openai_deployment: str = ""
    azure_openai_api_version: str = "2024-02-01"

    report_output_dir: Path = Path("reports")
    log_level: str = "INFO"
    request_timeout_seconds: int = 30

    def targets_all_projects(self) -> bool:
        return self.azdo_project.strip().lower() in {"all", "*"}

    def has_azure_devops_credentials(self) -> bool:
        return bool(
            self.azdo_org_url.strip()
            and self.azdo_project.strip()
            and self.azdo_pat
            and self.azdo_pat.get_secret_value().strip()
        )

    def has_azure_openai_credentials(self) -> bool:
        return bool(
            self.azure_openai_endpoint.strip()
            and self.azure_openai_deployment.strip()
            and self.azure_openai_api_key
            and self.azure_openai_api_key.get_secret_value().strip()
        )

    def ensure_output_dir(self) -> Path:
        self.report_output_dir.mkdir(parents=True, exist_ok=True)
        return self.report_output_dir

    def safe_dict(self) -> Dict[str, Any]:
        return {
            "azdo_org_url": self.azdo_org_url,
            "azdo_project": self.azdo_project,
            "azdo_pat": "***" if self.azdo_pat else "",
            "azure_openai_endpoint": self.azure_openai_endpoint,
            "azure_openai_api_key": "***" if self.azure_openai_api_key else "",
            "azure_openai_deployment": self.azure_openai_deployment,
            "azure_openai_api_version": self.azure_openai_api_version,
            "report_output_dir": str(self.report_output_dir),
            "log_level": self.log_level,
            "request_timeout_seconds": self.request_timeout_seconds,
        }
