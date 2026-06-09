from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx

from config import AppConfig

logger = logging.getLogger(__name__)


class AzureOpenAIClient:
    """Azure OpenAI client used only for report enrichment."""

    def __init__(self, config: AppConfig):
        self.config = config
        self.endpoint = config.azure_openai_endpoint.rstrip("/")
        self.deployment = config.azure_openai_deployment
        self.api_version = config.azure_openai_api_version
        self.api_key = config.azure_openai_api_key.get_secret_value() if config.azure_openai_api_key else ""
        self.client = httpx.Client(
            timeout=config.request_timeout_seconds,
            headers={
                "api-key": self.api_key,
                "Content-Type": "application/json",
            },
        )

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> "AzureOpenAIClient":
        return self

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()

    def enrich_finding(self, payload: Dict[str, Any]) -> Optional[Dict[str, str]]:
        url = (
            f"{self.endpoint}/openai/deployments/{quote(self.deployment, safe='')}"
            f"/chat/completions?api-version={self.api_version}"
        )
        system_prompt = (
            "You generate concise compliance-report enrichment for DevSecOps findings. "
            "Return only valid JSON with keys: risk_description, remediation_recommendation, "
            "auditor_evidence_summary, management_summary. Do not add markdown."
        )
        request_payload = {
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": json.dumps(payload, ensure_ascii=True),
                },
            ],
            "temperature": 0.1,
            "max_tokens": 400,
        }
        try:
            response = self.client.post(url, json=request_payload)
            response.raise_for_status()
            content = response.json()["choices"][0]["message"]["content"]
            return json.loads(content)
        except (httpx.HTTPError, KeyError, IndexError, json.JSONDecodeError) as exc:
            logger.warning("Azure OpenAI enrichment failed: %s", exc)
            return None
