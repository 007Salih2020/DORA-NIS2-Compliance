from __future__ import annotations

import re
from typing import List


class SecretDetectionService:
    SECRET_NAME_PATTERN = re.compile(
        r"(secret|password|passwd|token|apikey|api_key|clientsecret|connectionstring|privatekey)",
        flags=re.IGNORECASE,
    )
    KEY_VALUE_PATTERN = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(.+?)\s*$")
    SAFE_VALUE_HINTS = (
        "$(",
        "${{",
        "azurekeyvault",
        "@microsoft.keyvault",
        "$(System.",
        "$(Build.",
        "$(Release.",
        "***",
    )

    def looks_like_secret_name(self, name: str) -> bool:
        return bool(self.SECRET_NAME_PATTERN.search(name))

    def find_hardcoded_secrets(self, text: str) -> List[str]:
        matches: List[str] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = self.KEY_VALUE_PATTERN.match(stripped)
            if not match:
                continue
            key, value = match.groups()
            if not self.looks_like_secret_name(key):
                continue
            normalized = value.strip().strip("'").strip('"')
            lowered = normalized.lower()
            if not normalized or any(marker in normalized for marker in self.SAFE_VALUE_HINTS):
                continue
            if lowered in {"true", "false", "null", "none"}:
                continue
            if len(normalized) < 6:
                continue
            matches.append(f"Line {line_number}: {key} appears to contain a plaintext secret value.")
        return matches

    def uses_secret_reference(self, text: str) -> bool:
        lowered = text.lower()
        return any(
            marker in lowered
            for marker in (
                "azurekeyvault@",
                "azure key vault",
                "azurekeyvault",
                "keyvault",
                "$(",
                "variables:",
                "group:",
            )
        )
