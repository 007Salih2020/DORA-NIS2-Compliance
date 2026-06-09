from __future__ import annotations

from typing import Any, Dict, List

from models import Finding, FindingStatus, Severity
from scanners.base import BaseScanner


class PermissionScanner(BaseScanner):
    category = "identity_and_access_governance"

    HIGH_PRIVILEGE_GROUPS = {
        "project collection administrators": Severity.high,
        "project administrators": Severity.high,
        "build administrators": Severity.medium,
        "release administrators": Severity.medium,
    }

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        entitlements = self.client.list_user_entitlements()
        contributor_count = 0

        for entitlement in entitlements:
            user = entitlement.get("user") or {}
            identity = (
                user.get("principalName")
                or user.get("mailAddress")
                or user.get("displayName")
                or "unknown-user"
            )
            matched_groups = self._matched_groups(entitlement)
            for group_name, severity in matched_groups:
                findings.append(
                    self.build_finding(
                        check_id="high_privilege_assignment",
                        title="High-privilege Azure DevOps assignment detected",
                        severity=severity,
                        status=FindingStatus.warn,
                        description=(
                            f"Identity {identity} appears associated with '{group_name}', which should be tightly controlled and periodically reviewed."
                        ),
                        resource_type="identity",
                        resource_id=identity,
                        resource_name=identity,
                        evidence=self.evidence_items(
                            [f"group={group_name}", f"project={self.config.azdo_project or 'unknown'}"],
                            source="Azure DevOps User Entitlements API",
                            endpoint="_apis/userentitlements",
                        ),
                        raw_data={"identity": identity, "group": group_name},
                        best_effort=True,
                    )
                )

            contributor_count += self._contributor_memberships(entitlement)

        if contributor_count > 15:
            findings.append(
                self.build_finding(
                    check_id="broad_contributor_access",
                    title="Contributor access appears broadly assigned",
                    severity=Severity.medium,
                    status=FindingStatus.warn,
                    description=(
                        "The entitlement data suggests a large contributor population, which can increase the need for tighter repo and pipeline scoping."
                    ),
                    resource_type="project",
                    resource_id=self.config.azdo_project or "project",
                    resource_name=self.config.azdo_project or "project",
                    evidence=self.evidence_items(
                        [f"contributorMembershipCount={contributor_count}"],
                        source="Azure DevOps User Entitlements API",
                        endpoint="_apis/userentitlements",
                    ),
                    best_effort=True,
                )
            )
        elif contributor_count:
            findings.append(
                self.build_finding(
                    check_id="contributor_population_observed",
                    title="Contributor access population captured",
                    severity=Severity.info,
                    status=FindingStatus.info,
                    description="Contributor-group membership was detected and included in the access review evidence set.",
                    resource_type="project",
                    resource_id=self.config.azdo_project or "project",
                    resource_name=self.config.azdo_project or "project",
                    evidence=self.evidence_items(
                        [f"contributorMembershipCount={contributor_count}"],
                        source="Azure DevOps User Entitlements API",
                        endpoint="_apis/userentitlements",
                    ),
                    best_effort=True,
                )
            )

        return findings

    def _matched_groups(self, entitlement: Dict[str, Any]) -> List[tuple[str, Severity]]:
        matched: List[tuple[str, Severity]] = []
        seen = set()
        project_entries = self._project_entitlements(entitlement)
        raw_project_entries = entitlement.get("projectEntitlements") or []

        for entry in project_entries:
            group = entry.get("group") or {}
            group_name = str(group.get("displayName") or "").strip()
            lowered = group_name.lower()
            for fragment, severity in self.HIGH_PRIVILEGE_GROUPS.items():
                if fragment in lowered and group_name not in seen:
                    matched.append((group_name, severity))
                    seen.add(group_name)

        if not matched and not raw_project_entries:
            extensions = entitlement.get("extensions") or {}
            for raw_value in extensions.values():
                group_name = str(raw_value or "").strip()
                lowered = group_name.lower()
                for fragment, severity in self.HIGH_PRIVILEGE_GROUPS.items():
                    if fragment in lowered and group_name not in seen:
                        matched.append((group_name, severity))
                        seen.add(group_name)
        return matched

    def _contributor_memberships(self, entitlement: Dict[str, Any]) -> int:
        memberships = 0
        for entry in self._project_entitlements(entitlement):
            group = entry.get("group") or {}
            group_name = str(group.get("displayName") or "").lower()
            if "contributors" in group_name:
                memberships += 1
        return memberships

    def _project_entitlements(self, entitlement: Dict[str, Any]) -> List[Dict[str, Any]]:
        entries = entitlement.get("projectEntitlements") or []
        if self.config.targets_all_projects():
            return list(entries)

        target_project = self.config.azdo_project.strip().lower()
        filtered: List[Dict[str, Any]] = []
        for entry in entries:
            project_names = [
                entry.get("projectRef", {}).get("name"),
                entry.get("project", {}).get("name"),
                entry.get("projectReference", {}).get("name"),
                entry.get("projectName"),
            ]
            if any(str(project_name or "").strip().lower() == target_project for project_name in project_names):
                filtered.append(entry)
        return filtered
