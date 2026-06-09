from __future__ import annotations

from typing import Any, Dict, List

from models import Finding, FindingStatus, Severity
from scanners.base import BaseScanner


class RepositoryScanner(BaseScanner):
    category = "repo_branch_governance"

    PROTECTED_BRANCH_KEYWORDS = ("refs/heads/main", "refs/heads/master", "refs/heads/release")

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        repositories = self.client.list_repositories()
        policies = self.client.list_policy_configurations()

        for repository in repositories:
            repository_id = str(repository.get("id", "unknown"))
            repository_name = repository.get("name", repository_id)
            refs = self.client.list_repository_refs(repository_id)
            candidate_branches = self._protected_branches(refs, repository)
            repository_policies = [
                item
                for item in policies
                if self._policy_targets_repository(item, repository_id)
            ]

            for branch_name in candidate_branches:
                branch_policies = [
                    item for item in repository_policies if self._policy_targets_branch(item, branch_name)
                ]
                resource_id = f"{repository_id}:{branch_name}"
                resource_name = f"{repository_name}:{branch_name.replace('refs/heads/', '')}"

                if branch_policies:
                    findings.append(
                        self.build_finding(
                            check_id="protected_branch_policy_present",
                            title="Protected branch has policy coverage",
                            severity=Severity.info,
                            status=FindingStatus.pass_,
                            description=(
                                f"Branch {branch_name} has at least one Azure DevOps policy attached, "
                                "which supports protected-branch governance."
                            ),
                            resource_type="repository-branch",
                            resource_id=resource_id,
                            resource_name=resource_name,
                            evidence=self.evidence_items(
                                [f"Detected {len(branch_policies)} policy configuration(s) targeting {branch_name}."],
                                source="Azure DevOps Policy Configurations API",
                                endpoint="_apis/policy/configurations",
                            ),
                            raw_data={"policy_count": len(branch_policies)},
                        )
                    )
                else:
                    findings.append(
                        self.build_finding(
                            check_id="protected_branch_policy_missing",
                            title="Protected branch lacks policy protection",
                            severity=Severity.high,
                            status=FindingStatus.fail,
                            description=(
                                f"Branch {branch_name} appears to be business-critical but no Azure DevOps "
                                "branch policy was detected for it."
                            ),
                            resource_type="repository-branch",
                            resource_id=resource_id,
                            resource_name=resource_name,
                            evidence=self.evidence_items(
                                [f"No policy configuration matched {branch_name} for repository {repository_name}."],
                                source="Azure DevOps Policy Configurations API",
                                endpoint="_apis/policy/configurations",
                            ),
                            best_effort=True,
                        )
                    )

                findings.extend(self._reviewer_policy_findings(branch_policies, resource_id, resource_name))
                findings.extend(self._pr_governance_findings(branch_policies, resource_id, resource_name))
                findings.extend(self._branch_restriction_findings(branch_policies, resource_id, resource_name))

        return findings

    def _protected_branches(self, refs: List[Dict[str, Any]], repository: Dict[str, Any]) -> List[str]:
        protected = [
            ref.get("name", "")
            for ref in refs
            if any(ref.get("name", "").startswith(prefix) for prefix in self.PROTECTED_BRANCH_KEYWORDS)
        ]
        if not protected and repository.get("defaultBranch"):
            protected = [repository["defaultBranch"]]
        return protected or ["refs/heads/main"]

    @staticmethod
    def _policy_targets_repository(policy: Dict[str, Any], repository_id: str) -> bool:
        settings = policy.get("settings", {})
        scopes = settings.get("scope", [])
        if not scopes:
            return True
        for scope in scopes:
            if str(scope.get("repositoryId") or "") == repository_id:
                return True
        return False

    @staticmethod
    def _policy_targets_branch(policy: Dict[str, Any], branch_name: str) -> bool:
        settings = policy.get("settings", {})
        scopes = settings.get("scope", [])
        if not scopes:
            return True
        for scope in scopes:
            if scope.get("refName") == branch_name:
                return True
            if scope.get("matchKind") == "Prefix" and branch_name.startswith(scope.get("refName", "")):
                return True
        return False

    @staticmethod
    def _policy_by_name(policies: List[Dict[str, Any]], name_fragment: str) -> Dict[str, Any]:
        lowered = name_fragment.lower()
        for policy in policies:
            display_name = str(policy.get("type", {}).get("displayName", "")).lower()
            if lowered in display_name and policy.get("isEnabled", True):
                return policy
        return {}

    def _reviewer_policy_findings(
        self,
        policies: List[Dict[str, Any]],
        resource_id: str,
        resource_name: str,
    ) -> List[Finding]:
        findings: List[Finding] = []
        reviewer_policy = self._policy_by_name(policies, "minimum number of reviewers")
        settings = reviewer_policy.get("settings", {})
        minimum_approvers = int(settings.get("minimumApproverCount") or 0)
        creator_vote_counts = bool(settings.get("creatorVoteCounts"))

        if minimum_approvers >= 2 and reviewer_policy.get("isBlocking", True):
            findings.append(
                self.build_finding(
                    check_id="minimum_reviewers_configured",
                    title="Minimum PR reviewers enforced",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description=f"Minimum reviewer policy requires at least {minimum_approvers} reviewer(s).",
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        [f"minimumApproverCount={minimum_approvers}", f"isBlocking={reviewer_policy.get('isBlocking')}"],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    raw_data=settings,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="minimum_reviewers_missing",
                    title="Minimum PR reviewers are not sufficiently enforced",
                    severity=Severity.high,
                    status=FindingStatus.fail,
                    description=(
                        "Protected branch review policy is missing, non-blocking, or configured with fewer than two reviewers."
                    ),
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        [f"Detected minimumApproverCount={minimum_approvers}", f"Blocking={reviewer_policy.get('isBlocking')}"],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    raw_data=settings,
                )
            )

        if reviewer_policy and not creator_vote_counts:
            findings.append(
                self.build_finding(
                    check_id="self_approval_blocked",
                    title="Self-approval is blocked for pull requests",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description="The minimum-reviewers policy does not count the creator vote toward approval.",
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        ["creatorVoteCounts=False"],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    raw_data=settings,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="self_approval_allowed",
                    title="Pull request creators may be able to self-approve",
                    severity=Severity.medium,
                    status=FindingStatus.fail,
                    description=(
                        "The current reviewer policy suggests PR creators can count their own vote or no reviewer policy is attached."
                    ),
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        [f"creatorVoteCounts={creator_vote_counts}", "Manual validation recommended for exceptions and bypass permissions."],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    raw_data=settings,
                    best_effort=not bool(reviewer_policy),
                )
            )

        return findings

    def _pr_governance_findings(
        self,
        policies: List[Dict[str, Any]],
        resource_id: str,
        resource_name: str,
    ) -> List[Finding]:
        checks = [
            (
                "required reviewers",
                "required_reviewers_missing",
                "Required reviewers policy missing",
                "No enabled required-reviewers policy was found on the protected branch.",
            ),
            (
                "comment resolution",
                "comment_resolution_policy_missing",
                "Comment resolution policy missing",
                "No enabled comment-resolution policy was found on the protected branch.",
            ),
            (
                "work item linking",
                "work_item_linking_policy_missing",
                "Work-item linking policy missing",
                "No enabled linked-work-item policy was found on the protected branch.",
            ),
            (
                "build",
                "build_validation_policy_missing",
                "Build validation policy missing",
                "No enabled build-validation policy was found on the protected branch.",
            ),
        ]
        findings: List[Finding] = []
        for fragment, check_id, title, failure_description in checks:
            policy = self._policy_by_name(policies, fragment)
            if policy and policy.get("isBlocking", True):
                findings.append(
                    self.build_finding(
                        check_id=f"{check_id}_pass",
                        title=title.replace("missing", "configured"),
                        severity=Severity.info,
                        status=FindingStatus.pass_,
                        description=f"Policy '{policy.get('type', {}).get('displayName')}' is enabled and blocking.",
                        resource_type="repository-branch",
                        resource_id=resource_id,
                        resource_name=resource_name,
                        evidence=self.evidence_items(
                            [f"type={policy.get('type', {}).get('displayName')}", f"isBlocking={policy.get('isBlocking')}"],
                            source="Azure DevOps Policy Configurations API",
                            endpoint="_apis/policy/configurations",
                        ),
                        raw_data=policy.get("settings", {}),
                    )
                )
            else:
                findings.append(
                    self.build_finding(
                        check_id=check_id,
                        title=title,
                        severity=Severity.medium,
                        status=FindingStatus.fail,
                        description=failure_description,
                        resource_type="repository-branch",
                        resource_id=resource_id,
                        resource_name=resource_name,
                        evidence=self.evidence_items(
                            [f"No blocking policy matched fragment '{fragment}'."],
                            source="Azure DevOps Policy Configurations API",
                            endpoint="_apis/policy/configurations",
                        ),
                        best_effort=True,
                    )
                )
        return findings

    def _branch_restriction_findings(
        self,
        policies: List[Dict[str, Any]],
        resource_id: str,
        resource_name: str,
    ) -> List[Finding]:
        findings: List[Finding] = []
        blocking_policies = [policy for policy in policies if policy.get("isBlocking", False) and policy.get("isEnabled", True)]
        disabled_policies = [policy for policy in policies if not policy.get("isEnabled", True)]

        if blocking_policies:
            findings.append(
                self.build_finding(
                    check_id="direct_push_restriction_present",
                    title="Protected branch has blocking controls",
                    severity=Severity.info,
                    status=FindingStatus.pass_,
                    description=(
                        "Blocking policies on the branch reduce the likelihood of uncontrolled direct pushes to a protected branch."
                    ),
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        [f"Detected {len(blocking_policies)} blocking policy configuration(s)."],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    best_effort=True,
                )
            )
        else:
            findings.append(
                self.build_finding(
                    check_id="direct_push_restriction_missing",
                    title="Direct push restrictions are not evident",
                    severity=Severity.high,
                    status=FindingStatus.fail,
                    description=(
                        "No blocking branch policy was detected, so direct update controls for the protected branch are weak or not visible."
                    ),
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        ["No enabled blocking policy configuration was found for the protected branch."],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    best_effort=True,
                )
            )

        if disabled_policies or not blocking_policies:
            findings.append(
                self.build_finding(
                    check_id="branch_bypass_possible",
                    title="Branch policy bypass or force-update risk remains",
                    severity=Severity.medium,
                    status=FindingStatus.warn,
                    description=(
                        "The REST-visible policy set is missing blocking coverage or contains disabled entries, so force-update or bypass risk remains."
                    ),
                    resource_type="repository-branch",
                    resource_id=resource_id,
                    resource_name=resource_name,
                    evidence=self.evidence_items(
                        [
                            f"blockingPolicies={len(blocking_policies)}",
                            f"disabledPolicies={len(disabled_policies)}",
                            "Repository permission-level bypass settings require manual validation.",
                        ],
                        source="Azure DevOps Policy Configurations API",
                        endpoint="_apis/policy/configurations",
                    ),
                    best_effort=True,
                )
            )

        return findings
