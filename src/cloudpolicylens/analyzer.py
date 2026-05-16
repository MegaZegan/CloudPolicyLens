from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import PolicyFinding

SENSITIVE_ACTIONS = {
    "iam:createaccesskey",
    "iam:passrole",
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
    "iam:updateassumerolepolicy",
    "sts:assumerole",
    "kms:decrypt",
    "secretsmanager:getsecretvalue",
}


def load_policy(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        policy = json.load(handle)
    if not isinstance(policy, dict):
        raise ValueError("Policy root must be a JSON object")
    return policy


def analyze_policy(policy: dict[str, Any]) -> list[PolicyFinding]:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise ValueError("Policy Statement must be an object or list")

    findings: list[PolicyFinding] = []
    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            continue
        findings.extend(_analyze_statement(index, statement))
    return sorted(findings, key=lambda finding: finding.sort_key(), reverse=True)


def _analyze_statement(index: int, statement: dict[str, Any]) -> list[PolicyFinding]:
    effect = str(statement.get("Effect", "")).lower()
    actions = _as_list(statement.get("Action"))
    not_actions = _as_list(statement.get("NotAction"))
    resources = _as_list(statement.get("Resource"))
    principal = statement.get("Principal")
    condition = statement.get("Condition", {})
    normalized_actions = [action.lower() for action in actions]

    findings: list[PolicyFinding] = []
    if effect == "allow" and any(action in {"*", "*:*"} for action in normalized_actions):
        findings.append(
            _finding(
                "CPL-001",
                "Administrative wildcard action",
                "critical",
                index,
                "This statement allows every action.",
                "Replace broad administrator access with least-privilege service actions.",
                {"Action": actions},
            )
        )

    wildcard_services = [action for action in normalized_actions if action.endswith(":*")]
    if effect == "allow" and wildcard_services:
        findings.append(
            _finding(
                "CPL-002",
                "Wildcard service permission",
                "high",
                index,
                f"This statement grants all actions for: {', '.join(wildcard_services)}.",
                "Scope the action list to specific API calls required by the workload.",
                {"Action": actions},
            )
        )

    sensitive = _matching_sensitive_actions(normalized_actions)
    if effect == "allow" and sensitive and any(resource == "*" for resource in resources):
        findings.append(
            _finding(
                "CPL-003",
                "Sensitive action on all resources",
                "high",
                index,
                f"Sensitive actions are allowed against every resource: {', '.join(sensitive)}.",
                "Constrain Resource to exact ARNs and add conditions where possible.",
                {"Action": actions, "Resource": resources},
            )
        )

    if effect == "allow" and _principal_is_public(principal):
        findings.append(
            _finding(
                "CPL-004",
                "Public principal in allow statement",
                "critical",
                index,
                "The statement can be used by a public principal.",
                "Replace public principals with specific trusted accounts, roles, or services.",
                {"Principal": principal},
            )
        )

    if effect == "allow" and any(_action_matches(action, "iam:passrole") for action in normalized_actions):
        if any(resource == "*" for resource in resources) or "iam:PassedToService" not in str(condition):
            findings.append(
                _finding(
                    "CPL-005",
                    "Unbounded PassRole permission",
                    "high",
                    index,
                    "iam:PassRole is not tightly constrained by role ARN and passed-to service.",
                    "Limit PassRole to specific role ARNs and require iam:PassedToService conditions.",
                    {"Action": actions, "Resource": resources, "Condition": condition},
                )
            )

    if effect == "allow" and sensitive and not _has_mfa_condition(condition):
        findings.append(
            _finding(
                "CPL-006",
                "Sensitive identity action without MFA guardrail",
                "medium",
                index,
                "Sensitive identity or secret access is allowed without an MFA condition.",
                "Require aws:MultiFactorAuthPresent or move access behind a controlled role.",
                {"Action": actions, "Condition": condition},
            )
        )

    if effect == "allow" and not_actions:
        findings.append(
            _finding(
                "CPL-007",
                "Broad Allow with NotAction",
                "high",
                index,
                "Allow plus NotAction can grant more access than reviewers expect.",
                "Prefer explicit Action lists for allow statements.",
                {"NotAction": not_actions},
            )
        )

    return findings


def _finding(
    rule_id: str,
    title: str,
    severity: str,
    statement_index: int,
    message: str,
    remediation: str,
    evidence: dict[str, Any],
) -> PolicyFinding:
    return PolicyFinding(rule_id, title, severity, statement_index, message, remediation, evidence)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _action_matches(action: str, expected: str) -> bool:
    service, _, name = expected.partition(":")
    return action == expected or action == f"{service}:*" or action in {"*", "*:*"} or name == "*"


def _matching_sensitive_actions(actions: list[str]) -> list[str]:
    matches: list[str] = []
    for action in actions:
        if action in {"*", "*:*"}:
            return sorted(SENSITIVE_ACTIONS)
        if action.endswith(":*"):
            service = action.split(":", 1)[0]
            matches.extend(item for item in SENSITIVE_ACTIONS if item.startswith(f"{service}:"))
        elif action in SENSITIVE_ACTIONS:
            matches.append(action)
    return sorted(set(matches))


def _principal_is_public(principal: Any) -> bool:
    if principal == "*" or principal == ["*"]:
        return True
    if isinstance(principal, dict):
        return any(value == "*" or value == ["*"] for value in principal.values())
    return False


def _has_mfa_condition(condition: Any) -> bool:
    return "aws:MultiFactorAuthPresent" in json.dumps(condition)
