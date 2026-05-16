from __future__ import annotations

from cloudpolicylens.analyzer import analyze_policy, load_policy


def test_risky_policy_triggers_core_rules() -> None:
    findings = analyze_policy(load_policy("samples/risky-policy.json"))
    rule_ids = {finding.rule_id for finding in findings}

    assert "CPL-001" in rule_ids
    assert "CPL-003" in rule_ids
    assert "CPL-004" in rule_ids
    assert "CPL-005" in rule_ids
    assert "CPL-006" in rule_ids
    assert "CPL-007" in rule_ids


def test_safer_policy_has_no_high_or_critical_findings() -> None:
    findings = analyze_policy(load_policy("samples/safer-policy.json"))

    assert all(finding.severity not in {"critical", "high"} for finding in findings)
