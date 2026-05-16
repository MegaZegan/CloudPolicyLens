from __future__ import annotations

import argparse
import json

from .analyzer import analyze_policy, load_policy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudpolicylens",
        description="Review IAM-style policies for risky security patterns.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Analyze a policy JSON file.")
    scan.add_argument("policy", help="Path to a JSON policy.")
    scan.add_argument("--json", action="store_true", help="Print JSON findings.")
    scan.add_argument("--fail-on-high", action="store_true", help="Return 1 for high or critical findings.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        findings = analyze_policy(load_policy(args.policy))
        if args.json:
            print(json.dumps([finding.__dict__ for finding in findings], indent=2))
        else:
            _print_findings(findings)
        if args.fail_on_high and any(item.severity in {"critical", "high"} for item in findings):
            return 1
        return 0
    return 2


def _print_findings(findings) -> None:
    print("CloudPolicyLens Review")
    print("======================")
    print(f"Findings: {len(findings)}")
    print()
    for finding in findings:
        print(
            f"[{finding.severity.upper()}] {finding.rule_id} statement[{finding.statement_index}] "
            f"{finding.title}"
        )
        print(f"  {finding.message}")
        print(f"  Fix: {finding.remediation}")
        print()
