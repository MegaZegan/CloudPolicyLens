from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PolicyFinding:
    rule_id: str
    title: str
    severity: str
    statement_index: int
    message: str
    remediation: str
    evidence: dict[str, Any]

    def sort_key(self) -> tuple[int, str, int]:
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        return (rank.get(self.severity, 0), self.rule_id, -self.statement_index)
