"""Risk score from all findings (``fingerprint`` is re-exported for convenience).

The score starts at 100 and loses points per kind of finding (rule):
High 20, Medium 8, Low 3, Info 0. Further occurrences of the same rule cost a
quarter as much, so one missing header on 50 pages does not dominate the
result. The score never drops below 0.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from webaudit.core.findings import Finding, Severity, fingerprint

__all__ = ["PENALTY", "fingerprint", "risk_score"]

PENALTY = {Severity.HIGH: 20.0, Severity.MEDIUM: 8.0, Severity.LOW: 3.0, Severity.INFO: 0.0}
REPEAT_FACTOR = 0.25


def risk_score(findings: Iterable[Finding]) -> float:
    """Return a 0-100 score; 100 means no findings above Info."""
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_rule[finding.rule].append(finding)
    penalty = 0.0
    for items in by_rule.values():
        worst = min(items, key=lambda f: f.severity.rank).severity
        penalty += PENALTY[worst] * (1 + REPEAT_FACTOR * (len(items) - 1))
    return round(max(0.0, 100.0 - penalty), 1)
