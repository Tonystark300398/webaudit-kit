"""Compare a scan with an earlier one (a JSON report) to see what is new and what was fixed."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from webaudit.core.findings import Finding
from webaudit.core.scoring import fingerprint


class BaselineError(ValueError):
    """The baseline file is missing or is not a webaudit JSON report."""


@dataclass
class Comparison:
    new: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)
    fixed: list[dict[str, Any]] = field(default_factory=list)  # findings from the old report

    def to_dict(self) -> dict[str, Any]:
        return {
            "new": [fingerprint(f) for f in self.new],
            "unchanged": len(self.unchanged),
            "fixed": [{"title": f.get("title"), "location": f.get("location")} for f in self.fixed],
        }


def load_baseline(path: str | Path) -> list[dict[str, Any]]:
    """Return the findings of a JSON report written with ``-f json``."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise BaselineError(f"{path} is not a webaudit JSON report (no 'findings' list)")
    return [f for f in findings if isinstance(f, dict)]


def compare(current: list[Finding], baseline: list[dict[str, Any]]) -> Comparison:
    """Split ``current`` into new and unchanged findings, and list baseline findings now gone."""
    old = {str(f.get("fingerprint") or ""): f for f in baseline}
    result = Comparison()
    seen: set[str] = set()
    for finding in current:
        key = fingerprint(finding)
        seen.add(key)
        (result.unchanged if key in old else result.new).append(finding)
    result.fixed = [f for key, f in old.items() if key and key not in seen]
    return result
