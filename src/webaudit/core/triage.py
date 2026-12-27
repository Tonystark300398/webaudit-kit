"""Triage decisions (false positive, accepted risk) that persist between scans.

Decisions are keyed by :func:`webaudit.core.findings.fingerprint`, so a finding
marked once stays marked as long as its rule and location do not change. The
store is a small JSON file; the desktop app keeps one in the user's data folder.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STATUSES = ("false_positive", "accepted")
LABELS = {"false_positive": "False positive", "accepted": "Accepted risk"}


class TriageError(ValueError):
    """The triage file exists but cannot be read."""


def data_dir() -> Path:
    """Per-user folder for the app's triage file and scan history."""
    base = os.environ.get("WEBAUDIT_HOME")
    if base:
        return Path(base)
    if os.name == "nt":
        return Path(os.environ.get("APPDATA") or Path.home()) / "webaudit-kit"
    return (
        Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "webaudit-kit"
    )


@dataclass
class Decision:
    status: str
    title: str = ""
    location: str = ""
    note: str = ""
    updated: str = ""


class TriageStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else data_dir() / "triage.json"
        self.decisions: dict[str, Decision] = {}
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                items = raw.get("decisions", {}) if isinstance(raw, dict) else {}
                for key, value in items.items():
                    if isinstance(value, dict) and value.get("status") in STATUSES:
                        self.decisions[str(key)] = Decision(
                            **{k: str(v) for k, v in value.items() if k in Decision.__annotations__}
                        )
            except (OSError, ValueError, TypeError) as exc:
                raise TriageError(f"cannot read triage file {self.path}: {exc}") from exc

    def status(self, fingerprint: str) -> str:
        decision = self.decisions.get(fingerprint)
        return decision.status if decision else ""

    def set(
        self, fingerprint: str, status: str, title: str = "", location: str = "", note: str = ""
    ) -> None:
        """Record a decision; an empty ``status`` clears it. Saves immediately."""
        if status and status not in STATUSES:
            raise ValueError(f"unknown triage status {status!r}")
        if status:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.decisions[fingerprint] = Decision(status, title, location, note, stamp)
        else:
            self.decisions.pop(fingerprint, None)
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "decisions": {k: vars(v) for k, v in self.decisions.items()}}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    def as_dict(self) -> dict[str, str]:
        """``{fingerprint: status}``, the form :func:`collect_findings` understands."""
        return {k: v.status for k, v in self.decisions.items()}


def summary(decisions: dict[str, Any] | None) -> dict[str, int]:
    counts = dict.fromkeys(STATUSES, 0)
    for status in (decisions or {}).values():
        if status in counts:
            counts[status] += 1
    return counts
