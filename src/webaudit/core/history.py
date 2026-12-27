"""Scan history for the desktop app: each finished scan saved as a JSON file.

Files are named ``<UTC time>_<host>.json`` in ``<data dir>/history`` and hold
the full scan result, so an old scan can be reopened, exported again or used
as a baseline. Only the newest ``keep`` files are kept.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from webaudit.core.triage import data_dir


@dataclass(frozen=True)
class Entry:
    path: Path
    url: str
    time: str
    score: float
    findings: int


class History:
    def __init__(self, folder: str | Path | None = None, keep: int = 50) -> None:
        self.folder = Path(folder) if folder else data_dir() / "history"
        self.keep = keep

    def save(self, result: dict[str, Any], findings: int) -> Path:
        self.folder.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        host = re.sub(
            r"[^A-Za-z0-9.-]+", "_", urlparse(str(result.get("url", ""))).hostname or "scan"
        )
        path = self.folder / f"{now:%Y%m%dT%H%M%SZ}_{host}.json"
        meta = {"saved": now.strftime("%Y-%m-%d %H:%M UTC"), "findings": findings}
        path.write_text(
            json.dumps({"meta": meta, "result": result}, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        for old in self._files()[self.keep :]:
            old.unlink(missing_ok=True)
        return path

    def _files(self) -> list[Path]:
        if not self.folder.is_dir():
            return []
        return sorted(self.folder.glob("*.json"), reverse=True)

    def entries(self) -> list[Entry]:
        items: list[Entry] = []
        for path in self._files():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                result, meta = data["result"], data.get("meta", {})
                items.append(
                    Entry(
                        path,
                        str(result.get("url", "")),
                        str(meta.get("saved", "")),
                        float(result.get("score", 0) or 0),
                        int(meta.get("findings", 0)),
                    )
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return items

    @staticmethod
    def load(path: str | Path) -> dict[str, Any]:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        result = data.get("result") if isinstance(data, dict) else None
        if not isinstance(result, dict):
            raise ValueError(f"{path} is not a saved scan")
        return result
