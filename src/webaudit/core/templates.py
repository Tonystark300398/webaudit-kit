"""Detection templates: small YAML files that describe one request and what to match.

Format (see docs/templates.md)::

    id: git-config-exposed
    name: Git repository configuration exposed
    severity: high            # high | medium | low | info
    category: Sensitive files
    owasp: A02                # OWASP Top 10:2025 category, A01..A10 (optional)
    description: ...
    recommendation: ...
    references: [https://...]
    request:
      method: GET             # GET | HEAD | POST | OPTIONS
      paths: [/.git/config]   # paths on the target only, never absolute URLs
      headers: {}
      body: null
      follow_redirects: false
    match:
      condition: all          # all | any
      rules:
        - status: [200]
        - body_contains: ["[core]"]           # every string must appear
        - body_contains_any: ["a", "b"]       # at least one must appear
        - body_not_contains: ["<html"]
        - body_regex: "repositoryformatversion\\s*="
        - header: {name: Content-Type, contains: text/plain}
        - header_missing: X-Frame-Options

Templates never leave the target: a path must start with a single "/".
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
import yaml

from webaudit.core import http

log = logging.getLogger(__name__)

SEVERITIES = ("high", "medium", "low", "info")
METHODS = ("GET", "HEAD", "POST", "OPTIONS")
OWASP_CODES = tuple(f"A{n:02d}" for n in range(1, 11))

RULE_KEYS = (
    "status",
    "status_not",
    "body_contains",
    "body_contains_any",
    "body_not_contains",
    "body_regex",
    "header",
    "header_missing",
)
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
MAX_BODY = 512 * 1024


class TemplateError(ValueError):
    """A template file is malformed."""


@dataclass(frozen=True)
class Template:
    id: str
    name: str
    severity: str
    category: str
    description: str
    recommendation: str
    method: str
    paths: tuple[str, ...]
    rules: tuple[dict[str, Any], ...]
    condition: str = "all"
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    follow_redirects: bool = False
    references: tuple[str, ...] = ()
    owasp: str = ""
    source: str = ""


def _require(data: dict[str, Any], key: str, where: str) -> Any:
    if key not in data or data[key] in (None, ""):
        raise TemplateError(f"{where}: missing '{key}'")
    return data[key]


def _check_rule(rule: Any, where: str) -> dict[str, Any]:
    if not isinstance(rule, dict) or len(rule) != 1:
        raise TemplateError(f"{where}: each rule must be a mapping with one key")
    ((key, value),) = rule.items()
    if key not in RULE_KEYS:
        raise TemplateError(f"{where}: unknown rule '{key}' (allowed: {', '.join(RULE_KEYS)})")
    if key in ("status", "status_not"):
        values = value if isinstance(value, list) else [value]
        if not all(isinstance(v, int) and 100 <= v <= 599 for v in values):
            raise TemplateError(f"{where}: '{key}' needs HTTP status codes")
        return {key: values}
    if key in ("body_contains", "body_contains_any", "body_not_contains"):
        values = value if isinstance(value, list) else [value]
        if not values or not all(isinstance(v, str) and v for v in values):
            raise TemplateError(f"{where}: '{key}' needs non-empty strings")
        return {key: values}
    if key == "body_regex":
        try:
            re.compile(str(value))
        except re.error as exc:
            raise TemplateError(f"{where}: bad body_regex: {exc}") from exc
        return {key: str(value)}
    if key == "header":
        if not isinstance(value, dict) or "name" not in value:
            raise TemplateError(f"{where}: 'header' needs at least 'name'")
        return {key: {"name": str(value["name"]), "contains": str(value.get("contains", ""))}}
    return {key: str(value)}  # header_missing


def parse_template(data: Any, source: str = "<memory>") -> Template:
    """Validate a parsed YAML document and return a :class:`Template`."""
    if not isinstance(data, dict):
        raise TemplateError(f"{source}: a template must be a mapping")
    tid = str(_require(data, "id", source))
    where = f"{source} ({tid})"
    if not _ID.match(tid):
        raise TemplateError(f"{where}: id must be lowercase letters, digits and dashes")
    severity = str(_require(data, "severity", where)).lower()
    if severity not in SEVERITIES:
        raise TemplateError(f"{where}: severity must be one of {', '.join(SEVERITIES)}")

    request = _require(data, "request", where)
    if not isinstance(request, dict):
        raise TemplateError(f"{where}: 'request' must be a mapping")
    method = str(request.get("method", "GET")).upper()
    if method not in METHODS:
        raise TemplateError(f"{where}: method must be one of {', '.join(METHODS)}")
    paths = request.get("paths") or ([request["path"]] if request.get("path") else [])
    if not paths or not all(isinstance(p, str) for p in paths):
        raise TemplateError(f"{where}: 'request.paths' needs at least one path")
    for path in paths:
        if not path.startswith("/") or path.startswith("//") or "://" in path:
            raise TemplateError(f"{where}: path {path!r} must be a path on the target, like /x")

    match = _require(data, "match", where)
    rules = match.get("rules") if isinstance(match, dict) else None
    if not rules or not isinstance(rules, list):
        raise TemplateError(f"{where}: 'match.rules' needs at least one rule")
    condition = str(match.get("condition", "all")).lower()
    if condition not in ("all", "any"):
        raise TemplateError(f"{where}: match.condition must be 'all' or 'any'")

    headers = request.get("headers") or {}
    if not isinstance(headers, dict):
        raise TemplateError(f"{where}: 'request.headers' must be a mapping")
    owasp = str(data.get("owasp") or "").upper().split(":")[0]
    if owasp and owasp not in OWASP_CODES:
        raise TemplateError(f"{where}: 'owasp' must be one of A01..A10, got {data['owasp']!r}")
    return Template(
        id=tid,
        name=str(_require(data, "name", where)),
        severity=severity,
        category=str(data.get("category") or "Templates"),
        description=str(data.get("description") or ""),
        recommendation=str(data.get("recommendation") or ""),
        method=method,
        paths=tuple(paths),
        rules=tuple(_check_rule(rule, where) for rule in rules),
        condition=condition,
        headers={str(k): str(v) for k, v in headers.items()},
        body=None if request.get("body") is None else str(request["body"]),
        follow_redirects=bool(request.get("follow_redirects", False)),
        references=tuple(str(r) for r in data.get("references") or ()),
        owasp=owasp,
        source=source,
    )


def load_file(path: str | Path) -> Template:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise TemplateError(f"{path}: invalid YAML: {exc}") from exc
    return parse_template(data, str(path))


def builtin_templates() -> list[Template]:
    """The templates shipped in ``webaudit/templates``."""
    folder = resources.files("webaudit").joinpath("templates")
    found = []
    for entry in sorted(folder.iterdir(), key=lambda e: e.name):
        if entry.name.endswith((".yaml", ".yml")):
            data = yaml.safe_load(entry.read_text(encoding="utf-8"))
            found.append(parse_template(data, f"builtin:{entry.name}"))
    return found


def load_templates(
    directories: Iterable[str | Path] = (), include_builtin: bool = True
) -> list[Template]:
    """Built-in templates plus every ``*.yaml``/``*.yml`` in ``directories``.

    A later template with the same id replaces an earlier one, so a folder can
    override a built-in. Raises TemplateError on the first invalid file.
    """
    by_id: dict[str, Template] = {}
    if include_builtin:
        by_id.update((t.id, t) for t in builtin_templates())
    for directory in directories:
        folder = Path(directory)
        if not folder.is_dir():
            raise TemplateError(f"{folder}: not a folder")
        for path in sorted([*folder.glob("*.yaml"), *folder.glob("*.yml")]):
            template = load_file(path)
            by_id[template.id] = template
    return list(by_id.values())


# ------------------------------------------------------------------ matching


def _rule_matches(rule: dict[str, Any], status: int, headers: Any, body: str) -> bool:
    ((key, value),) = rule.items()
    if key == "status":
        return status in value
    if key == "status_not":
        return status not in value
    if key == "body_contains":
        return all(v in body for v in value)
    if key == "body_contains_any":
        return any(v in body for v in value)
    if key == "body_not_contains":
        return not any(v in body for v in value)
    if key == "body_regex":
        return re.search(value, body) is not None
    if key == "header":
        actual = headers.get(value["name"])
        return actual is not None and value["contains"].lower() in str(actual).lower()
    return headers.get(value) is None  # header_missing


def matches(template: Template, status: int, headers: Any, body: str) -> bool:
    results = (_rule_matches(rule, status, headers, body) for rule in template.rules)
    return all(results) if template.condition == "all" else any(results)


def run_templates(
    base_url: str, templates: Iterable[Template], timeout: float = 8.0
) -> list[dict[str, Any]]:
    """Run ``templates`` against ``base_url`` and return one hit per matching template."""
    templates = list(templates)
    session = http.new_session()
    origin = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    hits: list[dict[str, Any]] = []
    for template in templates:
        for path in template.paths:
            url = urljoin(origin + "/", path.lstrip("/"))
            try:
                response = session.request(
                    template.method,
                    url,
                    headers=template.headers or None,
                    data=template.body,
                    timeout=timeout,
                    allow_redirects=template.follow_redirects,
                )
            except requests.exceptions.RequestException as exc:
                log.debug("template %s failed on %s: %s", template.id, url, exc)
                continue
            body = response.text[:MAX_BODY] if template.method != "HEAD" else ""
            if matches(template, response.status_code, response.headers, body):
                log.warning("template matched: %s at %s", template.id, url)
                hits.append(
                    {
                        "id": template.id,
                        "name": template.name,
                        "severity": template.severity,
                        "category": template.category,
                        "description": template.description,
                        "recommendation": template.recommendation,
                        "references": list(template.references),
                        "owasp": template.owasp,
                        "url": url,
                        "status": response.status_code,
                        "evidence": body[:160].strip(),
                    }
                )
                break  # one hit per template is enough
    log.info("templates: %d run, %d matched", len(templates), len(hits))
    return hits
