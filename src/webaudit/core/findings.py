"""Turn raw scan results into a flat, severity-ranked list of findings.

The GUI, the CLI and every report format use this one model, so a finding
looks the same wherever it is shown.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


@dataclass(frozen=True)
class Finding:
    severity: Severity
    title: str
    category: str
    location: str
    description: str
    recommendation: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


_HEADER_FINDINGS: dict[str, tuple[Severity, str, str]] = {
    "Strict-Transport-Security": (
        Severity.MEDIUM,
        "Browsers may be downgraded to plain HTTP (no HSTS).",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    ),
    "Content-Security-Policy": (
        Severity.MEDIUM,
        "No Content-Security-Policy, so injected scripts are not restricted.",
        "Define a Content-Security-Policy that allows only trusted script sources.",
    ),
    "X-Frame-Options": (
        Severity.LOW,
        "Pages can be framed by other sites, enabling clickjacking.",
        "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
    ),
    "X-Content-Type-Options": (
        Severity.LOW,
        "Browsers may MIME-sniff responses into an executable type.",
        "Send X-Content-Type-Options: nosniff.",
    ),
}

_ADVANCED_SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}

_ADVANCED_TITLES = {
    "DANGEROUS_HTTP_METHODS": "Dangerous HTTP methods enabled",
    "SENSITIVE_FILES_EXPOSED": "Sensitive files exposed",
    "INFORMATION_LEAKAGE": "Information disclosure",
    "POTENTIAL_SQL_INJECTION": "Possible SQL injection",
    "CORS_MISCONFIGURATION": "CORS misconfiguration",
}


def _sentences(*parts: Any) -> str:
    """Join text fragments into sentences, adding a full stop where one is missing."""
    out = []
    for part in parts:
        text = str(part or "").strip()
        if text:
            out.append(text if text[-1] in ".!?" else text + ".")
    return " ".join(out)


def _evidence(details: Any) -> list[str]:
    if not isinstance(details, Mapping):
        return [str(details)] if details else []
    lines: list[str] = []
    for key, value in details.items():
        if isinstance(value, (list, tuple)):
            lines.extend(f"{key}: {item}" for item in value)
        else:
            lines.append(f"{key}: {value}")
    return lines


def _basic_findings(result: Mapping[str, Any]) -> list[Finding]:
    url = str(result.get("url", ""))
    findings: list[Finding] = []

    if not result.get("https"):
        findings.append(
            Finding(
                Severity.HIGH,
                "HTTPS not enforced",
                "Transport security",
                url,
                "The site does not end up on HTTPS, so traffic can be read or modified in transit.",
                "Serve the site only over HTTPS and redirect HTTP to HTTPS.",
            )
        )

    for name, value in (result.get("headers") or {}).items():
        if value or name not in _HEADER_FINDINGS:
            continue
        severity, description, fix = _HEADER_FINDINGS[name]
        findings.append(
            Finding(severity, f"Missing {name} header", "Security headers", url, description, fix)
        )

    for listing_url in result.get("directory_listing") or []:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "Directory listing enabled",
                "Server configuration",
                str(listing_url),
                "The server returns an automatic index of files in this folder.",
                "Disable directory listing (autoindex / Options -Indexes).",
            )
        )

    server = result.get("server")
    if server:
        versioned = any(ch.isdigit() for ch in str(server))
        findings.append(
            Finding(
                Severity.LOW if versioned else Severity.INFO,
                "Server version disclosed" if versioned else "Server software disclosed",
                "Information disclosure",
                url,
                f"The Server header reveals: {server}.",
                "Remove or genericise the Server header.",
                [f"Server: {server}"],
            )
        )
    return findings


def _advanced_findings(adv: Mapping[str, Any]) -> list[Finding]:
    target = str(adv.get("url", ""))
    findings: list[Finding] = []

    for vuln in adv.get("common_vulns") or []:
        kind = str(vuln.get("type", "ISSUE"))
        findings.append(
            Finding(
                _ADVANCED_SEVERITY.get(str(vuln.get("severity", "")).upper(), Severity.INFO),
                _ADVANCED_TITLES.get(kind, kind.replace("_", " ").capitalize()),
                "Common vulnerabilities",
                target,
                _sentences(vuln.get("description"), vuln.get("risk")),
                str(vuln.get("recommendation", "")),
                _evidence(vuln.get("details")),
            )
        )

    for xss in adv.get("xss_vulnerabilities") or []:
        findings.append(
            Finding(
                Severity.HIGH,
                "Reflected cross-site scripting (XSS)",
                "Injection",
                str(xss.get("url", target)),
                f"The parameter '{xss.get('parameter')}' reflects input without encoding.",
                "Encode output for its HTML context and validate input on the server.",
                [f"parameter: {xss.get('parameter')}", f"payload: {xss.get('payload')}"],
            )
        )

    for redirect in adv.get("open_redirects") or []:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "Open redirect",
                "Injection",
                str(redirect.get("url", target)),
                f"The parameter '{redirect.get('parameter')}' redirects to an external domain.",
                "Only allow redirects to relative paths or an allow-list of hosts.",
                [
                    f"parameter: {redirect.get('parameter')}",
                    f"location: {redirect.get('redirect_location')}",
                ],
            )
        )

    for listing in adv.get("directory_listing") or []:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "Directory listing enabled",
                "Server configuration",
                str(listing.get("url", target)),
                "The server returns an automatic index of files in this folder.",
                "Disable directory listing (autoindex / Options -Indexes).",
                [f"evidence: {listing.get('evidence')}"] if listing.get("evidence") else [],
            )
        )

    for warning in adv.get("warnings") or []:
        findings.append(
            Finding(Severity.INFO, "Scanner warning", "Scanner", target, str(warning), "")
        )
    return findings


def collect_findings(result: Mapping[str, Any]) -> list[Finding]:
    """Return all findings for a scan result, most severe first, without duplicates.

    ``result`` is the dict from :func:`webaudit.core.scan.run_basic_scan`,
    optionally with the advanced scanner's results under ``"advanced"``.
    """
    findings = _basic_findings(result)
    if result.get("advanced"):
        findings += _advanced_findings(result["advanced"])

    unique: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        unique.setdefault((finding.title, finding.location.rstrip("/")), finding)
    return sorted(unique.values(), key=lambda f: (f.severity.rank, f.category, f.title))


def severity_counts(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Return the number of findings per severity (every level present, possibly 0)."""
    counts = Counter(f.severity for f in findings)
    return {level: counts.get(level, 0) for level in Severity}
