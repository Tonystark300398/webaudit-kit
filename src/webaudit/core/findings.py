"""Turn raw scan results into a flat, severity-ranked list of findings.

The GUI, the CLI and every report format use this one model, so a finding
looks the same wherever it is shown.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from webaudit.core import owasp as _owasp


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
    rule_id: str = ""
    owasp: str = ""  # OWASP Top 10:2025 category code, "A01".."A10"
    exchange: dict[str, Any] | None = field(default=None, compare=False)  # request/response proof

    @property
    def rule(self) -> str:
        """Stable identifier of the kind of issue (used by SARIF and for de-duplication)."""
        if self.rule_id:
            return self.rule_id
        return "WA-" + re.sub(r"[^a-z0-9]+", "-", self.title.lower()).strip("-")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["rule_id"] = self.rule
        category = _owasp.BY_CODE.get(self.owasp)
        data["owasp"] = category.id if category else ""
        data["owasp_name"] = category.name if category else ""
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
                str(vuln.get("location") or target),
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
                f"The parameter '{xss.get('parameter')}' is reflected in a {xss.get('context', 'HTML')} "
                "context with the characters needed to break out of it left unencoded.",
                "Encode output for its context (HTML, attribute or JavaScript), validate input on "
                "the server and add a Content-Security-Policy.",
                [
                    f"method: {xss.get('method', 'GET')}",
                    f"parameter: {xss.get('parameter')}",
                    f"payload: {xss.get('payload')}",
                    *([f"reflection: {xss['evidence']}"] if xss.get("evidence") else []),
                ],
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


_TEMPLATE_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _cookie_findings(cookies: list[Mapping[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for cookie in cookies:
        issues = list(cookie.get("issues") or [])
        if not issues:
            continue
        sensitive = bool(cookie.get("sensitive"))
        name = str(cookie.get("name"))
        evidence = [f"cookie: {name}", *(f"issue: {i}" for i in issues)]
        for issue in issues:
            if issue == "missing Secure":
                severity = Severity.MEDIUM if sensitive else Severity.LOW
                title, fix = (
                    "Cookie without Secure flag",
                    "Set the Secure attribute so the cookie is only sent over HTTPS.",
                )
            elif issue == "missing HttpOnly":
                severity = Severity.MEDIUM if sensitive else Severity.LOW
                title, fix = (
                    "Cookie without HttpOnly flag",
                    "Set HttpOnly so scripts (and XSS payloads) cannot read the cookie.",
                )
            elif issue == "SameSite=None without Secure":
                severity = Severity.MEDIUM
                title, fix = (
                    "SameSite=None cookie without Secure",
                    "Browsers reject SameSite=None without Secure; add Secure.",
                )
            else:
                severity = Severity.LOW if sensitive else Severity.INFO
                title, fix = (
                    "Cookie without SameSite attribute",
                    "Set SameSite=Lax (or Strict) to limit cross-site request forgery.",
                )
            findings.append(
                Finding(
                    severity,
                    title,
                    "Cookies",
                    str(cookie.get("url", "")),
                    f"The cookie '{name}' is set {issue.replace('missing', 'without')}.",
                    fix,
                    evidence,
                    rule_id="WA-cookie-" + re.sub(r"[^a-z0-9]+", "-", issue.lower()).strip("-"),
                )
            )
    return findings


def _tls_findings(tls: Mapping[str, Any]) -> list[Finding]:
    target = f"https://{tls.get('host')}:{tls.get('port', 443)}"
    findings: list[Finding] = []
    if not tls.get("reachable"):
        return findings
    interception = tls.get("interception") or {}
    if interception.get("suspected"):
        # What we saw is the interceptor's certificate, not the site's: say so instead of
        # blaming the site, and skip checks whose results describe the interceptor.
        findings.append(
            Finding(
                Severity.INFO,
                "HTTPS intercepted on the scanning machine",
                "Transport security",
                target,
                "The certificate this machine received was not the site's own "
                f"({interception.get('reason')}). Antivirus web shields, corporate or ISP "
                "proxies re-sign HTTPS traffic this way, so the site's certificate and TLS "
                "protocols could not be checked from here.",
                "Scan from a network without HTTPS inspection, or turn off HTTPS scanning in "
                "the antivirus for the duration of the scan. If you did not expect "
                "interception, find out which device or software is doing it.",
                [
                    f"verify error: {tls.get('verify_error')}",
                    f"issuer: {interception.get('issuer')}",
                ],
                rule_id="WA-tls-interception",
            )
        )
        return findings
    if tls.get("verify_error"):
        findings.append(
            Finding(
                Severity.HIGH,
                "TLS certificate not trusted",
                "Transport security",
                target,
                f"Certificate verification failed: {tls['verify_error']}.",
                "Install a certificate from a trusted CA that covers this host name, "
                "with the full intermediate chain.",
                rule_id="WA-tls-untrusted-certificate",
            )
        )
    cert = tls.get("certificate") or {}
    days = cert.get("days_left")
    if isinstance(days, int) and days < 0:
        findings.append(
            Finding(
                Severity.HIGH,
                "TLS certificate expired",
                "Transport security",
                target,
                f"The certificate expired on {cert.get('not_after')}.",
                "Renew the certificate and automate renewal.",
                [f"issuer: {cert.get('issuer')}"],
                rule_id="WA-tls-expired-certificate",
            )
        )
    elif isinstance(days, int) and days < 30:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "TLS certificate expires soon",
                "Transport security",
                target,
                f"The certificate expires in {days} day(s), on {cert.get('not_after')}.",
                "Renew the certificate and automate renewal.",
                [f"issuer: {cert.get('issuer')}"],
                rule_id="WA-tls-expiring-certificate",
            )
        )
    protocol = str(tls.get("protocol") or "")
    if protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(
            Finding(
                Severity.MEDIUM,
                "Outdated TLS protocol negotiated",
                "Transport security",
                target,
                f"The server negotiated {protocol} with a modern client.",
                "Support TLS 1.2 and 1.3 only.",
                rule_id="WA-tls-outdated-protocol",
            )
        )
    legacy = [name for name, ok in (tls.get("legacy_protocols") or {}).items() if ok]
    if legacy:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "Legacy TLS protocols accepted",
                "Transport security",
                target,
                f"The server still accepts {', '.join(legacy)}, which are deprecated (RFC 8996).",
                "Disable TLS 1.0 and 1.1; keep TLS 1.2 and 1.3.",
                [f"accepted: {name}" for name in legacy],
                rule_id="WA-tls-legacy-protocols",
            )
        )
    return findings


def _crawl_findings(crawl: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for page in crawl.get("pages") or []:
        for form in page.get("forms") or []:
            action = str(form.get("action", ""))
            if form.get("has_password") and (
                str(page.get("url", "")).startswith("http://") or action.startswith("http://")
            ):
                findings.append(
                    Finding(
                        Severity.HIGH,
                        "Password form served or submitted over HTTP",
                        "Transport security",
                        str(page.get("url")),
                        "A login form is served or posts its data over plain HTTP, "
                        "so credentials can be intercepted.",
                        "Serve the page and its form action over HTTPS only.",
                        [f"form action: {action}"],
                        rule_id="WA-password-form-over-http",
                    )
                )
            # A form with neither method nor action is submitted by JavaScript (typical in
            # single-page apps), so its HTML default of GET says nothing.
            if (
                form.get("has_password")
                and form.get("method") == "GET"
                and not form.get("js_handled")
            ):
                findings.append(
                    Finding(
                        Severity.HIGH,
                        "Password form submitted with GET",
                        "Forms",
                        str(page.get("url")),
                        "The login form sends its fields in the URL, so passwords end up in "
                        "browser history, proxy logs and Referer headers.",
                        "Submit credentials with POST over HTTPS.",
                        [f"form action: {action}"],
                        rule_id="WA-password-form-get",
                        owasp="A06",
                    )
                )
            if form.get("method") == "POST" and not form.get("has_csrf_token"):
                findings.append(
                    Finding(
                        Severity.LOW,
                        "POST form without an anti-CSRF token",
                        "Forms",
                        str(page.get("url")),
                        "The form has no field that looks like an anti-CSRF token. "
                        "Confirm manually: the site may use SameSite cookies or headers instead.",
                        "Add a per-session anti-CSRF token to state-changing forms.",
                        [
                            f"form action: {action}",
                            f"fields: {', '.join(form.get('inputs') or [])}",
                        ],
                        rule_id="WA-form-without-csrf-token",
                    )
                )
    return findings


_SESSION_PARAMS = {"jsessionid", "phpsessid", "aspsessionid", "sessionid", "session_id", "sid"}
_SECRET_PARAMS = {
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "api_key",
    "apikey",
    "secret",
    "auth",
}


def _url_findings(crawl: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for page in crawl.get("pages") or []:
        url = str(page.get("url", ""))
        names = {str(n).lower() for n in page.get("params") or []}
        if ";jsessionid=" in url.lower():
            names.add("jsessionid")
        session = sorted(names & _SESSION_PARAMS)
        secret = sorted(names & _SECRET_PARAMS)
        if session:
            findings.append(
                Finding(
                    Severity.MEDIUM,
                    "Session identifier in URL",
                    "Session management",
                    url,
                    "A session identifier is passed in the URL, where it can leak through logs, "
                    "history and Referer headers and enables session fixation.",
                    "Keep session identifiers in cookies only (HttpOnly, Secure, SameSite).",
                    [f"parameter: {name}" for name in session],
                    rule_id="WA-session-id-in-url",
                    owasp="A07",
                )
            )
        if secret:
            findings.append(
                Finding(
                    Severity.MEDIUM,
                    "Sensitive value in URL",
                    "Forms",
                    url,
                    "A parameter that looks like a password, token or key is sent in the URL.",
                    "Send secrets in POST bodies or headers, never in query strings.",
                    [f"parameter: {name}" for name in secret],
                    rule_id="WA-secret-in-url",
                    owasp="A06",
                )
            )
    return findings


def _page_findings(page: Mapping[str, Any]) -> list[Finding]:
    if not page.get("reachable"):
        return []
    url = str(page.get("url", ""))
    findings: list[Finding] = []
    for lib in page.get("libraries") or []:
        fixed = f" Upgrade to {lib['fixed_in']} or later." if lib.get("fixed_in") else ""
        findings.append(
            Finding(
                _TEMPLATE_SEVERITY.get(str(lib.get("severity")), Severity.MEDIUM),
                f"Vulnerable JavaScript library: {lib['name']} {lib['version']}",
                "Components",
                url,
                f"{lib['advisory']}.",
                f"Update {lib['name']} and remove unused copies.{fixed}",
                [f"script: {lib['url']}"],
                rule_id="WA-page-vulnerable-library-"
                + re.sub(r"[^a-z0-9]+", "-", str(lib["name"]).lower()).strip("-"),
                owasp="A03",
            )
        )
    generator = page.get("generator")
    if generator and any(ch.isdigit() for ch in str(generator)):
        findings.append(
            Finding(
                Severity.LOW,
                "CMS version disclosed",
                "Components",
                url,
                f"The generator meta tag reveals: {generator}. Attackers use it to look up "
                "known vulnerabilities.",
                "Remove the generator tag and keep the CMS and its plugins up to date.",
                [f"generator: {generator}"],
                rule_id="WA-page-cms-version-disclosed",
                owasp="A03",
            )
        )
    mixed = page.get("mixed_content") or []
    active = [m for m in mixed if m.get("kind") == "active"]
    if mixed:
        findings.append(
            Finding(
                Severity.MEDIUM if active else Severity.LOW,
                "Mixed content on an HTTPS page",
                "Transport security",
                url,
                "The HTTPS page loads resources over plain HTTP"
                + (
                    ", including scripts or styles that an attacker could replace."
                    if active
                    else "."
                ),
                "Load every resource over HTTPS (or send CSP upgrade-insecure-requests).",
                [f"{m.get('element')}: {m.get('url')}" for m in mixed[:10]],
                rule_id="WA-page-mixed-content",
                owasp="A04",
            )
        )
    missing_sri = page.get("missing_sri") or []
    if missing_sri:
        findings.append(
            Finding(
                Severity.LOW,
                "Third-party resources without Subresource Integrity",
                "Integrity",
                url,
                f"{len(missing_sri)} script(s) or stylesheet(s) from other origins load without an "
                "integrity hash, so a compromised CDN could change them.",
                "Add integrity and crossorigin attributes, or self-host the files.",
                [f"resource: {src}" for src in missing_sri[:10]],
                rule_id="WA-page-missing-sri",
                owasp="A08",
            )
        )
    if page.get("powered_by"):
        findings.append(
            Finding(
                Severity.LOW,
                "Framework version disclosed",
                "Information disclosure",
                url,
                f"The response reveals the framework: {page['powered_by']}.",
                "Remove X-Powered-By and X-AspNet-Version headers.",
                [f"X-Powered-By: {page['powered_by']}"],
                rule_id="WA-page-powered-by-disclosed",
                owasp="A02",
            )
        )
    if not page.get("referrer_policy"):
        findings.append(
            Finding(
                Severity.INFO,
                "Missing Referrer-Policy header",
                "Security headers",
                url,
                "Full URLs, including query strings, may be sent to other sites in the Referer "
                "header.",
                "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
                rule_id="WA-page-missing-referrer-policy",
                owasp="A02",
            )
        )
    if page.get("basic_auth_over_http"):
        findings.append(
            Finding(
                Severity.HIGH,
                "HTTP Basic authentication over plain HTTP",
                "Session management",
                url,
                "The server asks for Basic credentials on an unencrypted connection, so they are "
                "sent in clear text with every request.",
                "Require HTTPS before asking for credentials.",
                rule_id="WA-page-basic-auth-over-http",
                owasp="A07",
            )
        )
    return findings


def _template_findings(hits: list[Mapping[str, Any]]) -> list[Finding]:
    return [
        Finding(
            _TEMPLATE_SEVERITY.get(str(hit.get("severity")), Severity.INFO),
            str(hit.get("name")),
            str(hit.get("category") or "Templates"),
            str(hit.get("url", "")),
            str(hit.get("description") or ""),
            str(hit.get("recommendation") or ""),
            [f"template: {hit.get('id')}", f"status: {hit.get('status')}"]
            + ([f"response: {hit['evidence']}"] if hit.get("evidence") else []),
            rule_id=f"WA-tpl-{hit.get('id')}",
            owasp=str(hit.get("owasp") or ""),
        )
        for hit in hits
    ]


_LEVELS = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Info": Severity.INFO,
}


def _recon_findings(recon: Mapping[str, Any]) -> list[Finding]:
    url = str(recon.get("url", ""))
    findings: list[Finding] = []
    for item in recon.get("outdated") or []:
        findings.append(
            Finding(
                Severity.MEDIUM,
                f"Vulnerable JavaScript library: {item.get('name')} {item.get('version')}",
                "Components",
                url,
                _sentences(
                    f"{item.get('name')} {item.get('version')} is affected by "
                    f"{item.get('advisory')} ({item.get('summary')})"
                ),
                f"Upgrade {item.get('name')} to {item.get('fixed_in')} or later.",
                [f"advisory: {item.get('advisory')}", f"fixed in: {item.get('fixed_in')}"],
                rule_id=f"WA-lib-{str(item.get('name')).lower().replace(' ', '-')}-"
                f"{str(item.get('advisory')).lower()}",
                owasp="A03",
            )
        )
    waf = recon.get("waf") or {}
    for item in waf.get("detected") or []:
        findings.append(
            Finding(
                Severity.INFO,
                f"WAF / CDN detected: {item.get('product')}",
                "Recon",
                url,
                _sentences(
                    f"Responses show signs of {item.get('product')} ({item.get('type')})",
                    "Scan results may be filtered by it, and some requests may be blocked",
                ),
                "No action needed. Test from an allow-listed address for complete results.",
                [f"evidence: {item.get('evidence')}"],
                rule_id="WA-recon-waf",
                owasp="A02",
            )
        )
    probe = waf.get("probe") or {}
    if probe and not probe.get("blocked"):
        findings.append(
            Finding(
                Severity.INFO,
                "Attack-like request was not blocked",
                "Recon",
                str(probe.get("url", url)),
                "A request carrying inert XSS, SQL injection and path traversal strings was "
                "answered normally, so no WAF appears to filter this kind of traffic.",
                "Consider a WAF or input filtering in front of the application, in addition "
                "to fixing vulnerabilities in the code.",
                [f"status: {probe.get('status')}"],
                rule_id="WA-recon-waf-not-blocking",
                owasp="A02",
            )
        )
    return findings


def _discovery_findings(discovery: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for hit in discovery.get("hits") or []:
        severity = _LEVELS.get(str(hit.get("severity")), Severity.INFO)
        reason = str(hit.get("reason") or "")
        if severity is Severity.INFO:
            if "admin" not in reason.lower():
                continue  # kept in the Discovery list, not worth a finding each
            title, fix = (
                "Login or admin interface found",
                (
                    "Restrict access by IP or VPN, require strong authentication and MFA, "
                    "and keep the software up to date."
                ),
            )
        elif "directory listing" in reason.lower():
            title, fix = (
                "Directory listing enabled",
                (
                    "Turn off automatic directory indexes (for example Options -Indexes or "
                    "autoindex off) and remove files that should not be public."
                ),
            )
        else:
            title, fix = (
                "Sensitive file exposed",
                (
                    "Remove the file from the web root, or deny access to it in the server "
                    "configuration."
                ),
            )
        findings.append(
            Finding(
                severity,
                title,
                "Content discovery",
                str(hit.get("url", "")),
                reason,
                fix,
                [f"status: {hit.get('status')}", f"size: {hit.get('length')} bytes"]
                + ([f"content type: {hit['content_type']}"] if hit.get("content_type") else []),
                rule_id="WA-discovery-admin" if severity is Severity.INFO else "WA-discovery-file",
                owasp="A02",
            )
        )
    return findings


def _attach_exchanges(
    findings: list[Finding], exchanges: Mapping[str, Mapping[str, Any]]
) -> list[Finding]:
    if not exchanges:
        return findings
    out = []
    for finding in findings:
        record = exchanges.get(finding.location) or exchanges.get(finding.location.rstrip("/"))
        out.append(replace(finding, exchange=dict(record)) if record else finding)
    return out


def fingerprint(finding: Finding) -> str:
    """Stable id of a finding across scans: rule, host and path, and the cookie for cookie findings."""
    parsed = urlparse(finding.location)
    location = (
        f"{parsed.hostname or ''}{parsed.path.rstrip('/')}" if parsed.scheme else finding.location
    )
    extra = finding.evidence[0] if finding.evidence and finding.category == "Cookies" else ""
    key = "|".join((finding.rule, location.lower(), extra))
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def collect_findings(result: Mapping[str, Any], include_triaged: bool = False) -> list[Finding]:
    """Return all findings for a scan result, most severe first, without duplicates.

    ``result`` is the dict from :func:`webaudit.core.runner.run_scan`. Findings
    whose fingerprint is marked false positive or accepted in ``result["triage"]``
    are left out unless ``include_triaged`` is set.
    """
    findings = _basic_findings(result)
    if result.get("advanced"):
        findings += _advanced_findings(result["advanced"])
    if result.get("cookies"):
        findings += _cookie_findings(result["cookies"])
    if result.get("tls"):
        findings += _tls_findings(result["tls"])
    if result.get("crawl"):
        findings += _crawl_findings(result["crawl"])
        findings += _url_findings(result["crawl"])
    if result.get("page"):
        findings += _page_findings(result["page"])
    if result.get("templates"):
        findings += _template_findings(result["templates"])
    if result.get("recon"):
        findings += _recon_findings(result["recon"])
    if result.get("discovery"):
        findings += _discovery_findings(result["discovery"])
    findings = _attach_exchanges(findings, result.get("exchanges") or {})

    unique: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        # Cookie findings are per cookie, so the cookie name is part of the key.
        extra = finding.evidence[0] if finding.category == "Cookies" and finding.evidence else ""
        if not finding.owasp:
            finding = replace(finding, owasp=_owasp.classify(finding))
        unique.setdefault((finding.title, finding.location.rstrip("/"), extra), finding)
    triaged = result.get("triage") or {}
    if triaged and not include_triaged:
        unique = {k: f for k, f in unique.items() if not triaged.get(fingerprint(f))}
    return sorted(unique.values(), key=lambda f: (f.severity.rank, f.category, f.title))


def severity_counts(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Return the number of findings per severity (every level present, possibly 0)."""
    counts = Counter(f.severity for f in findings)
    return {level: counts.get(level, 0) for level in Severity}
