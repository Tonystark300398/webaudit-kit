"""OWASP Top 10:2025 categories and the mapping from webaudit findings to them.

Every finding is tagged with one category. The mapping follows the CWE each
check detects (for example CWE-352 CSRF and CWE-601 open redirect belong to
A01, CWE-319 cleartext transmission to A04). ``COVERAGE`` says honestly what an
external, black-box scan can and cannot see in each category.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from webaudit.core.findings import Finding, Severity

EDITION = "2025"
BASE_URL = "https://owasp.org/Top10/2025/"


@dataclass(frozen=True)
class Category:
    code: str  # "A01"
    name: str
    slug: str  # path of the category page under BASE_URL
    coverage: str  # what webaudit-kit checks
    limits: str  # what it cannot check from outside

    @property
    def id(self) -> str:
        return f"{self.code}:{EDITION}"

    @property
    def label(self) -> str:
        return f"{self.id} {self.name}"

    @property
    def url(self) -> str:
        return BASE_URL + self.slug + "/"


CATEGORIES: tuple[Category, ...] = (
    Category(
        "A01",
        "Broken Access Control",
        "A01_2025-Broken_Access_Control",
        "CORS misconfiguration, open redirects, POST forms without anti-CSRF tokens.",
        "Authorisation between users and roles (IDOR, privilege escalation) needs test accounts "
        "and manual testing.",
    ),
    Category(
        "A02",
        "Security Misconfiguration",
        "A02_2025-Security_Misconfiguration",
        "Security headers, directory listing, exposed files and status pages, dangerous HTTP "
        "methods, server and framework banners.",
        "Cloud, container and server configuration that is not visible over HTTP.",
    ),
    Category(
        "A03",
        "Software Supply Chain Failures",
        "A03_2025-Software_Supply_Chain_Failures",
        "Known-vulnerable or end-of-life JavaScript libraries loaded by the page, disclosed CMS "
        "versions.",
        "Server-side dependencies, build pipelines and package provenance.",
    ),
    Category(
        "A04",
        "Cryptographic Failures",
        "A04_2025-Cryptographic_Failures",
        "HTTPS enforcement, HSTS, TLS certificate and protocol checks, mixed content, password "
        "forms over HTTP.",
        "How data is encrypted at rest and how keys are managed.",
    ),
    Category(
        "A05",
        "Injection",
        "A05_2025-Injection",
        "Reflected XSS probes and SQL error signatures (Full scan).",
        "Stored and DOM-based XSS, blind SQL injection, command and template injection.",
    ),
    Category(
        "A06",
        "Insecure Design",
        "A06_2025-Insecure_Design",
        "Sensitive values in URLs and login forms that submit with GET.",
        "Business-logic flaws and missing threat modelling cannot be found by a scanner.",
    ),
    Category(
        "A07",
        "Authentication Failures",
        "A07_2025-Authentication_Failures",
        "Session cookie flags, session IDs in URLs, HTTP Basic authentication over plain HTTP.",
        "Password policy, brute-force protection, MFA and session expiry.",
    ),
    Category(
        "A08",
        "Software or Data Integrity Failures",
        "A08_2025-Software_or_Data_Integrity_Failures",
        "Third-party scripts and stylesheets loaded without Subresource Integrity.",
        "Insecure deserialisation, unsigned updates and CI/CD integrity.",
    ),
    Category(
        "A09",
        "Security Logging & Alerting Failures",
        "A09_2025-Security_Logging_and_Alerting_Failures",
        "Missing security.txt contact for reporting vulnerabilities.",
        "Whether attacks are logged and alerted on is invisible from outside.",
    ),
    Category(
        "A10",
        "Mishandling of Exceptional Conditions",
        "A10_2025-Mishandling_of_Exceptional_Conditions",
        "Stack traces and framework debug pages returned on error.",
        "Fail-open logic, resource exhaustion and error handling inside the application.",
    ),
)

BY_CODE = {c.code: c for c in CATEGORIES}

# Finding rule id -> category code. Template findings carry their own category.
_RULES = {
    "WA-https-not-enforced": "A04",
    "WA-missing-strict-transport-security-header": "A04",
    "WA-missing-content-security-policy-header": "A02",
    "WA-missing-x-frame-options-header": "A02",
    "WA-missing-x-content-type-options-header": "A02",
    "WA-directory-listing-enabled": "A02",
    "WA-server-version-disclosed": "A02",
    "WA-server-software-disclosed": "A02",
    "WA-dangerous-http-methods-enabled": "A02",
    "WA-sensitive-files-exposed": "A02",
    "WA-information-disclosure": "A02",
    "WA-possible-sql-injection": "A05",
    "WA-reflected-cross-site-scripting-xss": "A05",
    "WA-cors-misconfiguration": "A01",
    "WA-open-redirect": "A01",
    "WA-form-without-csrf-token": "A01",
    "WA-password-form-over-http": "A04",
    "WA-cookie-samesite-none-without-secure": "A04",
}


def classify(finding: Finding) -> str:
    """Return the category code (``"A01"``..``"A10"``) for a finding, or ``""``."""
    rule = finding.rule
    if rule in _RULES:
        return _RULES[rule]
    for prefix, code in (
        ("WA-tls-", "A04"),
        ("WA-page-", ""),  # page checks set their category explicitly
    ):
        if rule.startswith(prefix):
            return code
    if rule.startswith("WA-cookie-"):
        # Session cookies are part of authentication; other cookies are configuration.
        return "A07" if finding.severity.rank <= 1 else "A02"
    return ""


def tag(code: str) -> str:
    """``"A02"`` -> ``"A02:2025"``; empty stays empty."""
    return f"{code}:{EDITION}" if code else ""


@dataclass(frozen=True)
class CategorySummary:
    category: Category
    count: int
    worst: Severity | None


def summarise(findings: Iterable[Finding]) -> list[CategorySummary]:
    """Count findings per category, in Top 10 order, every category present."""
    found: dict[str, list[Finding]] = {c.code: [] for c in CATEGORIES}
    for finding in findings:
        if finding.owasp in found:
            found[finding.owasp].append(finding)
    out = []
    for category in CATEGORIES:
        items = found[category.code]
        worst = min((f.severity for f in items), key=lambda s: s.rank) if items else None
        out.append(CategorySummary(category, len(items), worst))
    return out
