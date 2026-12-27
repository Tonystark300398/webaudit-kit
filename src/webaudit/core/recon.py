"""Technology fingerprinting and WAF / CDN detection.

:func:`fingerprint_response` reads one HTTP response (headers, cookies and HTML)
and names the server software, frameworks, CMS and JavaScript libraries it can
see, with versions where they are exposed. JavaScript libraries are compared
with a small table of versions that fixed published vulnerabilities.

:func:`detect_waf` names a web application firewall or CDN from the same
response. With ``probe=True`` it also sends **one** extra GET carrying an
obviously malicious-looking (but inert) query string and reports whether the
request was blocked. Nothing else is sent.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse

import requests

from webaudit.core import http

log = logging.getLogger(__name__)

TIMEOUT = 10
MAX_BODY = 512_000


@dataclass(frozen=True)
class Technology:
    name: str
    category: str
    version: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


# --------------------------------------------------------------------------- headers

_HEADER_RULES: list[tuple[str, str, str, str]] = [
    # (header, regex on value, technology, category); group 1 = version when present
    ("Server", r"nginx(?:/([\d.]+))?", "nginx", "Web server"),
    ("Server", r"Apache(?:/([\d.]+))?", "Apache HTTP Server", "Web server"),
    ("Server", r"Microsoft-IIS(?:/([\d.]+))?", "Microsoft IIS", "Web server"),
    ("Server", r"LiteSpeed", "LiteSpeed", "Web server"),
    ("Server", r"openresty(?:/([\d.]+))?", "OpenResty", "Web server"),
    ("Server", r"Caddy", "Caddy", "Web server"),
    ("Server", r"gunicorn(?:/([\d.]+))?", "Gunicorn", "Application server"),
    ("Server", r"Werkzeug(?:/([\d.]+))?", "Werkzeug", "Application server"),
    ("Server", r"Kestrel", "Kestrel", "Application server"),
    ("Server", r"Jetty(?:\(([\d.]+))?", "Jetty", "Application server"),
    ("Server", r"Apache-Coyote(?:/([\d.]+))?", "Apache Tomcat", "Application server"),
    ("X-Powered-By", r"PHP(?:/([\d.]+))?", "PHP", "Language"),
    ("X-Powered-By", r"ASP\.NET", "ASP.NET", "Framework"),
    ("X-Powered-By", r"Express", "Express", "Framework"),
    ("X-Powered-By", r"Next\.js(?: ([\d.]+))?", "Next.js", "Framework"),
    ("X-Powered-By", r"Servlet(?:/([\d.]+))?", "Java Servlet", "Framework"),
    ("X-AspNet-Version", r"([\d.]+)", "ASP.NET", "Framework"),
    ("X-AspNetMvc-Version", r"([\d.]+)", "ASP.NET MVC", "Framework"),
    ("X-Generator", r"Drupal(?: ([\d.]+))?", "Drupal", "CMS"),
    ("X-Drupal-Cache", r".", "Drupal", "CMS"),
    ("X-Shopify-Stage", r".", "Shopify", "E-commerce"),
    ("X-Wix-Request-Id", r".", "Wix", "Website builder"),
]

_COOKIE_RULES: list[tuple[str, str, str]] = [
    (r"^PHPSESSID$", "PHP", "Language"),
    (r"^JSESSIONID$", "Java", "Language"),
    (r"^ASP\.NET_SessionId$", "ASP.NET", "Framework"),
    (r"^laravel_session$", "Laravel", "Framework"),
    (r"^csrftoken$", "Django", "Framework"),
    (r"^_rails_session$|^_session_id$", "Ruby on Rails", "Framework"),
    (r"^wordpress_|^wp-settings-", "WordPress", "CMS"),
    (r"^SSESS[0-9a-f]+$", "Drupal", "CMS"),
    (r"^connect\.sid$", "Express", "Framework"),
]

# --------------------------------------------------------------------------- HTML

_GENERATOR = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE
)
_GENERATOR_REV = re.compile(
    r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']", re.IGNORECASE
)
_GENERATOR_NAMES: list[tuple[str, str, str]] = [
    (r"WordPress\s*([\d.]+)?", "WordPress", "CMS"),
    (r"Joomla!?\s*([\d.]+)?", "Joomla", "CMS"),
    (r"Drupal\s*([\d.]+)?", "Drupal", "CMS"),
    (r"Wix\.com", "Wix", "Website builder"),
    (r"Hugo\s*([\d.]+)?", "Hugo", "Static site generator"),
    (r"Jekyll\s*v?([\d.]+)?", "Jekyll", "Static site generator"),
    (r"Ghost\s*([\d.]+)?", "Ghost", "CMS"),
    (r"TYPO3", "TYPO3", "CMS"),
]

_HTML_RULES: list[tuple[str, str, str]] = [
    (r"/wp-content/|/wp-includes/", "WordPress", "CMS"),
    (r"/sites/default/files/|Drupal\.settings", "Drupal", "CMS"),
    (r"/media/jui/|/components/com_", "Joomla", "CMS"),
    (r"cdn\.shopify\.com", "Shopify", "E-commerce"),
    (r"__NEXT_DATA__|/_next/static/", "Next.js", "Framework"),
    (r"__NUXT__|/_nuxt/", "Nuxt", "Framework"),
    (r"ng-version=\"([\d.]+)\"", "Angular", "JavaScript framework"),
    (r"<app-root[\s>]", "Angular", "JavaScript framework"),
    (r"data-reactroot|react-dom", "React", "JavaScript framework"),
    (r"data-v-[0-9a-f]{8}|vue(?:\.min)?\.js", "Vue.js", "JavaScript framework"),
    (r"googletagmanager\.com/gtm\.js", "Google Tag Manager", "Analytics"),
    (r"google-analytics\.com/|gtag\(", "Google Analytics", "Analytics"),
    (r"www\.google\.com/recaptcha/", "reCAPTCHA", "Security"),
]

# JavaScript libraries: (name, regex on a script URL or inline banner; group 1 = version)
_JS_LIBRARIES: list[tuple[str, str]] = [
    ("jQuery", r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min|\.slim)*\.js"),
    ("jQuery", r"/jquery/(\d+\.\d+(?:\.\d+)?)/"),
    ("jQuery", r"jQuery v(\d+\.\d+\.\d+)"),
    ("jQuery UI", r"jquery-ui[.-]?(\d+\.\d+(?:\.\d+)?)"),
    ("jQuery UI", r"/jqueryui/(\d+\.\d+(?:\.\d+)?)/"),
    ("Bootstrap", r"bootstrap[@/-]v?(\d+\.\d+(?:\.\d+)?)"),
    ("Bootstrap", r"Bootstrap v(\d+\.\d+\.\d+)"),
    ("AngularJS", r"angular(?:\.min)?\.js\?v?=?(\d+\.\d+\.\d+)"),
    ("AngularJS", r"/angular\.js/(\d+\.\d+\.\d+)/"),
    ("AngularJS", r"AngularJS v(\d+\.\d+\.\d+)"),
    ("Lodash", r"lodash[@/.-]v?(\d+\.\d+\.\d+)"),
    ("Moment.js", r"moment[@/.-]v?(\d+\.\d+\.\d+)"),
    ("Handlebars", r"handlebars[@/.-]v?(\d+\.\d+\.\d+)"),
    ("Vue.js", r"vue[@/]v?(\d+\.\d+\.\d+)"),
    ("React", r"react(?:-dom)?[@/]v?(\d+\.\d+\.\d+)"),
]

# Versions below ``fixed`` have the named published issue. Kept short on purpose:
# only widely used libraries with well-known, client-side exploitable flaws.
_KNOWN_VULNERABLE: dict[str, list[tuple[str, str, str]]] = {
    "jQuery": [
        ("1.9.0", "CVE-2012-6708", "XSS when HTML is passed to jQuery()"),
        ("3.0.0", "CVE-2015-9251", "XSS through cross-domain ajax responses"),
        ("3.4.0", "CVE-2019-11358", "Prototype pollution in jQuery.extend"),
        ("3.5.0", "CVE-2020-11022", "XSS in HTML manipulation methods"),
    ],
    "jQuery UI": [("1.13.0", "CVE-2021-41184", "XSS in the 'of' option of .position()")],
    "Bootstrap": [
        ("3.4.0", "CVE-2018-14041", "XSS in data-target attributes"),
        ("3.4.1", "CVE-2019-8331", "XSS in tooltip / popover data-template"),
    ],
    "AngularJS": [("1.8.0", "CVE-2020-7676", "XSS through sanitizer bypass")],
    "Lodash": [("4.17.21", "CVE-2021-23337", "Command injection in template()")],
    "Moment.js": [("2.29.4", "CVE-2022-31129", "ReDoS in RFC 2822 date parsing")],
    "Handlebars": [("4.7.7", "CVE-2021-23369", "Remote code execution through templates")],
}

# Bootstrap 4.x before 4.3.1 is also affected by CVE-2019-8331.
_EXTRA_RANGES: dict[str, list[tuple[str, str, str, str]]] = {
    "Bootstrap": [("4.0.0", "4.3.1", "CVE-2019-8331", "XSS in tooltip / popover data-template")],
}

_SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
_LINK_HREF = re.compile(r"<link[^>]+href=[\"']([^\"']+)[\"']", re.IGNORECASE)


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in version.split("."):
        digits = re.match(r"\d+", piece)
        parts.append(int(digits.group()) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def vulnerable_versions(name: str, version: str) -> list[dict[str, str]]:
    """Return the known issues that apply to ``name`` at ``version`` (empty if none or unknown)."""
    if not version:
        return []
    have = _version_tuple(version)
    issues = []
    for fixed, advisory, summary in _KNOWN_VULNERABLE.get(name, []):
        if have < _version_tuple(fixed):
            issues.append({"advisory": advisory, "summary": summary, "fixed_in": fixed})
    for low, fixed, advisory, summary in _EXTRA_RANGES.get(name, []):
        if _version_tuple(low) <= have < _version_tuple(fixed) and not any(
            i["advisory"] == advisory for i in issues
        ):
            issues.append({"advisory": advisory, "summary": summary, "fixed_in": fixed})
    return issues


def _add(found: dict[str, Technology], tech: Technology) -> None:
    current = found.get(tech.name)
    if current is None or (tech.version and not current.version):
        found[tech.name] = tech


def fingerprint_response(
    headers: Mapping[str, str], cookies: list[str], html: str
) -> list[Technology]:
    """Name the technologies visible in one response. ``cookies`` are cookie names."""
    found: dict[str, Technology] = {}
    lower = {k.lower(): v for k, v in headers.items()}
    for header, pattern, name, category in _HEADER_RULES:
        value = lower.get(header.lower())
        if not value:
            continue
        match = re.search(pattern, value, re.IGNORECASE)
        if match:
            version = match.group(1) if match.groups() and match.group(1) else ""
            _add(found, Technology(name, category, version, f"{header} header"))
    for cookie in cookies:
        for pattern, name, category in _COOKIE_RULES:
            if re.search(pattern, cookie):
                _add(found, Technology(name, category, "", f"cookie {cookie}"))

    generators = _GENERATOR.findall(html) + _GENERATOR_REV.findall(html)
    for generator in generators:
        for pattern, name, category in _GENERATOR_NAMES:
            match = re.search(pattern, generator, re.IGNORECASE)
            if match:
                version = match.group(1) if match.groups() and match.group(1) else ""
                _add(found, Technology(name, category, version, "meta generator"))
    for pattern, name, category in _HTML_RULES:
        match = re.search(pattern, html, re.IGNORECASE)
        if match:
            version = match.group(1) if match.groups() and match.group(1) else ""
            _add(found, Technology(name, category, version, "page content"))

    assets = _SCRIPT_SRC.findall(html) + _LINK_HREF.findall(html)
    haystacks = [*assets, html[:200_000]]
    for name, pattern in _JS_LIBRARIES:
        regex = re.compile(pattern, re.IGNORECASE)
        for text in haystacks:
            match = regex.search(text)
            if match:
                source = "script URL" if text is not haystacks[-1] else "page content"
                _add(found, Technology(name, "JavaScript library", match.group(1), source))
                break
    return sorted(found.values(), key=lambda t: (t.category, t.name))


# --------------------------------------------------------------------------- WAF / CDN

_WAF_RULES: list[tuple[str, str, str, str]] = [
    # (kind: header/cookie/server/body, regex, product, type)
    ("header", r"^cf-ray$", "Cloudflare", "WAF / CDN"),
    ("server", r"cloudflare", "Cloudflare", "WAF / CDN"),
    ("header", r"^x-sucuri-id$|^x-sucuri-cache$", "Sucuri", "WAF"),
    ("server", r"Sucuri", "Sucuri", "WAF"),
    ("cookie", r"^incap_ses_|^visid_incap_", "Imperva Incapsula", "WAF / CDN"),
    ("header", r"^x-iinfo$", "Imperva Incapsula", "WAF / CDN"),
    ("server", r"AkamaiGHost|AkamaiNetStorage", "Akamai", "CDN / WAF"),
    ("header", r"^akamai-grn$|^x-akamai-transformed$", "Akamai", "CDN / WAF"),
    ("header", r"^x-amz-cf-id$|^x-amz-cf-pop$", "Amazon CloudFront", "CDN"),
    ("header", r"^x-amzn-waf-", "AWS WAF", "WAF"),
    ("cookie", r"^aws-waf-token$", "AWS WAF", "WAF"),
    ("header", r"^x-azure-ref$", "Azure Front Door", "CDN / WAF"),
    ("header", r"^x-fastly-request-id$", "Fastly", "CDN"),
    ("header", r"^x-cdn$", "CDN (unnamed)", "CDN"),
    ("cookie", r"^BIGipServer|^TS[0-9a-f]{6,}$", "F5 BIG-IP", "Load balancer / WAF"),
    ("cookie", r"^FORTIWAFSID$", "Fortinet FortiWeb", "WAF"),
    ("cookie", r"^barra_counter_session$|^BNI__BARRACUDA_LB_COOKIE$", "Barracuda", "WAF"),
    ("server", r"Mod_Security|NOYB", "ModSecurity", "WAF"),
    ("header", r"^x-denied-reason$|^x-wzws-requested-method$", "WAF (unnamed)", "WAF"),
    ("body", r"Attention Required! \| Cloudflare|cf-error-details", "Cloudflare", "WAF / CDN"),
    ("body", r"Request unsuccessful\. Incapsula incident ID", "Imperva Incapsula", "WAF / CDN"),
    (
        "body",
        r"The requested URL was rejected\. Please consult with your administrator",
        "F5 BIG-IP ASM",
        "WAF",
    ),
    ("body", r"This error was generated by Mod_Security|ModSecurity Action", "ModSecurity", "WAF"),
    ("body", r"Access Denied - Sucuri Website Firewall", "Sucuri", "WAF"),
    ("body", r"Reference #\d+\.[0-9a-f]+\.\d+\.[0-9a-f]+", "Akamai", "CDN / WAF"),
]

PROBE_PARAM = "webaudit_waf_probe"
PROBE_VALUE = "<script>alert('webaudit')</script> UNION SELECT NULL-- ../../etc/passwd"


def _match_waf(headers: Mapping[str, str], cookies: list[str], body: str) -> list[dict[str, str]]:
    names = {k.lower() for k in headers}
    server = next((v for k, v in headers.items() if k.lower() == "server"), "")
    hits: dict[str, dict[str, str]] = {}
    for kind, pattern, product, kind_label in _WAF_RULES:
        regex = re.compile(pattern, re.IGNORECASE)
        evidence = ""
        if kind == "header":
            evidence = next((n for n in names if regex.search(n)), "")
            evidence = f"header {evidence}" if evidence else ""
        elif kind == "cookie":
            evidence = next((c for c in cookies if regex.search(c)), "")
            evidence = f"cookie {evidence}" if evidence else ""
        elif kind == "server" and server and regex.search(server):
            evidence = f"Server: {server}"
        elif kind == "body" and body and regex.search(body):
            evidence = "block page text"
        if evidence and product not in hits:
            hits[product] = {"product": product, "type": kind_label, "evidence": evidence}
    return list(hits.values())


def _probe_url(url: str) -> str:
    parts = urlparse(url)
    query = parts.query + ("&" if parts.query else "") + urlencode({PROBE_PARAM: PROBE_VALUE})
    return urlunparse(parts._replace(query=query))


def detect_waf(
    url: str,
    response: requests.Response | None = None,
    probe: bool = False,
) -> dict[str, Any]:
    """Name a WAF / CDN in front of ``url``; with ``probe`` also test whether it blocks.

    Returns ``{"detected": [...], "probe": {...} | None}``. ``probe["blocked"]`` is
    True when the inert attack-like request got a 403/406/429/501 or a block page
    while the normal request did not.
    """
    if response is None:
        response = http.get(url, timeout=TIMEOUT, allow_redirects=True)
    body = response.text[:MAX_BODY] if response.content else ""
    detected = _match_waf(response.headers, list(response.cookies.keys()), "")
    outcome: dict[str, Any] = {"detected": detected, "probe": None}
    if not probe:
        return outcome
    probe_url = _probe_url(response.url or url)
    try:
        blocked_response = http.get(probe_url, timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as exc:
        # Some WAFs drop the connection instead of answering.
        outcome["probe"] = {"url": probe_url, "status": None, "blocked": True, "reason": str(exc)}
        return outcome
    probe_body = blocked_response.text[:MAX_BODY] if blocked_response.content else ""
    page_hits = _match_waf(
        blocked_response.headers, list(blocked_response.cookies.keys()), probe_body
    )
    blocked_status = blocked_response.status_code in (403, 406, 429, 501, 999)
    normal_status = response.status_code in (403, 406, 429, 501, 999)
    block_page = any(h["evidence"] == "block page text" for h in page_hits) and not any(
        h["evidence"] == "block page text" for h in _match_waf({}, [], body)
    )
    blocked = (blocked_status and not normal_status) or block_page
    for hit in page_hits:
        if all(hit["product"] != d["product"] for d in detected):
            detected.append(hit)
    outcome["probe"] = {
        "url": probe_url,
        "status": blocked_response.status_code,
        "blocked": blocked,
        "reason": "blocked" if blocked else "not blocked",
    }
    return outcome


def analyse(url: str, probe_waf: bool = False) -> dict[str, Any]:
    """Fetch ``url`` once and return technologies, outdated libraries and WAF / CDN."""
    response = http.get(url, timeout=TIMEOUT, allow_redirects=True)
    html = response.text[:MAX_BODY] if "html" in response.headers.get("Content-Type", "") else ""
    cookies = list(response.cookies.keys())
    technologies = fingerprint_response(response.headers, cookies, html)
    outdated = []
    for tech in technologies:
        for issue in vulnerable_versions(tech.name, tech.version):
            outdated.append({"name": tech.name, "version": tech.version, **issue})
    waf = detect_waf(url, response=response, probe=probe_waf)
    return {
        "url": response.url or url,
        "technologies": [t.to_dict() for t in technologies],
        "outdated": outdated,
        "waf": waf,
    }
