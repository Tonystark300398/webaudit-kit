"""Export scan results to PDF, HTML, JSON, TXT or SARIF.

No GUI dependency: errors are raised as :class:`ExportError` and the caller
decides how to show them. PDF export needs the optional ``reportlab`` extra.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from webaudit import __version__
from webaudit.core import owasp
from webaudit.core.findings import Finding, Severity, collect_findings, severity_counts
from webaudit.core.scoring import fingerprint

log = logging.getLogger(__name__)

SUPPORTED_FORMATS = ("pdf", "html", "json", "txt", "sarif", "csv")

SEVERITY_COLORS = {
    Severity.HIGH: "#e5484d",
    Severity.MEDIUM: "#f5a524",
    Severity.LOW: "#3b9eff",
    Severity.INFO: "#8b95a7",
}


class ExportError(Exception):
    """Raised when a report cannot be written."""


def _exchange_text(exchange: dict[str, Any]) -> tuple[str, str]:
    req, resp = exchange["request"], exchange["response"]
    request = f"{req['method']} {req['url']}\n" + "".join(
        f"{k}: {v}\n" for k, v in (req.get("headers") or {}).items()
    )
    if req.get("body"):
        request += "\n" + str(req["body"])
    response = f"HTTP {resp['status']} {resp.get('reason', '')}\n" + "".join(
        f"{k}: {v}\n" for k, v in (resp.get("headers") or {}).items()
    )
    if resp.get("body"):
        response += (
            "\n" + str(resp["body"]) + ("\n[... truncated]" if resp.get("truncated") else "")
        )
    return request, response


def _exchange_html(exchange: dict[str, Any] | None) -> str:
    if not exchange:
        return ""
    request, response = _exchange_text(exchange)
    return (
        '<details class="http"><summary>Request / response evidence</summary>'
        f"<pre>{html.escape(request)}</pre><pre>{html.escape(response)}</pre></details>"
    )


def _now() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def score_label(score: float) -> str:
    """Return a one-word rating for a 0-100 score."""
    if score >= 90:
        return "Excellent"
    if score >= 70:
        return "Good"
    if score >= 50:
        return "Fair"
    return "Poor"


def executive_summary(findings: list[Finding], result: dict[str, Any]) -> dict[str, Any]:
    """A plain-language overview for non-technical readers: risk level, headline, top risks."""
    counts = severity_counts(findings)
    if counts[Severity.HIGH]:
        level = "High"
    elif counts[Severity.MEDIUM]:
        level = "Medium"
    elif counts[Severity.LOW]:
        level = "Low"
    else:
        level = "Minimal"
    serious = counts[Severity.HIGH] + counts[Severity.MEDIUM]
    target = result.get("url", "the target")
    if serious:
        headline = (
            f"{serious} issue(s) on {target} need attention: {counts[Severity.HIGH]} high and "
            f"{counts[Severity.MEDIUM]} medium severity."
        )
    elif findings:
        headline = f"No high or medium severity issues were found on {target}; only minor ones."
    else:
        headline = f"No issues were found on {target} by the checks that ran."
    top: list[dict[str, str]] = []
    seen: set[str] = set()
    for finding in findings:
        if finding.severity is Severity.INFO or finding.title in seen:
            continue
        seen.add(finding.title)
        top.append(
            {
                "severity": finding.severity.value,
                "title": finding.title,
                "fix": finding.recommendation,
            }
        )
        if len(top) == 5:
            break
    return {"risk_level": level, "headline": headline, "top_risks": top}


CSV_COLUMNS = (
    "severity",
    "title",
    "owasp",
    "category",
    "location",
    "description",
    "recommendation",
    "evidence",
    "rule_id",
    "fingerprint",
)


class ReportExporter:
    """Write one scan result in any of :data:`SUPPORTED_FORMATS`."""

    def __init__(self, scan_results: dict[str, Any]) -> None:
        self.scan_results = scan_results
        self.findings: list[Finding] = collect_findings(scan_results)
        self.generated = _now()

    def export_report(self, file_path: str, file_type: str) -> None:
        """Write the report to ``file_path`` in ``file_type`` (pdf, html, json or txt).

        Raises:
            ExportError: unsupported format, missing reportlab, or a write failure.
        """
        exporters: dict[str, Callable[[str], None]] = {
            "pdf": self.export_pdf,
            "html": self.export_html,
            "json": self.export_json,
            "txt": self.export_text,
            "sarif": self.export_sarif,
            "csv": self.export_csv,
        }
        if file_type not in exporters:
            raise ExportError(f"Unsupported report format: {file_type}")
        try:
            exporters[file_type](file_path)
        except ExportError:
            raise
        except Exception as exc:
            raise ExportError(f"Could not write the report: {exc}") from exc
        log.info("report written to %s", file_path)

    # ------------------------------------------------------------------ data

    def _summary(self) -> dict[str, Any]:
        r = self.scan_results
        counts = severity_counts(self.findings)
        return {
            "target": r.get("url", "N/A"),
            "scanned_at": r.get("timestamp", ""),
            "generated_at": self.generated,
            "score": r.get("score", 0),
            "rating": score_label(float(r.get("score", 0) or 0)),
            "http_status": r.get("http_code", "N/A"),
            "response_time_ms": r.get("response_time", 0),
            "https": bool(r.get("https")),
            "server": r.get("server") or "not disclosed",
            "advanced_scan": bool(r.get("advanced")),
            "pages_crawled": len((r.get("crawl") or {}).get("pages") or []),
            "templates_run": r.get("templates_run", 0),
            "tls_protocol": (r.get("tls") or {}).get("protocol"),
            "authenticated": bool(r.get("authenticated")),
            "executive": executive_summary(self.findings, r),
            "technologies": (r.get("recon") or {}).get("technologies") or [],
            "waf": [
                w.get("product")
                for w in ((r.get("recon") or {}).get("waf") or {}).get("detected") or []
            ],
            "findings": {level.value: counts[level] for level in Severity},
            "owasp": {
                row.category.id: {
                    "name": row.category.name,
                    "findings": row.count,
                    "worst": row.worst.value if row.worst else None,
                }
                for row in owasp.summarise(self.findings)
            },
        }

    # ------------------------------------------------------------------ JSON

    def export_sarif(self, file_path: str) -> None:
        from webaudit.reporting.sarif import to_sarif

        Path(file_path).write_text(
            json.dumps(to_sarif(self.scan_results, self.findings), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def export_json(self, file_path: str) -> None:
        payload = {
            "tool": f"webaudit-kit {__version__}",
            "summary": self._summary(),
            "findings": [{**f.to_dict(), "fingerprint": fingerprint(f)} for f in self.findings],
            "security_headers": self.scan_results.get("headers", {}),
            "raw": self.scan_results,
        }
        Path(file_path).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
        )

    # ------------------------------------------------------------------ CSV

    def export_csv(self, file_path: str) -> None:
        """One row per finding, for spreadsheets and ticket imports (UTF-8 with BOM for Excel)."""
        import csv

        with open(file_path, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(CSV_COLUMNS)
            for f in self.findings:
                writer.writerow(
                    [
                        f.severity.value,
                        f.title,
                        owasp.BY_CODE[f.owasp].label if f.owasp else "",
                        f.category,
                        f.location,
                        f.description,
                        f.recommendation,
                        " | ".join(f.evidence),
                        f.rule,
                        fingerprint(f),
                    ]
                )

    # ------------------------------------------------------------------ TXT

    def export_text(self, file_path: str) -> None:
        s = self._summary()
        lines = [
            "WEBAUDIT-KIT SECURITY REPORT",
            "=" * 72,
            f"Target         : {s['target']}",
            f"Generated      : {s['generated_at']}",
            f"Security score : {s['score']}/100 ({s['rating']})",
            f"HTTP status    : {s['http_status']}  ({s['response_time_ms']} ms)",
            f"HTTPS          : {'yes' if s['https'] else 'no'}",
            f"Server         : {s['server']}",
            "",
            "EXECUTIVE SUMMARY",
            "-" * 72,
            f"  Overall risk : {s['executive']['risk_level']}",
            f"  {s['executive']['headline']}",
            *(
                f"  - [{t['severity']}] {t['title']}" + (f" -> {t['fix']}" if t["fix"] else "")
                for t in s["executive"]["top_risks"]
            ),
            "",
            "FINDINGS BY SEVERITY",
            "-" * 72,
            *(f"  {level:<7}: {count}" for level, count in s["findings"].items()),
            "",
            f"OWASP TOP 10:{owasp.EDITION}",
            "-" * 72,
            *(
                f"  {code}  {row['name']:<40} {row['findings']:>3}"
                + (f"  worst: {row['worst']}" if row["worst"] else "")
                for code, row in s["owasp"].items()
            ),
            "",
            "SECURITY HEADERS",
            "-" * 72,
        ]
        for name, value in (self.scan_results.get("headers") or {}).items():
            lines.append(
                f"  [{'PASS' if value else 'FAIL'}] {name}" + (f": {value}" if value else "")
            )
        tls = self.scan_results.get("tls") or {}
        if tls.get("reachable"):
            cert = tls.get("certificate") or {}
            lines += [
                "",
                "TLS",
                "-" * 72,
                f"  Protocol     : {tls.get('protocol')}  ({tls.get('cipher')})",
                f"  Trusted      : {'yes' if tls.get('verified') else 'no'}"
                + (f" ({tls['verify_error']})" if tls.get("verify_error") else ""),
                f"  Certificate  : {cert.get('subject', '-')} issued by {cert.get('issuer', '-')}",
                f"  Expires      : {cert.get('not_after', '-')} ({cert.get('days_left', '-')} days)",
            ]
        cookies = self.scan_results.get("cookies") or []
        if cookies:
            lines += ["", "COOKIES", "-" * 72]
            lines += [
                f"  {c.get('name')}: {', '.join(c.get('issues') or []) or 'ok'}" for c in cookies
            ]
        if s["technologies"] or s["waf"]:
            lines += ["", "TECHNOLOGIES", "-" * 72]
            lines += [
                f"  {t['name']} {t['version']}".rstrip() + f"  ({t['category']}, {t['source']})"
                for t in s["technologies"]
            ]
            lines.append(f"  WAF / CDN: {', '.join(s['waf']) or 'none seen'}")
        hits = (self.scan_results.get("discovery") or {}).get("hits") or []
        if hits:
            lines += ["", f"CONTENT DISCOVERY ({len(hits)} found)", "-" * 72]
            lines += [f"  [{h.get('status')}] {h.get('path')}  {h.get('reason')}" for h in hits]
        pages = (self.scan_results.get("crawl") or {}).get("pages") or []
        if pages:
            lines += ["", f"SITE MAP ({len(pages)} pages)", "-" * 72]
            lines += [f"  [{p.get('status')}] {p.get('url')}" for p in pages]
        lines += ["", "FINDINGS", "-" * 72]
        if not self.findings:
            lines.append("  No findings.")
        for i, f in enumerate(self.findings, 1):
            lines += [
                f"{i:>3}. [{f.severity.value.upper()}] {f.title}",
                f"     OWASP         : {owasp.BY_CODE[f.owasp].label if f.owasp else '-'}",
                f"     Location      : {f.location}",
                f"     Description   : {f.description}",
            ]
            if f.recommendation:
                lines.append(f"     Recommendation: {f.recommendation}")
            lines += [f"     Evidence      : {e}" for e in f.evidence]
            if f.exchange:
                req, resp = f.exchange["request"], f.exchange["response"]
                lines.append(
                    f"     Request       : {req['method']} {req['url']} -> "
                    f"HTTP {resp['status']} {resp['reason']}"
                )
            lines.append("")
        lines += ["-" * 72, f"Generated by webaudit-kit {__version__}. Authorised testing only."]
        Path(file_path).write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ------------------------------------------------------------------ HTML

    def export_html(self, file_path: str) -> None:
        s = self._summary()
        e = html.escape

        def chip(level: Severity) -> str:
            return f'<span class="sev" style="background:{SEVERITY_COLORS[level]}">{level.value}</span>'

        counts = "".join(
            f'<div class="count"><div class="n" style="color:{SEVERITY_COLORS[Severity(level)]}">{n}</div>'
            f'<div class="l">{level}</div></div>'
            for level, n in s["findings"].items()
        )
        header_rows = "".join(
            f"<tr><td>{e(name)}</td><td>{'<b class=ok>Present</b>' if value else '<b class=bad>Missing</b>'}</td>"
            f"<td class=mono>{e(str(value or ''))}</td></tr>"
            for name, value in (self.scan_results.get("headers") or {}).items()
        )
        tls = self.scan_results.get("tls") or {}
        cert = tls.get("certificate") or {}
        tls_html = ""
        if tls.get("reachable"):
            legacy = ", ".join(
                f"{k}: {'accepted' if v else 'refused' if v is False else 'not tested'}"
                for k, v in (tls.get("legacy_protocols") or {}).items()
            )
            tls_html = (
                "<h2>TLS</h2><table><tbody>"
                f"<tr><th>Protocol</th><td>{e(str(tls.get('protocol')))} &middot; "
                f"<span class=mono>{e(str(tls.get('cipher')))}</span></td></tr>"
                f"<tr><th>Trusted</th><td>{'<b class=ok>Yes</b>' if tls.get('verified') else '<b class=bad>No</b>'}"
                f" {e(str(tls.get('verify_error') or ''))}</td></tr>"
                f"<tr><th>Certificate</th><td>{e(str(cert.get('subject', '-')))}<div class=muted>"
                f"issued by {e(str(cert.get('issuer', '-')))}</div></td></tr>"
                f"<tr><th>Expires</th><td>{e(str(cert.get('not_after', '-')))} "
                f"({e(str(cert.get('days_left', '-')))} days)</td></tr>"
                f"<tr><th>Legacy protocols</th><td>{e(legacy or '-')}</td></tr>"
                "</tbody></table>"
            )
        cookies = self.scan_results.get("cookies") or []
        cookie_html = ""
        if cookies:
            rows = "".join(
                f"<tr><td class=mono>{e(str(c.get('name')))}</td>"
                f"<td>{'Yes' if c.get('secure') else '<b class=bad>No</b>'}</td>"
                f"<td>{'Yes' if c.get('http_only') else '<b class=bad>No</b>'}</td>"
                f"<td>{e(str(c.get('same_site') or '-'))}</td>"
                f"<td>{e(', '.join(c.get('issues') or []) or 'OK')}</td></tr>"
                for c in cookies
            )
            cookie_html = (
                "<h2>Cookies</h2><table><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th>"
                f"<th>SameSite</th><th>Issues</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        pages = (self.scan_results.get("crawl") or {}).get("pages") or []
        sitemap_html = ""
        if pages:
            rows = "".join(
                f"<tr><td>{e(str(p.get('status')))}</td><td class=mono>{e(str(p.get('url')))}</td>"
                f"<td>{e(str(p.get('title') or ''))}</td><td>{len(p.get('forms') or [])}</td></tr>"
                for p in pages
            )
            sitemap_html = (
                f"<h2>Site map ({len(pages)} pages)</h2><table><thead><tr><th>Status</th><th>URL</th>"
                f"<th>Title</th><th>Forms</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        finding_rows = (
            "".join(
                f"<tr><td>{chip(f.severity)}</td><td><b>{e(f.title)}</b><div class=muted>"
                f"{e(owasp.BY_CODE[f.owasp].label if f.owasp else f.category)}</div></td>"
                f"<td class=mono>{e(f.location)}</td><td>{e(f.description)}"
                + (
                    f"<div class=fix><b>Fix:</b> {e(f.recommendation)}</div>"
                    if f.recommendation
                    else ""
                )
                + (
                    "<ul class=ev>"
                    + "".join(f"<li class=mono>{e(x)}</li>" for x in f.evidence)
                    + "</ul>"
                    if f.evidence
                    else ""
                )
                + _exchange_html(f.exchange)
                + "</td></tr>"
                for f in self.findings
            )
            or '<tr><td colspan="4" class="muted">No findings.</td></tr>'
        )

        ex = s["executive"]
        exec_html = (
            f'<h2>Executive summary</h2><div class="panel"><div><span class="muted">OVERALL RISK</span> '
            f'<b class="risk risk-{e(ex["risk_level"].lower())}">{e(ex["risk_level"])}</b></div>'
            f"<p>{e(ex['headline'])}</p>"
            + (
                "<ol>"
                + "".join(
                    f"<li>{chip(Severity(t['severity']))} {e(t['title'])}"
                    + (f"<div class=fix>{e(t['fix'])}</div>" if t["fix"] else "")
                    + "</li>"
                    for t in ex["top_risks"]
                )
                + "</ol>"
                if ex["top_risks"]
                else ""
            )
            + "</div>"
        )
        recon_html = ""
        if s["technologies"] or s["waf"]:
            rows = "".join(
                f"<tr><td>{e(t['name'])}</td><td class=mono>{e(t['version'] or '-')}</td>"
                f"<td>{e(t['category'])}</td><td class=muted>{e(t['source'])}</td></tr>"
                for t in s["technologies"]
            )
            recon_html = (
                f"<h2>Technologies</h2><p class=muted>WAF / CDN: {e(', '.join(s['waf']) or 'none seen')}</p>"
                "<table><thead><tr><th>Technology</th><th>Version</th><th>Category</th>"
                f"<th>Seen in</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        discovery = self.scan_results.get("discovery") or {}
        discovery_html = ""
        if discovery:
            rows = (
                "".join(
                    f"<tr><td>{e(str(h.get('status')))}</td><td class=mono>{e(str(h.get('path')))}</td>"
                    f"<td>{e(str(h.get('severity')))}</td><td>{e(str(h.get('reason')))}</td></tr>"
                    for h in discovery.get("hits") or []
                )
                or '<tr><td colspan="4" class="muted">Nothing found.</td></tr>'
            )
            discovery_html = (
                f"<h2>Content discovery</h2><p class=muted>{discovery.get('words_tried', 0)} paths "
                f"tried from the {e(str(discovery.get('wordlist', 'built-in')))} wordlist.</p>"
                "<table><thead><tr><th>Status</th><th>Path</th><th>Severity</th><th>Why</th></tr>"
                f"</thead><tbody>{rows}</tbody></table>"
            )

        owasp_rows = "".join(
            f"<tr><td><b>{e(row.category.code)}</b> {e(row.category.name)}</td>"
            f"<td>{row.count}</td><td>{chip(row.worst) if row.worst else '<span class=ok>-</span>'}</td>"
            f"<td class=muted>{e(row.category.coverage)}</td></tr>"
            for row in owasp.summarise(self.findings)
        )

        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report: {e(str(s["target"]))}</title>
<style>
 :root {{ --bg:#0f141b; --panel:#161d27; --line:#263042; --text:#e6eaf0; --muted:#8b95a7; --accent:#2dd4bf; }}
 * {{ box-sizing:border-box; }}
 body {{ margin:0; font:14px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
 header {{ padding:28px 40px; border-bottom:1px solid var(--line); display:flex; justify-content:space-between; align-items:flex-end; }}
 header h1 {{ margin:0; font-size:20px; font-weight:600; }} header .brand {{ color:var(--accent); font-weight:700; letter-spacing:.04em; }}
 main {{ padding:28px 40px; max-width:1200px; }}
 .grid {{ display:grid; grid-template-columns:220px 1fr; gap:20px; }}
 .panel {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:20px; }}
 .score {{ font-size:54px; font-weight:700; line-height:1; }} .score small {{ font-size:18px; color:var(--muted); }}
 .kv {{ display:grid; grid-template-columns:repeat(3,1fr); gap:14px; }} .kv div span {{ display:block; color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.06em; }}
 .counts {{ display:flex; gap:12px; margin-top:16px; }} .count {{ flex:1; background:#0f141b; border:1px solid var(--line); border-radius:8px; padding:10px; text-align:center; }}
 .count .n {{ font-size:24px; font-weight:700; }} .count .l {{ color:var(--muted); font-size:12px; }}
 h2 {{ font-size:15px; margin:28px 0 10px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }}
 table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
 th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
 th {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; background:#121923; }}
 .sev {{ color:#0b0f14; font-weight:700; font-size:12px; padding:2px 8px; border-radius:999px; white-space:nowrap; }}
 .mono {{ font-family:Consolas,"Cascadia Mono",monospace; font-size:12.5px; word-break:break-all; }}
 .muted {{ color:var(--muted); font-size:12px; }} .fix {{ margin-top:6px; color:#b7f5ea; }} .ev {{ margin:6px 0 0; padding-left:18px; color:var(--muted); }}
 .ok {{ color:#46c37b; }} .bad {{ color:#e5484d; }}
 details.http {{ margin-top:8px; }} details.http summary {{ cursor:pointer; color:var(--accent); font-size:12px; }}
 details.http pre {{ background:#0b1017; border:1px solid var(--line); border-radius:6px; padding:10px; white-space:pre-wrap; word-break:break-all; font-size:12px; max-height:320px; overflow:auto; }}
 .risk {{ padding:2px 10px; border-radius:999px; color:#0b0f14; }} .risk-high {{ background:#e5484d; }} .risk-medium {{ background:#f5a524; }} .risk-low {{ background:#3b82f6; }} .risk-minimal {{ background:#46c37b; }}
 footer {{ padding:20px 40px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); }}
</style></head><body>
<header><div><div class="brand">WEBAUDIT-KIT</div><h1>Security assessment report</h1></div>
<div class="muted">Generated {e(s["generated_at"])}</div></header>
<main>
<div class="grid">
 <div class="panel"><div class="muted">SECURITY SCORE</div><div class="score">{s["score"]}<small>/100</small></div><div>{e(s["rating"])}</div></div>
 <div class="panel">
  <div class="kv">
   <div><span>Target</span><b class="mono">{e(str(s["target"]))}</b></div>
   <div><span>HTTP status</span>{e(str(s["http_status"]))} &middot; {e(str(s["response_time_ms"]))} ms</div>
   <div><span>HTTPS</span>{"Yes" if s["https"] else "No"}</div>
   <div><span>Server</span>{e(str(s["server"]))}</div>
   <div><span>Coverage</span>{s["pages_crawled"] or 1} page(s), {s["templates_run"]} template(s){", active probes" if s["advanced_scan"] else ""}{", authenticated" if s["authenticated"] else ""}</div>
   <div><span>Findings</span>{len(self.findings)}</div>
  </div>
  <div class="counts">{counts}</div>
 </div>
</div>
{exec_html}
<h2>OWASP Top 10:{owasp.EDITION}</h2>
<table><thead><tr><th>Category</th><th>Findings</th><th>Worst</th><th>What webaudit-kit checks</th></tr></thead><tbody>{owasp_rows}</tbody></table>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Issue</th><th>Location</th><th>Details</th></tr></thead><tbody>{finding_rows}</tbody></table>
<h2>Security headers</h2>
<table><thead><tr><th>Header</th><th>Status</th><th>Value</th></tr></thead><tbody>{header_rows}</tbody></table>
{recon_html}{discovery_html}{tls_html}{cookie_html}{sitemap_html}
</main>
<footer>Generated by webaudit-kit {__version__}. Results are indicative; confirm findings manually. Test only systems you are authorised to assess.</footer>
</body></html>
"""
        Path(file_path).write_text(doc, encoding="utf-8")

    # ------------------------------------------------------------------ PDF

    def export_pdf(self, file_path: str) -> None:
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.platypus import (
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )
        except ImportError as exc:
            raise ExportError(
                'ReportLab is not installed. Install it with: pip install "webaudit-kit[pdf]"'
            ) from exc

        s = self._summary()
        e = html.escape
        styles = getSampleStyleSheet()
        h1 = ParagraphStyle("h1", parent=styles["Title"], fontSize=18, alignment=0, spaceAfter=2)
        h2 = ParagraphStyle(
            "h2", parent=styles["Heading2"], fontSize=12, spaceBefore=12, spaceAfter=6
        )
        body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=12)
        small = ParagraphStyle("small", parent=body, fontSize=8, textColor=colors.grey)

        grid = TableStyle(
            [
                ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5),
                ("FONT", (0, 1), (-1, -1), "Helvetica", 8.5),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d1d5db")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f7f9")]),
            ]
        )

        story: list[Any] = [
            Paragraph("WEBAUDIT-KIT", small),
            Paragraph("Security assessment report", h1),
            Paragraph(f"Generated {e(s['generated_at'])}", small),
            Spacer(1, 6 * mm),
        ]
        overview = Table(
            [
                ["Target", Paragraph(e(str(s["target"])), body)],
                ["Security score", f"{s['score']}/100 ({s['rating']})"],
                ["HTTP status", f"{s['http_status']} ({s['response_time_ms']} ms)"],
                ["HTTPS", "Yes" if s["https"] else "No"],
                ["Server", str(s["server"])],
                ["Findings", ", ".join(f"{k}: {v}" for k, v in s["findings"].items())],
            ],
            colWidths=[40 * mm, 130 * mm],
        )
        overview.setStyle(
            TableStyle(
                [
                    ("FONT", (0, 0), (0, -1), "Helvetica-Bold", 9),
                    ("FONT", (1, 0), (1, -1), "Helvetica", 9),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        ex = s["executive"]
        story += [
            overview,
            Paragraph("Executive summary", h2),
            Paragraph(f"<b>Overall risk: {e(ex['risk_level'])}</b>. {e(ex['headline'])}", body),
        ]
        for i, risk in enumerate(ex["top_risks"], 1):
            story.append(
                Paragraph(
                    f"{i}. [{e(risk['severity'])}] {e(risk['title'])}"
                    + (f" &mdash; {e(risk['fix'])}" if risk["fix"] else ""),
                    body,
                )
            )
        story.append(Paragraph("Findings", h2))

        rows: list[list[Any]] = [["Severity", "Issue", "Details"]]
        for f in self.findings:
            detail = e(f.description)
            if f.recommendation:
                detail += f"<br/><b>Fix:</b> {e(f.recommendation)}"
            detail += f"<br/><font color='#6b7280'>{e(f.location)}</font>"
            rows.append(
                [
                    Paragraph(
                        f"<font color='{SEVERITY_COLORS[f.severity]}'><b>{f.severity.value}</b></font>",
                        body,
                    ),
                    Paragraph(
                        f"<b>{e(f.title)}</b>"
                        + (
                            f"<br/><font color='#6b7280'>{e(owasp.tag(f.owasp))}</font>"
                            if f.owasp
                            else ""
                        ),
                        body,
                    ),
                    Paragraph(detail, body),
                ]
            )
        if len(rows) == 1:
            rows.append(["-", "No findings", ""])
        table = Table(rows, colWidths=[20 * mm, 50 * mm, 100 * mm], repeatRows=1)
        table.setStyle(grid)
        story.append(table)

        story.append(Paragraph(f"OWASP Top 10:{owasp.EDITION}", h2))
        orows: list[list[Any]] = [["Category", "Findings", "Worst"]]
        for row in owasp.summarise(self.findings):
            orows.append(
                [
                    Paragraph(f"<b>{row.category.code}</b> {e(row.category.name)}", body),
                    str(row.count),
                    row.worst.value if row.worst else "-",
                ]
            )
        otable = Table(orows, colWidths=[120 * mm, 25 * mm, 25 * mm], repeatRows=1)
        otable.setStyle(grid)
        story.append(otable)

        story.append(Paragraph("Security headers", h2))
        hrows: list[list[Any]] = [["Header", "Status", "Value"]]
        for name, value in (self.scan_results.get("headers") or {}).items():
            hrows.append(
                [name, "Present" if value else "Missing", Paragraph(e(str(value or "")), body)]
            )
        htable = Table(hrows, colWidths=[55 * mm, 22 * mm, 93 * mm], repeatRows=1)
        htable.setStyle(grid)
        story += [
            htable,
            Spacer(1, 8 * mm),
            Paragraph(
                f"Generated by webaudit-kit {__version__}. Results are indicative; confirm findings "
                "manually. Test only systems you are authorised to assess.",
                small,
            ),
        ]

        SimpleDocTemplate(
            file_path,
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=16 * mm,
            bottomMargin=16 * mm,
            title=f"Security report: {s['target']}",
            author=f"webaudit-kit {__version__}",
        ).build(story)
