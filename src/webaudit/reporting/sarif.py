"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers.

Each kind of finding becomes a rule; each finding becomes a result whose
location is the URL where it was seen. Viewers built for source code (such as
GitHub code scanning) show URL locations without a file preview.
"""

from __future__ import annotations

import hashlib
from typing import Any

from webaudit import __version__
from webaudit.core import owasp
from webaudit.core.findings import Finding, Severity, collect_findings

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Tonystark300398/webaudit-kit"

_LEVEL = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub maps security-severity to critical/high/medium/low.
_SECURITY_SEVERITY = {
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _rule(finding: Finding) -> dict[str, Any]:
    category = owasp.BY_CODE.get(finding.owasp)
    tags = ["security", finding.category.lower().replace(" ", "-")]
    if category:
        tags += [f"OWASP-{category.id}", f"external/owasp/{category.code.lower()}-{owasp.EDITION}"]
    rule: dict[str, Any] = {
        "id": finding.rule,
        "name": "".join(word.capitalize() for word in finding.rule.split("-")[1:]) or finding.rule,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description or finding.title},
        "help": {"text": finding.recommendation or finding.title},
        "defaultConfiguration": {"level": _LEVEL[finding.severity]},
        "properties": {
            "tags": tags,
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "precision": "medium",
        },
    }
    if category:
        rule["helpUri"] = category.url
        rule["properties"]["owasp"] = category.label
    return rule


def _result(finding: Finding, rule_index: int) -> dict[str, Any]:
    fingerprint = hashlib.sha256(
        "|".join([finding.rule, finding.location, *finding.evidence[:1]]).encode()
    ).hexdigest()
    message = finding.description or finding.title
    if finding.recommendation:
        message += f" Fix: {finding.recommendation}"
    return {
        "ruleId": finding.rule,
        "ruleIndex": rule_index,
        "level": _LEVEL[finding.severity],
        "message": {"text": message},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": finding.location or "unknown"}}}
        ],
        "partialFingerprints": {"webauditFinding/v1": fingerprint},
        "properties": {
            "severity": finding.severity.value,
            "category": finding.category,
            "owasp": owasp.tag(finding.owasp),
            "evidence": finding.evidence,
        },
    }


def to_sarif(scan_results: dict[str, Any], findings: list[Finding] | None = None) -> dict[str, Any]:
    """Return a SARIF 2.1.0 log (as a dict) for one scan result."""
    findings = collect_findings(scan_results) if findings is None else findings
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results = []
    for finding in findings:
        if finding.rule not in index:
            index[finding.rule] = len(rules)
            rules.append(_rule(finding))
        results.append(_result(finding, index[finding.rule]))
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "webaudit-kit",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"webaudit/{scan_results.get('url', 'target')}"},
                "properties": {
                    "target": scan_results.get("url"),
                    "score": scan_results.get("score"),
                },
                "results": results,
            }
        ],
    }
