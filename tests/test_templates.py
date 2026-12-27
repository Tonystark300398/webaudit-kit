"""Detection templates: validation, matching, loading and running."""

import textwrap

import pytest
import requests

from webaudit.core import http, templates
from webaudit.core.templates import TemplateError, parse_template

VALID = {
    "id": "demo-file",
    "name": "Demo file exposed",
    "severity": "medium",
    "request": {"method": "GET", "paths": ["/demo.txt"]},
    "match": {
        "condition": "all",
        "rules": [
            {"status": [200]},
            {"body_contains": ["SECRET"]},
            {"body_not_contains": ["<html"]},
        ],
    },
}


def test_builtin_templates_are_valid_and_unique():
    loaded = templates.builtin_templates()
    assert len(loaded) >= 9
    assert len({t.id for t in loaded}) == len(loaded)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"id": "Bad ID"}, "id must be"),
        ({"severity": "critical"}, "severity"),
        ({"request": {"method": "DELETE", "paths": ["/x"]}}, "method"),
        ({"request": {"paths": ["https://evil.test/x"]}}, "path on the target"),
        ({"request": {"paths": ["//evil.test/x"]}}, "path on the target"),
        ({"match": {"rules": [{"nope": 1}]}}, "unknown rule"),
        ({"match": {"rules": [{"body_regex": "("}]}}, "bad body_regex"),
        ({"match": {"rules": []}}, "at least one rule"),
    ],
)
def test_invalid_templates_are_rejected(change, message):
    with pytest.raises(TemplateError, match=message):
        parse_template({**VALID, **change})


def test_matching_rules():
    t = parse_template(VALID)
    assert templates.matches(t, 200, {}, "x SECRET y")
    assert not templates.matches(t, 404, {}, "SECRET")
    assert not templates.matches(t, 200, {}, "<html>SECRET")
    any_t = parse_template(
        {
            **VALID,
            "match": {
                "condition": "any",
                "rules": [{"status_not": [200]}, {"header_missing": "X-Test"}],
            },
        }
    )
    assert any_t.condition == "any"
    assert templates.matches(any_t, 200, {}, "")
    assert not templates.matches(any_t, 200, {"X-Test": "1"}, "")
    header_t = parse_template(
        {**VALID, "match": {"rules": [{"header": {"name": "Content-Type", "contains": "json"}}]}}
    )
    assert templates.matches(header_t, 200, {"Content-Type": "application/json"}, "")


def test_folder_overrides_builtin(tmp_path):
    (tmp_path / "git.yaml").write_text(
        textwrap.dedent(
            """\
            id: git-config-exposed
            name: Overridden
            severity: low
            request: {paths: [/.git/HEAD]}
            match: {rules: [{status: [200]}]}
            """
        ),
        encoding="utf-8",
    )
    loaded = {t.id: t for t in templates.load_templates([tmp_path])}
    assert loaded["git-config-exposed"].name == "Overridden"
    with pytest.raises(TemplateError):
        templates.load_templates([tmp_path / "missing"])


def test_run_templates_only_requests_the_target(monkeypatch):
    requested = []

    class FakeSession:
        def request(self, method, url, **kwargs):
            requested.append((method, url))
            response = requests.Response()
            response.status_code = 200 if url.endswith("/demo.txt") else 404
            response._content = b"SECRET=1"
            response.url = url
            return response

    monkeypatch.setattr(http, "new_session", FakeSession)
    hits = templates.run_templates("https://example.com/app/page", [parse_template(VALID)])
    assert requested == [("GET", "https://example.com/demo.txt")]
    assert hits[0]["id"] == "demo-file" and hits[0]["severity"] == "medium"
