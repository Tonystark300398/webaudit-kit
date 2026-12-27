# Writing detection templates

A template is a YAML file that describes **one request** and **what makes a response a hit**.
webaudit-kit runs the built-in templates in `src/webaudit/templates/` plus any folder you pass
with `-t/--template-dir`. A template in your folder with the same `id` as a built-in one
replaces it.

```yaml
id: backup-archive-exposed          # lowercase letters, digits and dashes
name: Site backup archive exposed
severity: high                      # high | medium | low | info
category: Sensitive files           # groups findings in reports
owasp: A02                          # optional OWASP Top 10:2025 category, A01..A10
description: >-
  A full-site backup archive can be downloaded.
recommendation: >-
  Remove backups from the web root.
references:
  - https://owasp.org/www-project-web-security-testing-guide/
request:
  method: GET                       # GET | HEAD | POST | OPTIONS
  paths: [/backup.zip, /site.zip]   # tried in order; the first hit wins
  headers: {}                       # optional extra request headers
  body: null                        # optional request body (POST)
  follow_redirects: false
match:
  condition: all                    # all rules must pass, or `any`
  rules:
    - status: [200]
    - header: {name: Content-Type, contains: zip}
```

## Rules

| Rule | Passes when |
|---|---|
| `status: [200, 206]` | the status code is in the list |
| `status_not: [404]` | the status code is not in the list |
| `body_contains: ["a", "b"]` | every string appears in the body |
| `body_contains_any: ["a", "b"]` | at least one string appears |
| `body_not_contains: ["<html"]` | none of the strings appear (useful against soft-404 pages) |
| `body_regex: "^KEY="` | the regular expression matches (Python syntax) |
| `header: {name: X, contains: y}` | header `X` exists and contains `y` (case-insensitive) |
| `header_missing: X-Frame-Options` | the header is absent |

Only the first 512 KB of a body is examined.

## Safety rules

- Paths must start with a single `/`. Absolute URLs and `//host` paths are rejected, so a
  template can never send requests to another site.
- Methods are limited to GET, HEAD, POST and OPTIONS. Do not write templates that change data.
- Templates use the scan's authentication, so an authenticated scan also runs them logged in.

## Check your templates

```bash
webaudit templates validate ./my-templates
webaudit templates list -t ./my-templates
```
