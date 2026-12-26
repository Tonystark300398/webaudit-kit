# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [2.1.0] - 2026-12-26

### Changed
- **English only.** Every message, finding, log line, CLI string and report is now in English.
- **Redesigned desktop app**: dark theme, a top bar with target, scan profile, *Start scan* and
  *Export report*, and a sidebar with four pages: *Dashboard* (score gauge, target details,
  findings by severity, top findings), *Findings* (severity badges, text and severity filter,
  detail pane), *Headers* and *Activity log* (live scanner log).
- The app asks you to confirm you are authorised to test a target before its first scan.
- Reports (HTML, PDF, TXT, JSON) are rebuilt around a ranked findings list with severity,
  location, description, recommendation and evidence.
- The advanced scanner logs through `logging` without decorative characters.

### Added
- `webaudit.core.findings`: one `Finding` model (High / Medium / Low / Info) shared by the GUI,
  CLI and reports, with `collect_findings()` and `severity_counts()`.
- GitHub Actions CI: lint (ruff, mypy), tests on Ubuntu and Windows with Python 3.10 to 3.13,
  and a wheel build.

### Removed
- `gui/themes.py` and `gui/components/`, replaced by `gui/theme.py` and `gui/widgets.py`.

## [2.0.1] - 2026-12-26

### Fixed
- The desktop app crashed on start on recent Windows 11 builds (access violation in VCRUNTIME140 while Qt 5.15.2 initialised its GUI module, surfacing as "Could not find the Qt platform plugin windows"). The GUI now uses **PyQt6**; the `[gui]` extra installs `PyQt6>=6.7`.

## [2.0.0] - 2026-12-26

### Changed
- Project renamed from `website-scanner` to **webaudit-kit**; the Python package is `webaudit`.
- `src/` layout with `pyproject.toml`; installable with `pip install -e .`.
- Scan logic (`webaudit.core`) no longer depends on Qt; the GUI is an optional extra (`[gui]`), PDF export too (`[pdf]`).
- `CommonScanner` is now `webaudit.core.advanced.AdvancedScanner` and logs instead of printing.
- `ReportExporter` raises `ExportError` instead of showing Qt message boxes.
- Requests identify themselves with a `webaudit-kit/<version>` User-Agent.

### Added
- `webaudit` command-line tool (`webaudit scan <target>`, `webaudit gui`).
- MIT license, ruff, mypy, pre-commit, EditorConfig, contributing and security notes.

### Fixed
- A missing `Server` header was reported as a disclosed server version ("Không xác định").
- The export success dialog offered an "open folder" action that could never be triggered.

## [1.1.0] - 2026-12-26
- Cleanup: removed the duplicate GUI, renamed modules, fixed advanced scan and export crashes, added tests.
