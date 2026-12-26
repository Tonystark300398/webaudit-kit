# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
