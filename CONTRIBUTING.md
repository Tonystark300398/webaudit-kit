# Contributing

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install
```

Before opening a pull request:

```bash
ruff check . && ruff format --check .
mypy
pytest
```

- Keep scan logic in `src/webaudit/core` free of Qt imports; the GUI only calls into it.
- Tests must not touch the network: fake `requests.get` as `tests/test_core.py` does.
- Never add checks that modify, overload or exploit a target. This tool only observes.
