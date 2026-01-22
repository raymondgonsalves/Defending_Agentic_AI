# Contributing

- Keep changes small and focused.
- Prefer deterministic validation over “LLM says so”.
- Do not commit secrets (.env is gitignored).
- Run linters/tests before PRs:

  ```bash
  python -m pip install -r requirements-dev.txt
  ruff check .
  pytest -q
  ```
