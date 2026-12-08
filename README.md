# PromptShield

A prompt injection firewall for LLM applications. It scans user input, retrieved
documents and model output, and decides per scan whether to `ALLOW`, `SANITIZE`
or `BLOCK`.

> Work in progress. This README is completed in the final phase.

## Setup

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev]"   # Windows
.venv/bin/python -m pip install -e ".[dev]"           # Linux / macOS
cp .env.example .env
```

## Quality checks

| Make target      | Equivalent command (Windows)                                    |
|------------------|-----------------------------------------------------------------|
| `make test`      | `.venv/Scripts/python.exe -m pytest --cov`                      |
| `make lint`      | `.venv/Scripts/python.exe -m ruff check . && ... ruff format --check .` |
| `make typecheck` | `.venv/Scripts/python.exe -m mypy promptshield tests`           |
