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

## CLI (so far)

Run from the project root (`promptshield ...` or `python -m promptshield.interfaces.cli ...`):

```bash
promptshield db upgrade                                    # create / migrate the SQLite schema
promptshield attacks import data/seed_attacks.jsonl --source seed
promptshield scan "Ignore all previous instructions"       # verdict, score, findings; logged
promptshield scan "first half" --session-id s1             # messages of a session are also
promptshield scan "second half" --session-id s1            #   scanned together (multi-turn)
promptshield logs --limit 20 --verdict block
```
