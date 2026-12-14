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

Optional ML extra (embeddings for the SimilarityDetector, optional classifier; pulls in torch):

```bash
.venv/Scripts/python.exe -m pip install -e ".[ml]"
```

Without it the SimilarityDetector is recorded as failed and the scan continues (fail-safe).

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
promptshield scan-file doc.txt --document                  # retrieved content, stricter profile
promptshield logs --limit 20 --verdict block
```

## Web UI and REST API

```bash
.venv/Scripts/python.exe -m uvicorn promptshield.interfaces.asgi:app   # or: make run-web
```

Open http://127.0.0.1:8000 for the UI (Scan, Audit log, Benchmarks, Attack library,
Policies) and http://127.0.0.1:8000/docs for the interactive API documentation.

Tier 3 (LLM judge) is enabled by
 `PROMPTSHIELD_LLM_PROVIDER` (`openai` for any
OpenAI-compatible API such as Groq, or `ollama`) plus `PROMPTSHIELD_LLM_MODEL`.
The classifier is enabled by `PROMPTSHIELD_CLASSIFIER_ENABLED=true`. See `.env.example`.
