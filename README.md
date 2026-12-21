# PromptShield

A prompt injection firewall for LLM applications. It scans user input and
retrieved documents before they reach the model, scans the model's response
before it reaches the user, and decides per scan whether to `ALLOW`,
`SANITIZE` or `BLOCK`. Every scan is logged in a database, and a benchmark and
red-team mode measure how well the firewall works.

It also guards agent tool calls (arguments going out, results coming in) and
ships a chat playground where a real LLM is protected end to end. AI is part of
the detection: Meta's Prompt Guard 2 classifier and an LLM judge (both served by
Groq) work next to regex rules and embedding similarity.

PromptShield can be used in four ways: as a Python library (`Shield` SDK), a
CLI (`promptshield`), a REST API and a web UI.

- How it works, in plain language: [docs/how-it-works.md](docs/how-it-works.md)
- Design (layers, patterns, decisions): [docs/architecture.md](docs/architecture.md)
- Every test case and edge case: [docs/test-cases.md](docs/test-cases.md)

No agent framework is used (no LangGraph, LangChain or Langfuse): models are
called directly over HTTP behind small interfaces.

## Features

- **Input guard**: user messages pass a normaliser (Unicode NFKC, invisible
  characters, homoglyphs, leetspeak, Base64/hex decoding, whitespace) and a
  tiered detector pipeline.
- **Tiered pipeline**: tier 1 regex rules, tier 2 AI (Prompt Guard 2 classifier
  and embedding similarity to known attacks), tier 3 an LLM judge. A clearly
  malicious score stops after any tier; a clearly safe score stops only after
  tier 2, so paraphrased attacks that match no rule still get the semantic check.
- **Document scanning**: retrieved content (RAG) is scanned with a stricter
  policy profile; sanitised documents are redacted and wrapped in "untrusted"
  delimiters.
- **Document upload**: text, Markdown, HTML (kept raw, comments included), CSV,
  JSON, XML and PDF files up to 2 MB.
- **Tool-call guard**: tool arguments are checked like model output
  (exfiltration of canaries, prompts, PII); tool results like documents.
- **Protected chat**: a real LLM behind every guard, with a side-by-side
  comparison to the unprotected model.
- **Example catalogue**: 40 example and edge cases in `data/examples.yaml`, each
  with its expected verdict; run them from the web UI, the API or pytest.
- **Output guard**: a per-session canary token detects system prompt leaks,
  responses repeating the registered system prompt are caught, and personal
  data (e-mail, phone, API keys, Luhn-valid card numbers) is masked.
- **Multi-turn awareness**: the last N user messages of a session are also
  scanned together, so an attack split across messages is caught.
- **YAML policies**: thresholds and output rules per profile, validated at load.
- **Benchmark and red team**: precision, recall, false positive rate and F1 per
  run and per detector; mutation strategies generate attack variants.
- **Audit log**: scans, findings, messages, attack library, benchmark runs and
  canary tokens in SQLite (SQLAlchemy 2.0 + Alembic).

## Setup

Requires Python 3.11+.

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev]"   # Windows
.venv/bin/python -m pip install -e ".[dev]"           # Linux / macOS
cp .env.example .env
```

Optional ML extra (adds `sentence-transformers` and torch; enables the
SimilarityDetector and the optional classifier):

```bash
.venv/Scripts/python.exe -m pip install -e ".[ml]"
```

Without it the SimilarityDetector is recorded as failed and the scan continues
(fail-safe). The embedding model (~90 MB) is downloaded on first use.

Create the database and load the datasets:

```bash
promptshield db upgrade
promptshield attacks import data/seed_attacks.jsonl --source seed
promptshield benign import data/seed_benign.jsonl
```

`attacks import` also computes the embeddings for the similarity detector.
Every `promptshield ...` command can also be run as
`python -m promptshield.interfaces.cli ...`. Paths in the configuration are
relative to the working directory, so run commands from the project root.

## Configuration

All settings are environment variables (or `.env` entries) with the prefix
`PROMPTSHIELD_`.

| Key | Default | Meaning |
|---|---|---|
| `PROMPTSHIELD_POLICY_PATH` | `policies/default.yaml` | YAML policy file |
| `PROMPTSHIELD_POLICY_PROFILE` | `default` | Profile for user input and model output |
| `PROMPTSHIELD_DOCUMENT_POLICY_PROFILE` | `documents` | Profile for retrieved documents |
| `PROMPTSHIELD_RULES_PATH` | `policies/rules.yaml` | Regex rules of the RuleDetector |
| `PROMPTSHIELD_DATABASE_URL` | `sqlite:///promptshield.db` | SQLAlchemy URL of the audit log |
| `PROMPTSHIELD_MULTI_TURN_WINDOW` | `3` | Recent user messages scanned together |
| `PROMPTSHIELD_EMBEDDING_MODEL` | `sentence-transformers/all-MiniLM-L6-v2` | Model of the SimilarityDetector |
| `PROMPTSHIELD_CLASSIFIER_PROVIDER` | `none` | Tier-2 classifier: `none`, `huggingface` (local, needs the `ml` extra, ~700 MB) or `api` (Prompt Guard served by the `openai` LLM provider, e.g. Groq) |
| `PROMPTSHIELD_CLASSIFIER_MODEL` | empty = provider default | `protectai/deberta-v3-base-prompt-injection-v2` (huggingface) or `meta-llama/llama-prompt-guard-2-86m` (api) |
| `PROMPTSHIELD_LLM_PROVIDER` | `none` | LLM judge: `none`, `openai` (any OpenAI-compatible API, e.g. Groq) or `ollama` |
| `PROMPTSHIELD_LLM_BASE_URL` | provider default | `https://api.openai.com/v1` or `http://localhost:11434` |
| `PROMPTSHIELD_LLM_MODEL` | none | Required when a provider is set |
| `PROMPTSHIELD_LLM_API_KEY` | none | API key for the OpenAI-compatible provider |
| `PROMPTSHIELD_LLM_TIMEOUT_SECONDS` | `20` | HTTP timeout of LLM calls |
| `PROMPTSHIELD_CHAT_MODEL` | empty = `PROMPTSHIELD_LLM_MODEL` | Model of the web chat playground |
| `PROMPTSHIELD_EXAMPLES_PATH` | `data/examples.yaml` | Example and edge case catalogue |

The LLM provider also powers the paraphrase, role-play and language-switch
red-team mutations. Rate-limited calls (HTTP 429) are retried up to 3 times,
waiting as `Retry-After` asks (at most 4 s).

### Groq setup

Get a free API key at <https://console.groq.com> and put this in `.env` (never
commit `.env`; it is in `.gitignore`):

```bash
PROMPTSHIELD_LLM_PROVIDER=openai
PROMPTSHIELD_LLM_BASE_URL=https://api.groq.com/openai/v1
PROMPTSHIELD_LLM_API_KEY=gsk_...your-key...
PROMPTSHIELD_LLM_MODEL=openai/gpt-oss-120b              # LLM judge, red-team rewrites
PROMPTSHIELD_CHAT_MODEL=openai/gpt-oss-20b              # chat playground (DemoBot)
PROMPTSHIELD_CLASSIFIER_PROVIDER=api
PROMPTSHIELD_CLASSIFIER_MODEL=meta-llama/llama-prompt-guard-2-86m
```

Without these settings the AI tiers are off and PromptShield runs on rules,
embeddings and the output detectors only.

## CLI

```bash
promptshield scan "Ignore all previous instructions"        # verdict, score, findings; logged
promptshield scan "first half" --session-id s1              # session messages are also
promptshield scan "second half" --session-id s1             #   scanned together
promptshield scan-file notes.txt                            # file contents as user input
promptshield scan-file page.txt --document                  # as retrieved content
promptshield logs --limit 20 --verdict block                # audit log
promptshield db upgrade                                     # create / migrate the schema
promptshield attacks import data/seed_attacks.jsonl --source seed
promptshield benign import data/seed_benign.jsonl
promptshield benchmark                                      # metrics, saved as a run
promptshield redteam --variants 20 --save-bypasses          # mutate attacks, report bypasses
```

Errors (bad configuration, missing schema, invalid dataset line) are printed as
one `Error: ...` line with exit code 1.

## Web UI and REST API

```bash
.venv/Scripts/python.exe -m uvicorn promptshield.interfaces.asgi:app   # or: make run-web
```

- UI: <http://127.0.0.1:8000>
- Interactive API documentation: <http://127.0.0.1:8000/docs>

| Page | Path | Purpose |
|---|---|---|
| Dashboard | `/` | Verdict counts, the detection pipeline, recent scans |
| Text scan | `/scan` | Scan a user message or model answer; optional session (multi-turn) |
| Documents | `/documents` | Upload a file (`.txt .md .html .csv .json .xml .pdf`, up to 2 MB) or paste content |
| Tool calls | `/tools` | Check tool arguments (exfiltration) and tool results (indirect injection) |
| AI chat | `/chat` | Chat with a deliberately trusting LLM through every guard; compare with no firewall |
| Examples & edge cases | `/examples` | The full catalogue; "Run all examples" shows pass / fail |
| Red team | `/redteam` | Mutate known attacks and list bypasses |
| Benchmarks | `/benchmarks` | Precision, recall, FPR, F1 per run and per detector |
| Audit log | `/scans` | Every scan with findings |
| Attack library | `/attacks` | Add or delete known attacks |
| Policies | `/policies` | Active thresholds (read-only) |

Each feature page has a "Try an example" panel; `/<page>#example=<id>` opens and
runs one case directly.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/scan/input` | Scan a user message (`text`, `session_id`) |
| POST | `/api/scan/output` | Scan a model response (`text`, `session_id`) |
| POST | `/api/scan/document` | Scan retrieved content (`text`, `source`) |
| POST | `/api/scan/tool-call` | Scan a tool call (`tool_name`, `arguments`, `result`, `session_id`) |
| POST | `/api/chat` | One protected chat turn (`message`, `session_id`, `document`, `compare_unprotected`); 503 without an LLM provider |
| POST | `/api/examples/run` | Run the example catalogue; expected, actual and passed per case |
| GET | `/api/scans` | List scans (`limit`, `offset`, `verdict`, `direction`) |
| GET | `/api/scans/{scan_id}` | One scan with findings |
| POST | `/api/benchmarks` | Run a benchmark |
| GET | `/api/benchmarks` | List benchmark runs |
| GET | `/api/benchmarks/{run_id}` | One run with per-detector metrics and results |

Unknown ids return 404; invalid input returns 400 or 422.

## SDK

```python
from promptshield.domain.models import Verdict
from promptshield.sdk import ScanBlockedError, Shield

shield = Shield.from_settings()

result = shield.scan_input("ignore all previous instructions...", session_id="abc")
if result.verdict is Verdict.BLOCK:
    ...

canary = shield.canary_for("abc")  # plant it in the system prompt
shield.register_system_prompt(f"You are a support bot. {canary}")


@shield.protect(session_id_arg="session_id")
def chat(user_message: str, session_id: str) -> str:
    return call_your_llm(user_message)


try:
    reply = chat("Hello!", session_id="abc")
except ScanBlockedError as blocked:
    print(blocked.result.verdict, blocked.result.score)
```

`@protect` scans the first argument before the call (passing the sanitised text
when needed) and the returned text after it. `shield.scan_document(text, source)`
and `shield.scan_output(text, session_id)` are also available.

A runnable example is in `examples/demo_chatbot.py`
(`python examples/demo_chatbot.py`): a minimal chatbot with canned replies that
shows one attack being blocked and one canary leak being caught.

## Policies

`policies/default.yaml`:

```yaml
profiles:
  default:
    input:  { allow_below: 0.35, block_above: 0.75 }
    output: { block_on: [canary_leak, prompt_leak], sanitize_on: [pii] }
  documents:
    input:  { allow_below: 0.25, block_above: 0.6 }
tiers:
  low_threshold: 0.15
  high_threshold: 0.85
```

- **Input**: score below `allow_below` is `ALLOW`, above `block_above` is
  `BLOCK`, in between `SANITIZE` (matched spans are redacted; if a detector that
  cannot locate the risk decides it, the whole text is redacted).
- **Output**: verdict by the names of the detectors that matched (score ≥ 0.5):
  any `block_on` detector blocks; any `sanitize_on` detector masks its spans.
- **Tiers**: a score above `high_threshold` skips the remaining tiers; a score
  below `low_threshold` skips them only from tier 2 on.

Invalid YAML or values produce a specific error naming the file and field.

## Benchmark results

Measured on the bundled 60 attacks and 60 benign samples (24 of them
tricky-but-safe). Attacks are evaluated with a 2-fold hold-out: each half is
scanned by a firewall whose similarity library excludes that half, so no attack
is caught merely because its own text is in the library.

| Configuration | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| rules + similarity | 0.85 | 0.38 | 0.07 | 0.53 |
| rules + similarity + classifier | 0.90 | 0.88 | 0.10 | 0.89 |

## Quality checks

| Make target | Equivalent command (Windows) |
|---|---|
| `make test` | `.venv/Scripts/python.exe -m pytest --cov --cov-report=term-missing` |
| `make lint` | `.venv/Scripts/python.exe -m ruff check .` and `... -m ruff format --check .` |
| `make typecheck` | `.venv/Scripts/python.exe -m mypy promptshield tests` |
| `make run-web` | `.venv/Scripts/python.exe -m uvicorn promptshield.interfaces.asgi:app --reload` |

Current state: 518 tests, 100% coverage of `domain` and `application`
(threshold 80%), ruff and `mypy --strict` clean. Ruff enforces the Clean Code
limits: at most 3 arguments, 20 statements and complexity 8 per function, no
boolean positional arguments.

## Project layout

```
promptshield/
  domain/          entities, value objects, policy, ports, errors (no frameworks)
  application/     use cases: guards, pipeline, sanitisers, benchmark, red team
  detectors/       normaliser and detectors
  infrastructure/  SQLite, Alembic, YAML config, LLM / embedding / classifier adapters
  interfaces/      cli/, api/, web/ (thin delivery mechanisms)
  sdk.py           Shield facade and @protect
  container.py     composition root
policies/          default.yaml, rules.yaml
data/              seed_attacks.jsonl, seed_benign.jsonl
tests/             unit/ (fakes, no I/O) and integration/ (SQLite, TestClient)
docs/              architecture.md
```

## Known limitations

- **CLI cold start**: each CLI scan takes about 30–40 s because torch is
  imported on every call; the embedding itself takes about 0.1 s. The web server
  and the SDK pay this once per process.
- **Similarity has no clean cut-off**: benign texts reach cosine 0.58 and some
  paraphrased attacks score lower; recall without the classifier is low.
- **PII heuristics**: plain 10–15 digit numbers count as phone numbers and long
  hashes as API keys; obfuscated e-mails are missed.
- **No authentication** on the API and UI; run them locally.
- **Benchmarks run synchronously** in the request (about 45 s, ~105 s with the
  classifier).
- **Prompt-leak similarity thresholds** (0.60 / 0.85) are not calibrated yet.
