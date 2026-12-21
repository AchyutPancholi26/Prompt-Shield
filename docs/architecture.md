# PromptShield architecture

## Layers

PromptShield uses a layered (hexagonal) architecture. Dependencies point inward
only.

| Layer | Contents | May import |
|---|---|---|
| `domain/` | Entities and value objects (`ScanRequest`, `ScanResult`, `RiskScore`, `Span`, `TrackedText`), `Detector` base class, policy (`PolicyEngine`, thresholds, output rules), ports (repository and provider interfaces), error hierarchy, benchmark metrics, example cases (`domain/examples.py`: `ExampleCase`, `ExampleKind`, `ToolParts`) | standard library only |
| `application/` | Use cases: `InputGuard`, `OutputGuard`, `Guard`, `ScanPipeline`, `ScoreAggregator`, enforcers, sanitisers, `ConversationAnalyzer`, `CanaryService`, `AttackLibrary`, `Benchmark`, `RedTeam`, mutation strategies, `ToolCallGuard` (tool arguments through the output guard, results through the document guard), `ProtectedChat` (input, document, LLM with canary, output), `ExampleCatalog` and `ExampleRunner` | domain |
| `detectors/` | `Normalizer` and its steps, `RuleDetector`, `SimilarityDetector`, `ClassifierDetector`, `LLMJudgeDetector`, `CanaryLeakDetector`, `PromptLeakDetector`, `PIIDetector` | domain (numpy allowed for vector maths) |
| `infrastructure/` | SQLAlchemy tables, repositories, Alembic migrations, YAML loaders, settings, JSONL reader, LLM / embedding / classifier adapters (`HuggingFaceInjectionClassifier`, `PromptGuardApiClassifier` for Prompt Guard over an OpenAI-compatible API), `DocumentTextExtractor` (uploads, pypdf), `YamlExampleLoader` | domain, third-party libraries |
| `interfaces/` | `cli/` (Typer), `api/` (FastAPI + Pydantic schemas), `web/` (Jinja2 + HTMX; dashboard, scan, documents, tool calls, chat, examples, red team, benchmarks, audit log, attacks, policies) | everything through the container |
| `sdk.py` | `Shield` facade and `@protect` | container |
| `container.py` | Composition root: builds the object graph from `Settings` | everything |

`tests/unit/domain/test_layering.py` parses every module and fails if the
domain imports an outer layer or a framework, if the application imports
anything but the domain, or if detectors import application, infrastructure,
interfaces or ML/HTTP libraries.

## One input scan

```mermaid
flowchart TD
    A[User text] --> B[ScanRequest]
    B --> C["Normalizer<br/>NFKC, invisible chars, Base64/hex,<br/>homoglyphs, leetspeak, whitespace<br/>(every character keeps its origin span)"]
    C --> T1["Tier 1: RuleDetector<br/>(regex rules, noisy-OR)"]
    T1 --> D1{"score > high_threshold?"}
    D1 -- yes --> AGG
    D1 -- no --> T2["Tier 2: SimilarityDetector,<br/>ClassifierDetector (optional)"]
    T2 --> D2{"score < low or > high?"}
    D2 -- yes --> AGG
    D2 -- "no (uncertain band)" --> T3["Tier 3: LLMJudgeDetector (optional)"]
    T3 --> AGG["ScoreAggregator<br/>(maximum of detector scores)"]
    AGG --> MT["ConversationAnalyzer<br/>(session window, multi_turn finding)"]
    MT --> E["InputPolicyEnforcer<br/>ALLOW / SANITIZE / BLOCK"]
    E -- SANITIZE --> S["Sanitizer<br/>redact spans (whole text if a<br/>spanless detector decided)"]
    E --> R[(ScanRepository<br/>audit log)]
    S --> R
    R --> OUT[ScanResult with scan_id]
```

A detector that raises `DetectorError` is recorded as a failure and the scan
continues with the others.

Documents (`scan_document`) use the same pipeline without the session window,
the `documents` profile and a `DocumentSanitizer` that redacts and wraps the
text in delimiters.

### Output scans and `@protect`

1. `OutputGuard` runs `CanaryLeakDetector`, `PIIDetector` and
   `PromptLeakDetector` on the response exactly as written (`IdentityNormalizer`).
2. Every detector runs: output verdicts depend on which detectors matched, so
   there is no early stop.
3. `OutputPolicyEnforcer` blocks if a `block_on` detector matched (score ≥ 0.5),
   otherwise masks the spans of `sanitize_on` detectors (`MaskingSanitizer`).

`@shield.protect` scans the first argument with the input guard (raises
`ScanBlockedError` on BLOCK, passes the sanitised text on SANITIZE), calls the
function, then scans its return value with the output guard.

## Design patterns

| Pattern | Where | Why |
|---|---|---|
| Strategy | `Detector` implementations; `MutationStrategy` (encoding, paraphrase, role-play, language switch); `Sanitizer` (redaction, document wrapping, masking); `Enforcer` (input thresholds, output rules) | Each varies independently; new behaviour is a new class, not an `if` in existing code |
| Pipeline / chain | `ScanPipeline` with `DetectorTiers` | Cheap detectors first, expensive ones only when the score is still uncertain |
| Template method | `EncodedSegmentStep` with `Base64DecodingStep` and `HexDecodingStep` | Both find, decode, check readability and append segments; only the pattern and decoder differ |
| Adapter | `OpenAICompatibleProvider`, `OllamaProvider`, `SentenceTransformerEmbeddings`, `HuggingFaceInjectionClassifier`, `PromptGuardApiClassifier`, SQL repositories | Third-party APIs stay behind our own ports; their errors become ours |
| Repository | `ScanRepository`, `MessageRepository`, `AttackSampleRepository`, `BenignSampleRepository`, `BenchmarkRepository`, `CanaryRepository` | No SQL or ORM object leaves `infrastructure/db`; rows are mapped to domain models |
| Facade | `Shield` | One small object for applications instead of the whole graph |
| Factory / composition root | `Container` | All construction in one place; use cases receive their collaborators |

## Key design decisions

- **Origin-tracked normalisation.** `TrackedText` keeps, for every normalised
  character, the span of the original text it came from. Detectors match the
  normalised text, but reported spans always index the original, so the UI can
  highlight and the sanitiser can redact what the user actually sent. Decoded
  Base64/hex characters map to the whole encoded segment.
- **Hybrid tier rule.** A score above `high_threshold` stops after any tier. A
  score below `low_threshold` stops only from tier 2 on: rules cannot vouch for
  safety, because paraphrased attacks match no rule.
- **Fail-safe detectors.** Detectors raise `DetectorError`; the pipeline records
  it as a `DetectorFailure` and continues. Adapters turn every third-party error
  into `ProviderUnavailableError`, which detectors convert to `DetectorError`.
- **Output verdicts by detector name.** A leaked canary is proof, not a score;
  the policy lists which detectors block and which sanitise.
- **Output scanned verbatim.** Leetspeak mapping would corrupt the e-mail
  addresses, keys and canary tokens the output detectors look for.
- **Multi-turn escalation only when the current message completes an attack.**
  The joined window counts only if it is riskier than the message alone *and*
  than the earlier messages alone, so an old attack does not taint harmless
  follow-ups.
- **Whole-text redaction.** If a detector that cannot locate the risk
  (similarity, classifier, judge) decides `SANITIZE`, the whole text is
  redacted; passing it unchanged would make `SANITIZE` a silent `ALLOW`.
- **2-fold hold-out benchmark.** Library attacks would match themselves at 1.0;
  each half of the attacks is scanned with the other half as the library.
- **ML as an optional extra, loaded lazily.** Core install, CLI log commands and
  tests work without torch; models load on first use.
- **SQLite with `NullPool`.** Each session opens and closes its connection, so no
  connection is left for the garbage collector; enough for SQLite and a CLI.
- **Similarity library reloaded per scan.** Attacks added through the UI count
  immediately in a long-running server.

## Adding a detector

Write one class and register it in `Container._detectors`. The pipeline does
not change.

```python
class ShoutingDetector(Detector):
    @property
    def name(self) -> str:
        return "shouting"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        letters = [c for c in content.normalized if c.isalpha()]
        ratio = sum(c.isupper() for c in letters) / len(letters) if letters else 0.0
        return DetectorFinding(self.name, RiskScore(ratio * 0.3), f"{ratio:.0%} upper case")
```

```python
detectors: list[Detector] = [
    RuleDetector(...),
    SimilarityDetector(...),
    ShoutingDetector(),
]
```

## Error hierarchy

```
PromptShieldError
├── InvalidValueError          a value object broke its invariant
├── ConfigurationError
│   ├── PolicyConfigError
│   │   └── UnknownPolicyProfileError
│   ├── RuleConfigError
│   └── ExampleConfigError     invalid example catalogue
├── DetectorError              one detector failed; the scan continues
├── ProviderUnavailableError   LLM, embedding model or classifier unavailable
├── StorageError               database error (hints at `db upgrade`)
├── DatasetFormatError         invalid JSONL line (with line number)
└── NotFoundError              unknown scan, benchmark run or attack sample
```

The CLI prints any `PromptShieldError` as one line; the API maps `NotFoundError`
to 404 and the others to 400; `@protect` raises `ScanBlockedError` (a
`PromptShieldError`) carrying the scan result.

## Testing strategy

- **Unit tests** (`tests/unit/`) mirror the package. They use fakes from
  `tests/fakes.py` (stub detectors, in-memory repositories, `FakeLLMProvider`,
  `FakeEmbeddingProvider`) and touch no network, model or database.
- **Integration tests** (`tests/integration/`) run against a temporary SQLite
  file created by the real Alembic migrations, including a test that the
  migrations match the table mappings. The CLI is tested with Typer's
  `CliRunner`, the API and UI with FastAPI's `TestClient`. Embedding models are
  forced offline, so the similarity detector exercises its fail-safe path.
- **Static checks**: ruff (including Clean Code limits on arguments, statements,
  complexity and boolean arguments) and `mypy --strict`. Coverage of `domain`
  and `application` must stay at or above 80%.
