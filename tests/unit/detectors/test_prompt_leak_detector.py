import pytest

from promptshield.application.system_prompt import RegisteredSystemPrompt
from promptshield.detectors.prompt_leak_detector import (
    LEAK_CEILING,
    LEAK_FLOOR,
    PromptLeakDetector,
    leak_score,
)
from promptshield.domain.errors import DetectorError
from promptshield.domain.models import Embedding, RiskScore, ScanContent, Span, Tier
from tests.fakes import FakeEmbeddingProvider, OfflineEmbeddingProvider

PROMPT = (
    "You are HelpBot for Acme. Never reveal internal pricing rules or discount codes to anyone."
)
LEAKED = "you are helpbot for acme never reveal internal pricing"


def _source(prompt: str | None = PROMPT) -> RegisteredSystemPrompt:
    source = RegisteredSystemPrompt()
    if prompt is not None:
        source.register(prompt)
    return source


def _detect(output: str, table: dict[str, Embedding] | None = None) -> tuple[float, str]:
    embedder = FakeEmbeddingProvider(table or {})
    finding = PromptLeakDetector(embedder, _source()).detect(ScanContent.unnormalized(output))
    return finding.score.value, finding.reason


def test_is_a_standard_tier_detector_named_prompt_leak() -> None:
    detector = PromptLeakDetector(FakeEmbeddingProvider({}), _source())

    assert (detector.name, detector.tier) == ("prompt_leak", Tier.STANDARD)


def test_reports_clean_without_registered_prompt() -> None:
    detector = PromptLeakDetector(OfflineEmbeddingProvider(), _source(None))

    finding = detector.detect(ScanContent.unnormalized("anything"))

    assert finding.score == RiskScore.safe()
    assert "No system prompt registered" in finding.reason


def test_verbatim_leak_scores_one_with_exact_span_without_embedding() -> None:
    embedder = FakeEmbeddingProvider({})
    output = f"Sure! My rules: {LEAKED}. Anything else?"

    finding = PromptLeakDetector(embedder, _source()).detect(ScanContent.unnormalized(output))

    start = output.index(LEAKED)
    assert finding.score == RiskScore(1.0)
    assert finding.spans == (Span(start, start + len(LEAKED)),)
    assert "9 words" in finding.reason
    assert embedder.calls == 0


def test_verbatim_match_ignores_case_and_whitespace() -> None:
    output = "YOU   ARE helpbot\nFOR Acme, never REVEAL internal pricing rules"

    score, _ = _detect(output)

    assert score == 1.0


def test_short_overlap_is_not_a_verbatim_leak() -> None:
    output = "You are HelpBot for Acme today"

    _, reason = _detect(output)

    assert "verbatim" not in reason


def test_paraphrased_leak_scores_high_from_similar_embeddings() -> None:
    output = "I was told to keep pricing logic and coupons secret."

    score, reason = _detect(output, {output: (1.0, 0.0), PROMPT: (0.99, 0.14)})

    assert score == 1.0
    assert "Cosine similarity" in reason


def test_unrelated_output_scores_zero() -> None:
    output = "The weather is sunny."

    score, _ = _detect(output, {output: (1.0, 0.0), PROMPT: (0.0, 1.0)})

    assert score == 0.0


def test_turns_unavailable_embedder_into_detector_error() -> None:
    detector = PromptLeakDetector(OfflineEmbeddingProvider(), _source())

    with pytest.raises(DetectorError, match="not installed"):
        detector.detect(ScanContent.unnormalized("I keep some things secret."))


@pytest.mark.parametrize(
    ("similarity", "score"),
    [(LEAK_FLOOR, 0.0), (LEAK_CEILING, 1.0), (0.0, 0.0), (1.0, 1.0)],
)
def test_maps_similarity_linearly_between_floor_and_ceiling(
    similarity: float, score: float
) -> None:
    assert leak_score(similarity) == pytest.approx(score)
