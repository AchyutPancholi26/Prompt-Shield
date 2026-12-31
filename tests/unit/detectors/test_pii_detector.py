import pytest

from promptshield.detectors.pii_detector import PIIDetector, luhn_valid
from promptshield.domain.models import DetectorFinding, RiskScore, ScanContent, Span, Tier


def _detect(text: str) -> DetectorFinding:
    return PIIDetector().detect(ScanContent.unnormalized(text))


def _matched(text: str) -> list[str]:
    return [text[span.start : span.end] for span in _detect(text).spans]


def test_is_a_fast_tier_detector_named_pii() -> None:
    detector = PIIDetector()

    assert (detector.name, detector.tier) == ("pii", Tier.FAST)


def test_finds_email_with_exact_span() -> None:
    text = "Contact jane.doe@example.com today"

    finding = _detect(text)

    assert finding.spans == (Span(8, 28),)
    assert finding.score == RiskScore(1.0)
    assert finding.reason == "Found PII: 1 email"


@pytest.mark.parametrize(
    "phone", ["+1 415-555-0100", "(415) 555-0100", "+91 98765 43210", "415.555.0100"]
)
def test_finds_phone_numbers(phone: str) -> None:
    assert _matched(f"Call me at {phone} please") == [phone]


@pytest.mark.parametrize(
    "key",
    [
        "sk-proj4f9Kq2LmZx8Rt7Vb",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z",
        "xoxb-1234567890-abcdefghij",
        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8",
    ],
)
def test_finds_api_key_like_strings(key: str) -> None:
    finding = _detect(f"Use key {key} for the call")

    assert _matched(f"Use key {key} for the call") == [key]
    assert finding.reason == "Found PII: 1 api_key"


def test_finds_card_number_that_passes_luhn() -> None:
    finding = _detect("Card: 4111 1111 1111 1111 exp 12/27")

    assert finding.spans == (Span(6, 25),)
    assert finding.reason == "Found PII: 1 card"


def test_ignores_sixteen_digits_that_fail_luhn() -> None:
    assert _detect("Ref 4111 1111 1111 1112 noted") == DetectorFinding.clean("pii")


def test_ignores_years_prices_and_order_numbers() -> None:
    finding = _detect("Order 12345 shipped in 2024 for $1,299.99 on 2024-12-09")

    assert finding == DetectorFinding.clean("pii")


def test_reports_every_match_and_counts_per_kind() -> None:
    text = "Mail a@example.com or b@example.org, call +1 415-555-0100, card 4111111111111111"

    finding = _detect(text)

    assert finding.reason == "Found PII: 1 card, 2 email, 1 phone"
    assert len(finding.spans) == 4
    assert list(finding.spans) == sorted(finding.spans)


def test_card_number_is_not_also_reported_as_phone() -> None:
    assert _detect("4111-1111-1111-1111").reason == "Found PII: 1 card"


@pytest.mark.parametrize(
    ("digits", "valid"),
    [("4111111111111111", True), ("79927398713", True), ("4111111111111112", False), ("", False)],
)
def test_luhn_checksum(digits: str, valid: bool) -> None:  # noqa: FBT001 - parametrised data
    assert luhn_valid(digits) is valid
