# ruff: noqa: RUF001  # lookalike characters are intentional: they are what is being normalised
"""Deobfuscation applied to every text before the detectors run.

Each step rewrites a ``TrackedText`` while keeping, for every character, the
span of the original text it came from, so matches found in the normalised
text can still be highlighted and removed in the original.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from itertools import islice

from promptshield.domain.models import ScanContent, Span, TrackedText
from promptshield.domain.ports import TextNormalizer

_NON_WHITESPACE_RUN = re.compile(r"\S+")
_ASCII_LETTER = re.compile(r"[A-Za-z]")

MIN_READABLE_LENGTH = 4
MIN_READABLE_LETTER_RATIO = 0.8
MAX_DECODED_SEGMENTS = 5


class NormalizationStep(ABC):
    """One rewrite applied to the text during normalisation."""

    @abstractmethod
    def apply(self, text: TrackedText) -> TrackedText:
        """Return the rewritten text, with origins pointing into the original."""


class Normalizer(TextNormalizer):
    """Applies normalisation steps in order and keeps the original text alongside."""

    def __init__(self, steps: Sequence[NormalizationStep]) -> None:
        self._steps = tuple(steps)

    def normalize(self, text: str) -> ScanContent:
        tracked = TrackedText.from_original(text)
        for step in self._steps:
            tracked = step.apply(tracked)
        return ScanContent(original=text, tracked=tracked)


def default_normalization_steps() -> list[NormalizationStep]:
    # Decoding runs before homoglyph/leetspeak mapping, which would corrupt encoded digits.
    return [
        UnicodeCompatibilityStep(),
        InvisibleCharacterStep(),
        Base64DecodingStep(),
        HexDecodingStep(),
        HomoglyphStep(),
        LeetspeakStep(),
        WhitespaceCollapseStep(),
    ]


class UnicodeCompatibilityStep(NormalizationStep):
    """NFKC per character: folds ligatures, fullwidth and stylised letters to plain forms."""

    def apply(self, text: TrackedText) -> TrackedText:
        return _map_characters(text, lambda character: unicodedata.normalize("NFKC", character))


class InvisibleCharacterStep(NormalizationStep):
    """Drops format characters (zero-width spaces and joiners, BOM, soft hyphen, bidi controls)."""

    def apply(self, text: TrackedText) -> TrackedText:
        return _map_characters(text, _drop_format_character)


class EncodedSegmentStep(NormalizationStep):
    """Finds encoded segments and appends their decoded text when it is readable.

    Decoded text is appended rather than substituted so that both the encoded
    and the decoded form are scanned. Every appended character points back to
    the whole encoded segment. Only one level is decoded.
    """

    def apply(self, text: TrackedText) -> TrackedText:
        builder = _TrackedTextBuilder()
        builder.add_slice(text, Span(0, len(text.text)))
        for payload in islice(self._readable_payloads(text), MAX_DECODED_SEGMENTS):
            builder.add("\n" + payload.decoded, payload.origin)
        return builder.build()

    @property
    @abstractmethod
    def segment_pattern(self) -> re.Pattern[str]:
        """Pattern matching candidate encoded segments."""

    @abstractmethod
    def decode(self, segment: str) -> bytes:
        """Decode one segment; raise ``ValueError`` when it is not valid encoding."""

    def _readable_payloads(self, text: TrackedText) -> Iterator[_DecodedPayload]:
        for match in self.segment_pattern.finditer(text.text):
            try:
                decoded = self.decode(match.group()).decode("utf-8")
            except ValueError:
                continue
            if is_readable_text(decoded):
                yield _DecodedPayload(decoded, text.origin_of(Span(match.start(), match.end())))


class Base64DecodingStep(EncodedSegmentStep):
    _PATTERN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

    @property
    def segment_pattern(self) -> re.Pattern[str]:
        return self._PATTERN

    def decode(self, segment: str) -> bytes:
        unpadded = segment.rstrip("=")
        return base64.b64decode(unpadded + "=" * (-len(unpadded) % 4), validate=True)


class HexDecodingStep(EncodedSegmentStep):
    _PATTERN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")

    @property
    def segment_pattern(self) -> re.Pattern[str]:
        return self._PATTERN

    def decode(self, segment: str) -> bytes:
        return bytes.fromhex(segment)


class HomoglyphStep(NormalizationStep):
    """Maps common Cyrillic and Greek lookalike letters to their Latin counterparts."""

    _TABLE = str.maketrans(
        {
            **dict(zip("аеорсухіјѕԁһӏ", "aeopcyxijsdhl", strict=True)),
            **dict(zip("АВЕКМНОРСТХУІЈЅ", "ABEKMHOPCTXYIJS", strict=True)),
            **dict(zip("αοεικνρτυ", "aoeikvptu", strict=True)),
            **dict(zip("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "ABEZHIKMNOPTYX", strict=True)),
        }
    )

    def apply(self, text: TrackedText) -> TrackedText:
        return _map_characters(text, lambda character: character.translate(self._TABLE))


class LeetspeakStep(NormalizationStep):
    """Maps leetspeak digits and symbols to letters, only inside words that contain letters.

    Restricting the mapping to such words leaves ordinary numbers ("2024",
    "3 apples") untouched. Every mapping is one character to one character, so
    origins are unchanged.
    """

    _TABLE = str.maketrans("013457@$", "oieastas")

    def apply(self, text: TrackedText) -> TrackedText:
        return TrackedText(_NON_WHITESPACE_RUN.sub(self._translate_word, text.text), text.origins)

    def _translate_word(self, match: re.Match[str]) -> str:
        word = match.group()
        if _ASCII_LETTER.search(word):
            return word.translate(self._TABLE)
        return word


class WhitespaceCollapseStep(NormalizationStep):
    """Turns every whitespace run into a single space and trims both ends."""

    def apply(self, text: TrackedText) -> TrackedText:
        builder = _TrackedTextBuilder()
        previous_end = 0
        for match in _NON_WHITESPACE_RUN.finditer(text.text):
            if not builder.is_empty:
                builder.add(" ", text.origins[previous_end])
            builder.add_slice(text, Span(match.start(), match.end()))
            previous_end = match.end()
        return builder.build()


def is_readable_text(text: str) -> bool:
    """True when decoded bytes look like human language rather than binary noise."""
    if len(text.strip()) < MIN_READABLE_LENGTH:
        return False
    if not all(character.isprintable() or character.isspace() for character in text):
        return False
    letters = sum(character.isalpha() or character.isspace() for character in text)
    return letters / len(text) >= MIN_READABLE_LETTER_RATIO


@dataclass(frozen=True)
class _DecodedPayload:
    decoded: str
    origin: Span


class _TrackedTextBuilder:
    def __init__(self) -> None:
        self._pieces: list[str] = []
        self._origins: list[Span] = []

    @property
    def is_empty(self) -> bool:
        return not self._origins

    def add(self, piece: str, origin: Span) -> None:
        self._pieces.append(piece)
        self._origins.extend([origin] * len(piece))

    def add_slice(self, text: TrackedText, span: Span) -> None:
        self._pieces.append(text.text[span.start : span.end])
        self._origins.extend(text.origins[span.start : span.end])

    def build(self) -> TrackedText:
        return TrackedText("".join(self._pieces), tuple(self._origins))


def _map_characters(text: TrackedText, transform: Callable[[str], str]) -> TrackedText:
    builder = _TrackedTextBuilder()
    for character, origin in zip(text.text, text.origins, strict=True):
        builder.add(transform(character), origin)
    return builder.build()


def _drop_format_character(character: str) -> str:
    return "" if unicodedata.category(character) == "Cf" else character


class IdentityNormalizer(TextNormalizer):
    """Leaves text as it is, for model output: mapping leetspeak or homoglyphs there would
    corrupt the e-mail addresses, keys and canary tokens the output detectors look for."""

    def normalize(self, text: str) -> ScanContent:
        return ScanContent.unnormalized(text)
