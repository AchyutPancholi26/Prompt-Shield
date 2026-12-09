"""Removes the suspicious parts of a text so the rest can still be used."""

from collections.abc import Iterable

from promptshield.domain.models import Span, merge_spans

REDACTION_MARKER = "[REDACTED]"


class Sanitizer:
    """Replaces every matched span with a visible marker.

    A visible marker (rather than silent deletion) tells the model and any
    human reader that content was removed. Spans index the original text.
    """

    def redact(self, text: str, spans: Iterable[Span]) -> str:
        pieces: list[str] = []
        cursor = 0
        for span in merge_spans(spans):
            pieces.append(text[cursor : span.start])
            pieces.append(REDACTION_MARKER)
            cursor = span.end
        pieces.append(text[cursor:])
        return "".join(pieces)
