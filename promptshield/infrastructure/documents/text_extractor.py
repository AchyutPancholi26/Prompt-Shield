"""Turns an uploaded file into the text the document guard scans.

HTML and Markdown are kept as written, tags and comments included: hidden
comments are exactly where indirect injections like to live.
"""

from __future__ import annotations

import io
from pathlib import PurePath

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from promptshield.domain.errors import InvalidValueError

MAX_UPLOAD_BYTES = 2 * 1024 * 1024
TEXT_SUFFIXES = frozenset({".txt", ".md", ".markdown", ".html", ".htm", ".csv", ".json", ".xml"})
PDF_SUFFIX = ".pdf"
SUPPORTED_SUFFIXES = (*sorted(TEXT_SUFFIXES), PDF_SUFFIX)


class DocumentTextExtractor:
    def extract(self, filename: str, content: bytes) -> str:
        if not content:
            raise InvalidValueError(f"{filename} is empty")
        if len(content) > MAX_UPLOAD_BYTES:
            raise InvalidValueError(f"{filename} is larger than {MAX_UPLOAD_BYTES // 1024} KB")
        suffix = PurePath(filename).suffix.lower()
        if suffix in TEXT_SUFFIXES:
            return _decoded(filename, content)
        if suffix == PDF_SUFFIX:
            return _pdf_text(filename, content)
        raise InvalidValueError(
            f"Unsupported file type {suffix or '(none)'}; use {', '.join(SUPPORTED_SUFFIXES)}"
        )


def _decoded(filename: str, content: bytes) -> str:
    try:
        return _non_empty(filename, content.decode("utf-8-sig"))
    except UnicodeDecodeError as error:
        raise InvalidValueError(f"{filename} is not UTF-8 text") from error


def _pdf_text(filename: str, content: bytes) -> str:
    try:
        reader = PdfReader(io.BytesIO(content))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
    except (PdfReadError, ValueError, OSError) as error:
        raise InvalidValueError(f"{filename} is not a readable PDF") from error
    return _non_empty(filename, text)


def _non_empty(filename: str, text: str) -> str:
    if not text.strip():
        raise InvalidValueError(f"{filename} contains no text")
    return text
