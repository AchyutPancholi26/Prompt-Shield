"""Public SDK: the ``Shield`` facade and the ``@shield.protect`` decorator.

Example::

    shield = Shield.from_settings()
    result = shield.scan_input("ignore all previous instructions...", session_id="abc")
    if result.verdict is Verdict.BLOCK:
        ...

    @shield.protect(session_id_arg="session_id")
    def chat(user_message: str, session_id: str) -> str:
        ...
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any, ParamSpec

from promptshield.container import Container
from promptshield.domain.errors import ConfigurationError, PromptShieldError
from promptshield.domain.models import ScanResult
from promptshield.infrastructure.config.settings import Settings

P = ParamSpec("P")


class ScanBlockedError(PromptShieldError):
    """Raised by ``@protect`` when the input or the response is blocked; carries the scan."""

    def __init__(self, result: ScanResult) -> None:
        super().__init__(
            f"{result.request.direction.value.capitalize()} blocked by PromptShield "
            f"(score {result.score.value:.2f})"
        )
        self.result = result


class Shield:
    """One object to protect an LLM app: scan input, documents and output.

    Every scan is logged in the database configured in ``Settings``.
    """

    def __init__(self, container: Container) -> None:
        self._container = container

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> Shield:
        """Build a shield from ``Settings`` (environment variables and ``.env`` by default)."""
        return cls(Container(settings or Settings()))

    def scan_input(self, text: str, session_id: str | None = None) -> ScanResult:
        """Scan a user message before it reaches the model."""
        return self._container.input_guard.scan(text, session_id)

    def scan_document(self, text: str, source: str | None = None) -> ScanResult:
        """Scan retrieved content (e.g. a RAG chunk) with the stricter document profile."""
        return self._container.input_guard.scan_document(text, source)

    def scan_output(self, text: str, session_id: str | None = None) -> ScanResult:
        """Scan a model response before it reaches the user."""
        return self._container.output_guard.scan(text, session_id)

    def canary_for(self, session_id: str) -> str:
        """The session's canary token; plant it in the system prompt to detect leaks."""
        return self._container.canary_service.canary_for(session_id).value

    def register_system_prompt(self, prompt: str) -> None:
        """Register the app's system prompt so responses repeating it are caught."""
        self._container.system_prompt.register(prompt)

    def protect(
        self, session_id_arg: str = "session_id"
    ) -> Callable[[Callable[P, str]], Callable[P, str]]:
        """Decorate a chat function whose first argument is the user message.

        The message is scanned (and replaced by its sanitised form when needed)
        before the call, the returned text is scanned after it. A blocked input
        or response raises ``ScanBlockedError``.
        """

        def decorate(function: Callable[P, str]) -> Callable[P, str]:
            signature = _checked_signature(function, session_id_arg)

            @functools.wraps(function)
            def protected(*args: P.args, **kwargs: P.kwargs) -> str:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                return self._call_protected(function, bound, session_id_arg)

            return protected

        return decorate

    def _call_protected(
        self, function: Callable[..., str], bound: inspect.BoundArguments, session_id_arg: str
    ) -> str:
        message_arg = next(iter(bound.arguments))
        session_id = bound.arguments[session_id_arg]
        bound.arguments[message_arg] = _usable_text(
            self.scan_input(bound.arguments[message_arg], session_id)
        )
        response = function(*bound.args, **bound.kwargs)
        return _usable_text(self.scan_output(response, session_id))


def _checked_signature(function: Callable[..., Any], session_id_arg: str) -> inspect.Signature:
    signature = inspect.signature(function)
    if session_id_arg not in signature.parameters:
        raise ConfigurationError(
            f"@protect: {function.__name__}() has no parameter named '{session_id_arg}'"
        )
    if next(iter(signature.parameters)) == session_id_arg:
        raise ConfigurationError(
            f"@protect: the first parameter of {function.__name__}() must be the user message"
        )
    return signature


def _usable_text(result: ScanResult) -> str:
    if result.is_blocked:
        raise ScanBlockedError(result)
    return result.sanitized_text if result.sanitized_text is not None else result.request.text
