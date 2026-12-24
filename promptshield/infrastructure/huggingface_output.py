"""Keeps Hugging Face progress bars and hub warnings out of PromptShield's own output."""

from __future__ import annotations


def silence_hugging_face() -> None:
    """Call after the optional ML libraries imported successfully, before loading a model."""
    import huggingface_hub  # noqa: PLC0415 - optional extra
    from huggingface_hub.utils import (  # type: ignore[attr-defined]  # noqa: PLC0415
        disable_progress_bars,  # exported at runtime, but not declared in __all__
    )
    from transformers.utils import logging as transformers_logging  # noqa: PLC0415

    disable_progress_bars()

    huggingface_hub.logging.set_verbosity_error()
    transformers_logging.set_verbosity_error()
    transformers_logging.disable_progress_bar()
