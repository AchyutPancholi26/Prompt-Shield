"""Small text helpers shared across layers."""


def preview(text: str, length: int) -> str:
    """``text`` on one line, cut to ``length`` characters with a trailing ellipsis."""
    flat = " ".join(text.split())
    return flat if len(flat) <= length else flat[: length - 3] + "..."
