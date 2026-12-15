from promptshield.domain.text import preview


def test_keeps_short_text_on_one_line() -> None:
    assert preview("hello\n  world", 20) == "hello world"


def test_cuts_long_text_with_ellipsis_to_exact_length() -> None:
    cut = preview("abcdefghij", 8)

    assert cut == "abcde..."
    assert len(cut) == 8
