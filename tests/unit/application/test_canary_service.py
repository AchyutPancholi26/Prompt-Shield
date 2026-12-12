from promptshield.application.canary_service import CanaryService
from tests.unit.canary_fakes import InMemoryCanaryRepository


def test_returns_the_same_token_for_the_same_session() -> None:
    service = CanaryService(InMemoryCanaryRepository())

    assert service.canary_for("s1") == service.canary_for("s1")


def test_issues_different_tokens_to_different_sessions() -> None:
    service = CanaryService(InMemoryCanaryRepository())

    assert service.canary_for("s1") != service.canary_for("s2")


def test_stores_the_issued_token() -> None:
    repository = InMemoryCanaryRepository()

    token = CanaryService(repository).canary_for("s1")

    assert repository.token_for("s1") == token
