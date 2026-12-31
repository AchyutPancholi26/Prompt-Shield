import pytest

from promptshield.domain.errors import StorageError
from promptshield.domain.models import CanaryToken
from promptshield.infrastructure.db.canary_repository import SqlCanaryRepository
from promptshield.infrastructure.db.database import Database

TOKEN = CanaryToken("pscanary-0123456789abcdef")


def test_stored_token_reads_back_for_its_session(database: Database) -> None:
    repository = SqlCanaryRepository(database)

    repository.add("s1", TOKEN)

    assert repository.token_for("s1") == TOKEN


def test_session_without_token_has_none(database: Database) -> None:
    assert SqlCanaryRepository(database).token_for("unknown") is None


def test_known_returns_only_issued_tokens(database: Database) -> None:
    repository = SqlCanaryRepository(database)
    repository.add("s1", TOKEN)

    known = repository.known([TOKEN.value, "pscanary-aaaaaaaaaaaaaaaa"])

    assert known == {TOKEN.value}


def test_known_without_candidates_is_empty(database: Database) -> None:
    assert SqlCanaryRepository(database).known([]) == set()


def test_a_session_has_at_most_one_token(database: Database) -> None:
    repository = SqlCanaryRepository(database)
    repository.add("s1", TOKEN)

    with pytest.raises(StorageError):
        repository.add("s1", CanaryToken.generate())
