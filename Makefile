ifeq ($(OS),Windows_NT)
PYTHON := .venv/Scripts/python.exe
else
PYTHON := .venv/bin/python
endif

.PHONY: install test lint format typecheck run-cli run-web

install:
	python -m venv .venv
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .

typecheck:
	$(PYTHON) -m mypy promptshield tests

# Usage: make run-cli ARGS='scan "Ignore all previous instructions"'
run-cli:
	$(PYTHON) -m promptshield.interfaces.cli $(ARGS)

# Serves the REST API (/api, docs at /docs) and the web UI at http://127.0.0.1:8000
run-web:
	$(PYTHON) -m uvicorn promptshield.interfaces.asgi:app --reload
