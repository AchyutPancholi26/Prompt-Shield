"""Guards the hexagonal rule: the domain layer depends on nothing outside itself."""

import ast
from pathlib import Path

import pytest

import promptshield.domain

DOMAIN_DIR = Path(promptshield.domain.__file__).parent
FORBIDDEN_PREFIXES = (
    "promptshield.application",
    "promptshield.infrastructure",
    "promptshield.interfaces",
    "promptshield.detectors",
    "pydantic",
    "sqlalchemy",
    "yaml",
    "fastapi",
    "httpx",
)


def _imported_modules(source_file: Path) -> set[str]:
    tree = ast.parse(source_file.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


@pytest.mark.parametrize("source_file", sorted(DOMAIN_DIR.glob("*.py")), ids=lambda path: path.name)
def test_domain_module_imports_nothing_from_outer_layers(source_file: Path) -> None:
    offending = {
        module for module in _imported_modules(source_file) if module.startswith(FORBIDDEN_PREFIXES)
    }

    assert not offending, f"{source_file.name} imports {sorted(offending)}"
