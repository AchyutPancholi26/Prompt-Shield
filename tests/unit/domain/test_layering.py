"""Guards the hexagonal rule: dependencies point inward only."""

import ast
from pathlib import Path

import pytest

import promptshield

PACKAGE_DIR = Path(promptshield.__file__).parent
ML_LIBRARIES = ("numpy", "torch", "transformers", "sentence_transformers")
FRAMEWORKS = ("pydantic", "pydantic_settings", "sqlalchemy", "yaml", "fastapi", "httpx", "typer")
OUTER_LAYERS = (
    "promptshield.application",
    "promptshield.detectors",
    "promptshield.infrastructure",
    "promptshield.interfaces",
    "promptshield.container",
    "promptshield.sdk",
)

FORBIDDEN_IMPORTS_BY_LAYER = {
    "application": tuple(layer for layer in OUTER_LAYERS if layer != "promptshield.application")
    + FRAMEWORKS
    + ML_LIBRARIES,
    "domain": OUTER_LAYERS + FRAMEWORKS + ML_LIBRARIES,
    "detectors": (
        "promptshield.application",
        "promptshield.infrastructure",
        "promptshield.interfaces",
        "promptshield.container",
        "promptshield.sdk",
        *FRAMEWORKS,
        # numpy is allowed for vector maths; models are reached only through ports.
        "torch",
        "transformers",
        "sentence_transformers",
    ),
}


def _imported_modules(source_file: Path) -> set[str]:
    tree = ast.parse(source_file.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _layer_files() -> list[tuple[str, Path]]:
    return [
        (layer, source_file)
        for layer in FORBIDDEN_IMPORTS_BY_LAYER
        for source_file in sorted((PACKAGE_DIR / layer).rglob("*.py"))
    ]


@pytest.mark.parametrize(
    ("layer", "source_file"),
    _layer_files(),
    ids=lambda value: value.name if isinstance(value, Path) else value,
)
def test_layer_imports_nothing_from_outer_layers(layer: str, source_file: Path) -> None:
    forbidden = FORBIDDEN_IMPORTS_BY_LAYER[layer]
    offending = {
        module for module in _imported_modules(source_file) if module.startswith(forbidden)
    }

    assert not offending, f"{layer}/{source_file.name} imports {sorted(offending)}"
