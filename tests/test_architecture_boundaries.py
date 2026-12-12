"""Architecture boundary tests: scanner/schemas must stay LLM-free."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"

FORBIDDEN_LLM_PACKAGES = frozenset(
    {
        "openai",
        "anthropic",
        "litellm",
        "langchain",
        "langchain_core",
        "langchain_community",
        "groq",
        "google.generativeai",
        "cohere",
        "together",
        "ollama",
    }
)

PROTECTED_PACKAGES = ("scanner", "schemas", "corpus", "deployed")


def _iter_python_files(package_dir: Path) -> list[Path]:
    return sorted(path for path in package_dir.rglob("*.py") if path.is_file())


def _imported_root_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", maxsplit=1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", maxsplit=1)[0])
    return roots


@pytest.mark.parametrize("package_name", PROTECTED_PACKAGES)
def test_protected_packages_do_not_import_llm_sdks(package_name: str) -> None:
    package_dir = SRC_ROOT / package_name
    assert package_dir.is_dir(), f"missing package directory: {package_dir}"

    violations: list[str] = []
    for path in _iter_python_files(package_dir):
        offenders = sorted(_imported_root_modules(path) & FORBIDDEN_LLM_PACKAGES)
        for package in offenders:
            violations.append(f"{path.relative_to(REPO_ROOT)} imports {package}")

    if violations:
        details = "\n".join(violations)
        raise AssertionError("LLM SDK imports are forbidden in deterministic packages:\n" + details)


def test_llm_package_exists_as_integration_boundary() -> None:
    """LLM code may exist only under src/llm/ (may be empty until Issue #9)."""
    llm_dir = SRC_ROOT / "llm"
    assert llm_dir.is_dir()
    assert (llm_dir / "__init__.py").is_file()
