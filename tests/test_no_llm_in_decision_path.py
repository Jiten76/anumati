"""No model client anywhere in the package (SPEC B2, G5): the decision is deterministic code."""

from __future__ import annotations

import ast
from pathlib import Path

_PKG = Path(__file__).resolve().parent.parent / "src" / "anumati"
_BANNED = {"anthropic", "openai", "google.generativeai", "google.genai", "langchain", "langgraph",
           "litellm", "mistralai", "cohere", "ollama", "transformers", "vertexai"}


def test_package_imports_no_model_client() -> None:
    offenders = []
    for path in _PKG.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for n in names:
                if any(n == b or n.startswith(b + ".") for b in _BANNED):
                    offenders.append(f"{path.name}: {n}")
    assert not offenders, offenders
