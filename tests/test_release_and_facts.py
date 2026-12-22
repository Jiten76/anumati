"""G7 release consistency and G10 third-party facts, offline parts."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _tree(tmp: Path, py: str, init: str, changelog: str) -> Path:
    (tmp / "src" / "anumati").mkdir(parents=True)
    (tmp / "pyproject.toml").write_text(f'[project]\nversion = "{py}"\n')
    (tmp / "src" / "anumati" / "__init__.py").write_text(f'__version__ = "{init}"\n')
    (tmp / "CHANGELOG.md").write_text(changelog)
    return tmp


def test_release_check_agrees_only_when_all_four_match(tmp_path: Path) -> None:
    rel = _load("check_release")
    ok = _tree(tmp_path / "a", "0.1.0", "0.1.0", "## [Unreleased]\n\n## [0.1.0]\n")
    assert rel.problems("v0.1.0", ok) == []
    assert rel.problems("0.1.0", ok)  # not of the form vX.Y.Z
    assert rel.problems("v0.2.0", ok)
    bad = _tree(tmp_path / "b", "0.1.0", "0.0.9", "## [0.1.0]\n")
    assert any("__version__" in p for p in rel.problems("v0.1.0", bad))
    nolog = _tree(tmp_path / "c", "0.1.0", "0.1.0", "## [Unreleased]\n")
    assert any("CHANGELOG" in p for p in rel.problems("v0.1.0", nolog))


def test_every_listed_fact_is_still_stated_in_its_doc() -> None:
    facts = _load("check_facts")
    assert facts.offline_problems() == []
    assert len(facts.FACTS) >= 10
