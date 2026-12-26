"""docs/reperform.md, held to what an outsider needs (a rerun by someone with only that page, 2026-12-24, found each of these)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "reperform.md").read_text()
BLOCKS = re.findall(r"```bash\n(.*?)```", PAGE, re.S)


def test_the_page_describes_every_step_of_make_verify() -> None:
    steps = re.search(r"^verify: (.+)$", (ROOT / "Makefile").read_text(), re.M)
    assert steps
    table = PAGE.split("## 2.")[1].split("## 3.")[0]
    assert re.findall(r"^\| `([\w-]+)` \|", table, re.M) == steps[1].split()  # and in the order they run


def test_ci_runs_every_step_of_make_verify_once() -> None:
    """CI runs the steps side by side, so a step left out of the list would never be run there."""
    verify = re.search(r"^verify: (.+)$", (ROOT / "Makefile").read_text(), re.M)
    assert verify
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    parts = " ".join(re.findall(r"^            steps: (.+)$", ci, re.M)).split()
    assert sorted([*parts, "numbers"]) == sorted(verify[1].split())
    assert re.findall(r"^        run: (make .+)$", ci, re.M) == ["make evidence numbers"]
    assert "          make ${{ matrix.steps }}\n" in ci and "    needs: verify-part\n" in ci


def test_commands_can_be_pasted_into_zsh() -> None:
    """An interactive zsh does not know comments: it passes them on as arguments."""
    assert BLOCKS and not [line for b in BLOCKS for line in b.splitlines() if "#" in line]


def test_a_broken_run_never_overwrites_a_good_report() -> None:
    """Section 5 compares the good reports, so a run weakened in section 4 writes its own."""
    broken = [line for b in BLOCKS for line in b.splitlines() if "--weaken" in line]
    assert len(broken) == 16
    for line in broken:
        assert "--report build/weak/" in line or "adapters." in line, line


def test_every_install_uses_the_tested_versions() -> None:
    """A fresh install once brought a newer library that broke `make verify`."""
    held = dict(re.findall(r"^([\w-]+)==(\S+)$", (ROOT / "constraints.txt").read_text(), re.M))
    assert {"cryptography", "pytest", "ruff", "mypy"} <= set(held)
    files = [ROOT / "README.md", ROOT / "Makefile", *(ROOT / "docs").glob("*.md"), *(ROOT / ".github" / "workflows").glob("*.yml")]
    installs = [(f.name, line) for f in files for line in f.read_text().splitlines() if re.search(r"pip install .*-e ", line)]
    assert len(installs) >= 7
    assert not [x for x in installs if "-c constraints.txt" not in x[1]]
