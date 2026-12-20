"""House rule: no em dash (U+2014) anywhere in the tree (SPEC G4)."""

from __future__ import annotations

import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_EM_DASH = chr(0x2014)  # spelled as a code point so this file passes its own gate


def _files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=_ROOT, capture_output=True, text=True, check=True,
    ).stdout
    return [_ROOT / line for line in out.splitlines() if line]


def test_no_em_dash_in_tree() -> None:
    hits = []
    for p in _files():
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        if _EM_DASH in text:
            hits.append(str(p.relative_to(_ROOT)))
    assert not hits, f"em dash found in: {hits}"
