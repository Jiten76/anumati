#!/usr/bin/env python3
"""Seal the frozen instruments: hash every file under frozen/ into frozen/instruments.lock.

"Freeze instruments before runs" (SPEC G9, borrowed from Pramana's tools/freeze.py):
the expected outcomes and policy constants are hashed and committed before any
checker code exists, so neither can be edited later to make a run agree. The
owner then signs a freeze tag on the commit that holds the lock.

Deterministic: sorted paths, SHA-256, a fixed epoch. Standard library only.

Usage:
    python3 tools/freeze.py              # write the lock at the default epoch
    python3 tools/freeze.py --check      # exit 1 if the lock does not match the files
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FROZEN = ROOT / "frozen"
LOCK = FROZEN / "instruments.lock"
EPOCH = "2026-12-20 revision 4"


def _files() -> list[Path]:
    return sorted(p for p in FROZEN.rglob("*") if p.is_file() and p != LOCK)


def render() -> str:
    lines = [f"# anumati frozen instruments, epoch {EPOCH}", "# sha256  path"]
    for p in _files():
        lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT).as_posix()}")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    want = render()
    if argv[1:] == ["--check"]:
        have = LOCK.read_text() if LOCK.exists() else ""
        if have != want:
            print("frozen/instruments.lock does not match the files under frozen/", file=sys.stderr)
            return 1
        print(f"lock matches {len(_files())} frozen file(s)")
        return 0
    if argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    LOCK.write_text(want)
    print(f"wrote {LOCK.relative_to(ROOT)} over {len(_files())} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
