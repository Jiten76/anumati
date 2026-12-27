"""Build the package the owner uploads to a rented machine (docs/cloud-benchmark.md).

Run: PYTHONPATH=src python3 tools/cloud_bench.py

Writes build/cloud-bench/anumati-bench.tgz from the committed tree, with only the
modules the benchmark loads, the two frozen files it reads, the pinned Python
packages and the run script. No history, tests, docs, keys or user names. It
sends nothing anywhere.
"""

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build" / "cloud-bench" / "anumati-bench.tgz"
FROZEN = ["frozen/policy.json", "frozen/scenarios.json"]
PACKAGES = ("cryptography", "cffi", "pycparser")


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout


def modules() -> list[str]:
    """Every file under src/ that a benchmark run loads."""
    import anumati.bench
    import anumati.evidence
    import anumati.verify  # noqa: F401

    src = str(ROOT / "src")
    files = [getattr(m, "__file__", None) for m in list(sys.modules.values())]
    return sorted(str(Path(f).relative_to(ROOT)) for f in files if f and f.startswith(src))


def main() -> int:
    from importlib.metadata import version

    wanted = modules() + FROZEN + ["LICENSE", "tools/cloud_bench.sh"]
    if git("status", "--porcelain", "--", *wanted).strip():
        print("STOP: commit the files that go into the package first")
        return 1
    commit = git("rev-parse", "--short", "HEAD").decode().strip()
    tree = {("run.sh" if n == "tools/cloud_bench.sh" else n): git("show", f"HEAD:{n}") for n in wanted}
    tree["COMMIT"] = f"{commit}\n".encode()
    # The versions installed here, so the rented machine runs what the laptop ran.
    tree["requirements.txt"] = "".join(f"{p}=={version(p)}\n" for p in PACKAGES).encode()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(OUT, "w:gz") as t:
        for name, data in sorted(tree.items()):
            info = tarfile.TarInfo(f"anumati-bench/{name}")
            info.size, info.mode = len(data), 0o644
            t.addfile(info, io.BytesIO(data))
    for name in sorted(tree):
        print(" ", name)
    print(f"{OUT.relative_to(ROOT)}: {len(tree)} files, {OUT.stat().st_size:,} bytes, commit {commit}")
    print("sha256", hashlib.sha256(OUT.read_bytes()).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
