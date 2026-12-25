"""Build the bundle for an independent review by Grok, ChatGPT and Gemini (owner request 2026-12-22).

Run from the repository root, on a clean committed tree:

    python3 -I tools/review_bundle.py --denylist .publish-denylist

Writes a new folder build/review/<UTC stamp>/ holding:

* ``anumati-review.tar.gz``: ``git archive HEAD``, committed files only, for a
  reviewer that can unpack and run code (ChatGPT and Gemini code execution);
* ``bundle.md``: one text file for a reviewer that can only read (and for pasting):
  the claims to check, then the README, SPEC, the receipt schema, and the source
  files behind the headline claims;
* ``MANIFEST.txt``: the commit, the SHA-256 of each file above, and the gate result.

Sending the bundle to a third-party model is sending it outside this laptop, so the
publish gate (denylist terms, secret patterns, home-directory paths, file names) must
pass on the exact archived tree first; on any finding nothing is written. The owner
does the upload; this script uploads nothing and opens no network connection.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import subprocess
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import publish_gate  # noqa: E402  (a sibling script, imported by path on purpose)

# The files behind the headline claims, in reading order. Everything else is in the tarball.
BUNDLE_FILES = [
    "README.md", "SPEC.md", "docs/review-kit.md", "schema/receipt-v1.json", "docs/receipt-encoding.md",
    "docs/handoff.md", "docs/decisions/0011-signing-period.md", "expectations/signing-periods.json", "docs/gateway-contract.md", "docs/durability.md", "docs/revocation.md", "docs/benchmarks.md",
    "src/anumati/ids.py", "src/anumati/canonical.py", "src/anumati/receipt.py", "src/anumati/check.py",
    "src/anumati/scope.py", "src/anumati/grants.py", "src/anumati/merkle.py", "src/anumati/evidence.py",
    "src/anumati/verify.py", "src/anumati/periods.py", "docs/witness.md", "docs/decisions/0012-witness.md", "expectations/witness.json", "src/anumati/log.py", "src/anumati/witness.py", "src/anumati/decisionlog.py", "src/anumati/adapters/base.py", "src/anumati/adapters/runner.py",
    "docs/custody.md", "docs/decisions/0021-key-custody.md", "expectations/custody.json", "src/anumati/custody.py", "src/anumati/signer.py", "src/anumati/hsm.py", "src/anumati/custody_run.py", "tests/test_custody.py",
    "docs/decisions/0025-no-silent-limits.md", "expectations/no-silent-limits.json", "src/anumati/limits.py", "src/anumati/silent_limits.py", "tests/test_silent_limits.py",
    "docs/decisions/0024-limits-across-regions.md", "expectations/region-limits.json", "src/anumati/region_limits.py", "tests/test_region_limits.py", "docs/review.md", "docs/decisions/0022-review-page.md", "expectations/review.json", "src/anumati/review.py", "src/anumati/review_html.py", "src/anumati/review_web.py", "src/anumati/fleet.py", "src/anumati/review_run.py", "tests/test_review.py",
    "docs/cards.md", "docs/decisions/0018-card-receipt-format.md", "docs/decisions/0020-card-authorizations.md", "schema/receipt-v2.json", "expectations/cards.json", "src/anumati/adapters/cards.py", "tests/test_cards.py",
    "docs/crypto.md", "docs/decisions/0016-crypto-spot-venue.md", "docs/decisions/0017-crypto-spot-orders.md", "expectations/crypto.json", "src/anumati/adapters/gemini.py", "docs/withdraw.md", "docs/decisions/0015-withdrawals.md", "expectations/withdraw.json", "src/anumati/adapters/withdraw.py", "docs/watch.md", "docs/decisions/0014-settlement-watcher.md", "expectations/watch.json", "src/anumati/watch.py", "docs/options.md", "docs/decisions/0013-options-mapping.md", "expectations/options.json", "src/anumati/adapters/options.py", "src/anumati/handoff.py", "src/anumati/second_line.py", "frozen/policy.json", "tests/vectors.py",
    "tests/test_schema_v1.py", "tests/test_handoff.py", "tests/test_checker_frozen.py",
]


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--denylist", type=Path, required=True)
    a = ap.parse_args(argv)
    if _git("status", "--porcelain").strip():
        print("REFUSED: commit or stash changes first; the bundle is built from HEAD only")
        return 1
    commit = _git("rev-parse", "HEAD").decode().strip()
    archive = _git("archive", "--format=tar", "HEAD")

    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "anumati"
        tree.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
            tf.extractall(tree, filter="data")
        findings = publish_gate.scan(tree, a.denylist)
        if findings:
            for f in findings:
                print(f"BLOCKED  {f}")
            print("nothing written: fix the findings, commit, run again")
            return 1
        parts = [f"# Anumati independent review bundle\n\nCommit `{commit}`. Read docs/review-kit.md (first file) for the task.\n"]
        for rel in BUNDLE_FILES:
            p = tree / rel
            if not p.exists():
                print(f"REFUSED: {rel} is not in the committed tree")
                return 1
            fence = "json" if rel.endswith(".json") else "python" if rel.endswith(".py") else "markdown"
            parts.append(f"\n\n---\n\n## FILE: {rel}\n\n````{fence}\n{p.read_text(encoding='utf-8')}\n````\n")
        bundle = "".join(parts).encode()

    out = ROOT / "build" / "review" / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=False)
    (out / "anumati-review.tar.gz").write_bytes(gzip.compress(archive, mtime=0))
    (out / "bundle.md").write_bytes(bundle)
    lines = [f"commit {commit}", "publish gate: PASS (denylist terms, secret patterns, names)"]
    lines += [f"sha256 {hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}" for n in ("anumati-review.tar.gz", "bundle.md")]
    (out / "MANIFEST.txt").write_text("\n".join(lines) + "\n")
    print(f"wrote {out} ({len(bundle) // 1024} KiB bundle.md); upload is the owner's step")
    return 0


if __name__ == "__main__":
    sys.exit(main())
