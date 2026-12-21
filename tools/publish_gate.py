"""The publish gate (SPEC G3 and G14, with tightenings T1 to T3).

Run: python3 -I tools/publish_gate.py TREE --denylist FILE [--message FILE]

Scans a tree that is about to be published (the snapshot, never the private
history) and exits non-zero on any finding. It never prints a denylist term: a
finding names the file, the line and the term's position in the denylist, so the
terms stay out of every log.

* **T1, fail closed.** A missing denylist, or one with no terms, is a finding.
* **G3, terms.** Case-insensitive search of every text file for every term.
* **T3, names and message.** File and folder names are searched too, and so is
  the release message, which must exist when ``--message`` is given.
* **T2 and G14, secret patterns.** Private-key headers, cloud account IDs in ARNs
  and container-registry hosts, cloud load-balancer hostnames, access-key IDs,
  absolute home-directory paths, and any ``.env`` file.

T4 is ``tests/test_publish_gate.py``: it plants every class in a temporary tree
and asserts this gate blocks it.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Each pattern is written so its own source text does not match it.
PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key_header": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    "cloud_account_in_arn": re.compile(r"\barn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:\d{12}:"),
    "cloud_account_in_registry": re.compile(r"\b\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com"),
    "load_balancer_hostname": re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.elb\.(?:[a-z0-9-]+\.)?amazonaws\.com"),
    "access_key_id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "home_directory_path": re.compile(r"/(?:Users|home)/(?!runner/)[A-Za-z0-9._-]+/"),
}
ENV_NAME = re.compile(r"^\.env(?:\..*)?$")


def load_terms(path: Path | None) -> tuple[list[str], list[str]]:
    if path is None or not path.is_file():
        return [], [f"T1: denylist {path} is missing, so the gate fails closed"]
    terms = [t.strip() for t in path.read_text(encoding="utf-8").splitlines() if t.strip() and not t.lstrip().startswith("#")]
    if not terms:
        return [], [f"T1: denylist {path} holds no terms, so the gate fails closed"]
    return terms, []


def scan_text(label: str, text: str, terms: list[str]) -> list[str]:
    out = []
    lowered = [(i, t.lower()) for i, t in enumerate(terms, 1)]
    for n, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        for i, t in lowered:
            if t in low:
                out.append(f"term #{i} in {label}:{n}")
        for name, pat in PATTERNS.items():
            if pat.search(line):
                out.append(f"{name} in {label}:{n}")
    return out


def scan(tree: Path, denylist: Path | None, message: Path | None = None, require_message: bool = False) -> list[str]:
    terms, findings = load_terms(denylist)
    if not tree.is_dir():
        return findings + [f"tree {tree} is not a directory"]
    files = 0
    for p in sorted(tree.rglob("*")):
        rel = p.relative_to(tree).as_posix()
        low = p.name.lower()
        for i, t in enumerate(terms, 1):
            if t.lower() in low:
                findings.append(f"term #{i} in the name {rel}")
        if p.is_file() and ENV_NAME.match(p.name):
            findings.append(f"env_file {rel}")
        if p.is_file() and not p.is_symlink():
            data = p.read_bytes()
            if b"\x00" in data[:8192]:
                continue  # binary
            files += 1
            findings += scan_text(rel, data.decode("utf-8", errors="replace"), terms)
    if files == 0:
        findings.append("the tree has no text files: nothing was scanned")
    if message is not None or require_message:
        if message is None or not message.is_file():
            findings.append(f"T3: release message {message} is missing")
        else:
            findings += scan_text("release message", message.read_text(encoding="utf-8"), terms)
            if chr(0x2014) in message.read_text(encoding="utf-8"):
                findings.append("G4: em dash in the release message")
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan a snapshot tree before publishing.")
    ap.add_argument("tree", type=Path)
    ap.add_argument("--denylist", type=Path)
    ap.add_argument("--message", type=Path)
    ap.add_argument("--require-message", action="store_true")
    args = ap.parse_args(argv)
    findings = scan(args.tree, args.denylist, args.message, args.require_message)
    for f in findings:
        print(f"BLOCK {f}")
    print("publish gate: PASS" if not findings else f"publish gate: BLOCKED ({len(findings)} findings)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
