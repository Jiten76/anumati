"""T4: plant every class the publish gate must block, one at a time, and assert it blocks.

The planted strings are assembled at run time, so this file itself carries no
secret pattern and no real denylist term (the gate scans this file too).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("publish_gate", ROOT / "tools" / "publish_gate.py")
assert _spec and _spec.loader
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

TERM = "zq" + "vendorname"  # a synthetic term, not one from the real denylist
D = "0123" + "45678901"     # twelve digits, assembled


def make_tree(tmp: Path) -> tuple[Path, Path, Path]:
    tree = tmp / "tree"
    (tree / "docs").mkdir(parents=True)
    (tree / "README.md").write_text("A clean file.\n")
    (tree / "docs" / "notes.md").write_text("Nothing to see.\n")
    deny = tmp / "denylist"
    deny.write_text("# comment\n" + TERM + "\n")
    msg = tmp / "message"
    msg.write_text("Release: clean message.\n")
    return tree, deny, msg


def test_a_clean_tree_passes(tmp_path: Path) -> None:
    tree, deny, msg = make_tree(tmp_path)
    assert gate.scan(tree, deny, msg, require_message=True) == []


@pytest.mark.parametrize("content", [
    "mentions " + TERM + " here",
    "MENTIONS " + TERM.upper() + " IN CAPS",
    "-----BEGIN " + "PRIVATE KEY-----",
    "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
    "arn:aws:iam::" + D + ":role/x",
    D + ".dkr.ecr.us-east-1." + "amazonaws.com/app",
    "internal-app-123.us-east-1.elb." + "amazonaws.com",
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "see /Users/" + "someone/code/x",
    "see /home/" + "someone/x",
], ids=["term", "term-case", "rsa-header", "openssh-header", "arn-account", "registry-account", "load-balancer",
        "access-key", "mac-home", "linux-home"])
def test_planted_content_blocks(tmp_path: Path, content: str) -> None:
    tree, deny, msg = make_tree(tmp_path)
    (tree / "docs" / "notes.md").write_text("ok\n" + content + "\n")
    findings = gate.scan(tree, deny, msg, require_message=True)
    assert findings and all("docs/notes.md:2" in f for f in findings), findings


def test_term_in_a_file_name_blocks(tmp_path: Path) -> None:
    tree, deny, msg = make_tree(tmp_path)
    (tree / "docs" / (TERM + "-notes.md")).write_text("ok\n")
    assert any("in the name" in f for f in gate.scan(tree, deny, msg))


def test_term_in_a_folder_name_blocks(tmp_path: Path) -> None:
    tree, deny, msg = make_tree(tmp_path)
    (tree / ("x" + TERM)).mkdir()
    assert any("in the name" in f for f in gate.scan(tree, deny, msg))


def test_term_in_the_release_message_blocks(tmp_path: Path) -> None:
    tree, deny, msg = make_tree(tmp_path)
    msg.write_text("Release with " + TERM + "\n")
    assert any("release message" in f for f in gate.scan(tree, deny, msg))


def test_em_dash_in_the_release_message_blocks(tmp_path: Path) -> None:
    tree, deny, msg = make_tree(tmp_path)
    msg.write_text("Release " + chr(0x2014) + " notes\n")
    assert any("G4" in f for f in gate.scan(tree, deny, msg))


def test_missing_release_message_blocks(tmp_path: Path) -> None:
    tree, deny, _ = make_tree(tmp_path)
    assert any("T3" in f for f in gate.scan(tree, deny, tmp_path / "absent", require_message=True))


@pytest.mark.parametrize("name", [".env", ".env.local"])
def test_env_file_blocks(tmp_path: Path, name: str) -> None:
    tree, deny, msg = make_tree(tmp_path)
    (tree / name).write_text("X=1\n")
    assert any("env_file" in f for f in gate.scan(tree, deny, msg))


def test_missing_denylist_fails_closed(tmp_path: Path) -> None:
    tree, _, msg = make_tree(tmp_path)
    assert any("T1" in f for f in gate.scan(tree, tmp_path / "absent", msg))


def test_empty_denylist_fails_closed(tmp_path: Path) -> None:
    tree, deny, msg = make_tree(tmp_path)
    deny.write_text("# only comments\n\n")
    assert any("T1" in f for f in gate.scan(tree, deny, msg))


def test_findings_never_print_the_term(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tree, deny, msg = make_tree(tmp_path)
    (tree / "docs" / "notes.md").write_text(TERM + "\n")
    assert gate.main([str(tree), "--denylist", str(deny), "--message", str(msg)]) == 1
    assert TERM not in capsys.readouterr().out


def test_this_repository_has_no_secret_pattern() -> None:
    """The committed tree itself must pass the pattern scan (terms need the private denylist)."""
    import subprocess

    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    hits = []
    for f in files:
        p = ROOT / f
        if p.is_file():
            hits += gate.scan_text(f, p.read_text(encoding="utf-8", errors="replace"), [])
    assert hits == []
