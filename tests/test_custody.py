"""M14 key custody. The signer's rules run here against an in-memory key; the last tests need the real token library."""

from __future__ import annotations

import ast
import copy
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anumati import custody as C
from anumati import custody_run as R
from anumati import evidence as E
from anumati import hsm, revocation
from anumati import signer as S
from anumati.canonical import canonical_bytes
from anumati.grants import harness_private_key, sign_grant, signature_ok

ROOT = Path(__file__).resolve().parents[1]
T = R.HOUR


class MemKey:
    def __init__(self, name: str = "test:custody") -> None:
        self.key = harness_private_key(name)
        self.public_hex = E.public_key_hex(self.key)
        self.fail = False
        self.started = False

    def mark_started(self) -> None:
        self.started = True

    def sign(self, data: bytes) -> bytes:
        if self.fail:
            raise RuntimeError("token removed")
        return self.key.sign(data)


def make(tmp: Path, role: str = "evidence", init: bool = True, key: MemKey | None = None) -> S.Signer:
    key = key or MemKey()
    return S.Signer(role, key, S.Journal(tmp / "j", role, key, init))


def ask(s: S.Signer, statement: Any) -> dict[str, Any]:
    return s.handle(canonical_bytes({"statement": statement}) + b"\n")


def hour(start: int = T, root: str = "a" * 64) -> dict[str, Any]:
    return R.hour_statement(MemKey().public_hex, start, root)


def period(start: int = T, root: str = "a" * 64) -> dict[str, Any]:
    return R.period_statement(MemKey().public_hex, start, root)


STATEMENTS = {"grant": R.grant_body(), "hour": hour(), "period": period(), "revocation": R.revocation_body(1)}


@pytest.mark.parametrize("role", C.ROLES)
@pytest.mark.parametrize("kind", STATEMENTS)
def test_each_key_signs_only_its_own_kinds(tmp_path: Path, role: str, kind: str) -> None:
    a = ask(make(tmp_path, role), STATEMENTS[kind])
    if kind in C.ROLES[role]:
        assert a["ok"]
        MemKey().key.public_key().verify(bytes.fromhex(a["signature"]), C.message(kind, STATEMENTS[kind]))
    else:
        assert a == {"ok": False, "reason": "wrong_kind"}


def test_the_contexts_are_the_ones_the_existing_code_signs_with() -> None:
    assert len(set(C.CONTEXTS.values())) == 4
    assert S.JOURNAL_CONTEXT not in C.CONTEXTS.values()
    assert not any(a != b and a.startswith(b) for a in C.CONTEXTS.values() for b in C.CONTEXTS.values())


@pytest.mark.parametrize("change", [
    {"hour_start_s": T + 1}, {"hour_start_s": -3600}, {"hour_start_s": True}, {"hour_start_s": str(T)}, {"hour_start_s": float(T)}, {"seconds": 60}, {"seconds": 3600.0},
    {"receipts": -1}, {"receipts": True}, {"root": "A" * 64}, {"root": "a" * 63}, {"root": "a" * 64 + "\n"}, {"regions": "r01"}, {"regions": []}, {"regions": ["r01", "r01"]}, {"regions": [1]}, {"signer": "0" * 64}, {"signer": None}, {"extra": 1}])
def test_a_malformed_hour_is_refused_and_not_remembered(tmp_path: Path, change: dict[str, Any]) -> None:
    s = make(tmp_path)
    assert s.handle(json.dumps({"statement": {**hour(), **change}}).encode() + b"\n") == {"ok": False, "reason": "bad_request"}
    assert not s.journal.signed


@pytest.mark.parametrize("change", [{"seconds": 1, "start_s": T + 0.5}, {"seconds": 60, "start_s": T + 1}, {"seconds": 3600}, {"seconds": True}, {"prev": "x"}])
def test_a_malformed_period_is_refused(tmp_path: Path, change: dict[str, Any]) -> None:
    assert make(tmp_path).handle(json.dumps({"statement": {**period(), **change}}).encode() + b"\n")["reason"] == "bad_request"


@pytest.mark.parametrize("body", [{**R.revocation_body(1), "grant": None}, {**R.revocation_body(1, None), "grant": "b" * 64}, {**R.revocation_body(1), "seq": 0},
                                  {**R.revocation_body(1), "kind": "unrevoke"}, {**R.revocation_body(1), "x": 1}])
def test_a_malformed_revocation_is_refused(tmp_path: Path, body: dict[str, Any]) -> None:
    assert ask(make(tmp_path, "revoker"), body)["reason"] == "bad_request"


@pytest.mark.parametrize("line", [b"", b"\n", b"{", b"[]\n", b"null\n", b'{"statement":1,"kind":"hour"}\n', b"[" * 60_000 + b"\n", b"\xff\xfe\n",
                                  b'{"statement":' + b"9" * 5000 + b"}\n", b" " * (C.MAX_REQUEST + 1) + b"\n"])
def test_garbage_gets_an_answer_not_a_crash(tmp_path: Path, line: bytes) -> None:
    assert make(tmp_path).handle(line) == {"ok": False, "reason": "bad_request"}


def test_an_hour_is_signed_once_and_remembered_across_a_restart(tmp_path: Path) -> None:
    s = make(tmp_path)
    first = ask(s, hour())
    assert first["ok"] and ask(s, hour()) == first
    assert ask(s, hour(root="b" * 64))["reason"] == "already_signed"
    assert ask(s, hour(T + 3600, "b" * 64))["ok"] and ask(s, period(root="b" * 64))["ok"]  # other stretches of time are free
    s.journal.close()
    s = make(tmp_path, init=False)
    assert ask(s, hour()) == first
    assert ask(s, hour(root="b" * 64))["reason"] == ask(s, period())["reason"] == "already_signed"


def test_the_journal_is_on_disk_before_the_token_signs(tmp_path: Path) -> None:
    s = make(tmp_path)
    seen = []
    real = s.key.sign

    def sign(data: bytes) -> bytes:
        if data.startswith(E.HOUR_SIGNING_CONTEXT):
            seen.append((tmp_path / "j").read_bytes().count(b"hour:"))
        return real(data)

    s.key.sign = sign  # type: ignore[method-assign]
    assert ask(s, hour())["ok"] and seen == [1]


DAMAGED = "is damaged|not signed by this key|ends mid-line"  # not "another signer", which would prove nothing


def damage_cases(data: bytes) -> dict[str, bytes]:
    lines = data.splitlines(keepends=True)
    last = json.loads(lines[-1])
    edited = canonical_bytes({**last, "body": {**last["body"], "statement": "0" * 64}}) + b"\n"
    return {"empty": b"", "torn": data[:-3], "no newline": data[:-1], "last line edited": b"".join(lines[:-1]) + edited, "first dropped": b"".join(lines[1:]),
            "middle dropped": b"".join(lines[:1] + lines[2:]), "swapped": b"".join([lines[0], lines[2], lines[1]]), "repeated": data + lines[-1],
            "blank line": data + b"\n", "no signature": b"".join(lines[:-1]) + canonical_bytes({"prev": last["prev"], "body": last["body"]}) + b"\n"}


@pytest.mark.parametrize("how", ["empty", "torn", "no newline", "last line edited", "first dropped", "middle dropped", "swapped", "repeated", "blank line", "no signature"])
def test_a_damaged_journal_stops_the_signer(tmp_path: Path, how: str) -> None:
    s = make(tmp_path)
    ask(s, hour())
    ask(s, hour(T + 3600))
    s.journal.close()
    good = (tmp_path / "j").read_bytes()
    (tmp_path / "j").write_bytes(damage_cases(good)[how])
    with pytest.raises(S.JournalError, match=DAMAGED):
        make(tmp_path, init=False)
    (tmp_path / "j").write_bytes(good)
    assert len(make(tmp_path, init=False).journal.signed) == 2


def test_every_changed_journal_byte_stops_the_signer(tmp_path: Path) -> None:
    s = make(tmp_path)
    ask(s, hour())
    s.journal.close()
    good = (tmp_path / "j").read_bytes()
    for i in range(len(good)):
        (tmp_path / "j").write_bytes(good[:i] + bytes([good[i] ^ 1]) + good[i + 1:])
        with pytest.raises(S.JournalError, match=DAMAGED):
            make(tmp_path, init=False)


def test_journal_start_rules(tmp_path: Path) -> None:
    with pytest.raises(S.JournalError, match="no journal"):
        make(tmp_path, init=False)
    s = make(tmp_path)
    with pytest.raises(S.JournalError, match="refusing to forget"):
        make(tmp_path)
    with pytest.raises(S.JournalError, match="another signer"):
        make(tmp_path, init=False)
    s.journal.close()
    with pytest.raises(S.JournalError, match="line 1 is damaged"):
        make(tmp_path, init=False, key=MemKey("test:other"))  # another key's journal


def test_a_failed_write_or_token_signs_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = make(tmp_path)
    s.key.fail = True  # type: ignore[attr-defined]
    assert ask(s, hour())["reason"] == "token_error"
    s.key.fail = False  # type: ignore[attr-defined]
    assert ask(s, hour())["reason"] == "token_error"  # stays broken until someone restarts it
    s.journal.close()
    s = make(tmp_path, init=False)
    assert ask(s, hour(root="b" * 64))["ok"]  # nothing was signed for the hour, so it is still free

    def full(*_: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(S, "flush_fd", full)
    assert ask(s, hour(T + 3600))["reason"] == "journal_failed"
    monkeypatch.undo()
    assert ask(s, hour(T + 7200))["reason"] == "journal_failed"  # what is on disk is unknown now


# ---------------------------------------------------------------- the client, over a real socket

@pytest.fixture
def served(tmp_path: Path, tmp_path_factory: pytest.TempPathFactory) -> Any:
    import tempfile
    running = []

    def start(role: str, key: MemKey | None = None) -> C.RemoteKey:
        d = tempfile.TemporaryDirectory(prefix="anu-")
        s = make(tmp_path_factory.mktemp("signer"), role, key=key)
        server = S.Server(Path(d.name) / "s", s)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        running.append((server, d))
        return C.RemoteKey(Path(d.name) / "s", MemKey().public_hex, timeout=5)

    yield start
    for server, d in running:
        server.shutdown()
        server.server_close()
        d.cleanup()


def test_existing_code_signs_through_it_unchanged(served: Any) -> None:
    human, ev, rk = served("human"), served("evidence"), served("revoker")
    g = sign_grant(R.grant_body(), human)
    assert signature_ok(g, human.public_key()) and g == sign_grant(R.grant_body(), MemKey().key)
    assert revocation.record_ok(revocation.make_record(1, 5, "heartbeat", None, rk), rk.public_key())
    a, b = E.close_hour([], T, ev), E.close_hour([], T, MemKey().key)
    assert (a.statement, a.signature) == (b.statement, b.signature)
    assert E.close_periods([], T, 120, 60, key=ev).signed == E.close_periods([], T, 120, 60, key=MemKey().key).signed


def test_the_client_refuses_an_answer_from_another_key(served: Any) -> None:
    k = served("human", MemKey("test:impostor"))
    with pytest.raises(C.SignerRefused, match="pinned key"):
        sign_grant(R.grant_body(), k)


def test_an_oversized_request_gets_its_refusal(served: Any) -> None:
    k = served("human")
    assert C.ask(k.path, b"x" * (C.MAX_REQUEST + 100) + b"\n") == {"ok": False, "reason": "bad_request"}


def test_callers_at_once_get_one_history(served: Any) -> None:
    k = served("evidence")
    got: list[str] = []

    def one(i: int) -> None:
        try:
            k.sign(C.message("hour", hour(root=f"{i:064x}")))
            got.append("signed")
        except C.SignerRefused as e:
            got.append(e.reason)

    ts = [threading.Thread(target=one, args=(i,)) for i in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(got) == ["already_signed"] * 15 + ["signed"]


def test_a_silent_caller_does_not_block_others(served: Any) -> None:
    import socket
    k = served("human")
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(k.path))
        assert sign_grant(R.grant_body(), k)


def test_no_signer_no_signature_and_no_private_half(tmp_path: Path) -> None:
    k = C.RemoteKey(tmp_path / "none", MemKey().public_hex)
    with pytest.raises(C.SignerDown):
        E.close_hour([], T, k)
    with pytest.raises(C.SignerRefused):
        k.sign(b"raw bytes")
    for f in (k.private_bytes_raw, lambda: k.private_bytes(None, None, None)):
        with pytest.raises(TypeError):
            f()
    assert isinstance(k, Ed25519PrivateKey)
    assert copy.copy(k) is k and copy.deepcopy(k) is k


# ---------------------------------------------------------------- who may load the token library

def test_only_hsm_loads_a_pkcs11_library() -> None:
    for path in (ROOT / "src" / "anumati").rglob("*.py"):
        names = {a.name.split(".")[0] for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Import) for a in n.names}
        names |= {(n.module or "").split(".")[0] for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.ImportFrom)}
        assert "pkcs11" not in names or path.name == "hsm.py", path.name
        assert "ctypes" not in names or path.name in ("hsm.py", "custody_run.py"), path.name  # the run plants one, to be caught


def test_the_deciding_code_does_not_import_the_signer_or_token_code() -> None:
    code = "import sys, anumati.check, anumati.decisionlog, anumati.evidence, anumati.custody, anumati.revocation, anumati.adapters.runner;" \
           "print([m for m in sys.modules if m.startswith('pkcs11') or m in ('anumati.hsm', 'anumati.signer')])"
    r = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, check=True)
    assert r.stdout.strip() == "[]"


def test_a_signer_takes_a_dead_address_but_not_a_live_one(served: Any, tmp_path: Path) -> None:
    k = served("human")
    with pytest.raises(S.JournalError, match="another signer answers"):
        S.Server(k.path, make(tmp_path, "human"))


def test_a_huge_statement_is_refused_not_reported_as_a_dead_signer(served: Any) -> None:
    with pytest.raises(C.SignerRefused, match="bad_request"):
        sign_grant({**R.grant_body(), "scope": {"order": {"venues": ["y" * 300_000]}}}, served("human"))


def test_idle_callers_get_no_more_than_their_share(served: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import time
    monkeypatch.setattr(S, "CALLER_S", 1.5)
    k = served("human")
    idle = [socket.socket(socket.AF_UNIX) for _ in range(S.MAX_CALLERS + 8)]
    for s in idle:
        s.connect(str(k.path))
    time.sleep(0.3)
    with pytest.raises(C.SignerRefused, match="busy"):
        sign_grant(R.grant_body(), k)
    time.sleep(1.6)
    assert sign_grant(R.grant_body(), k)
    for s in idle:
        s.close()


def test_a_byte_now_and_then_does_not_buy_more_time(served: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import time
    monkeypatch.setattr(S, "CALLER_S", 1.0)
    k = served("human")
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(k.path))
        t = time.monotonic()
        with pytest.raises(OSError):
            while time.monotonic() - t < 6:
                s.sendall(b"x")
                time.sleep(0.2)
    assert time.monotonic() - t < 4


def test_a_signer_stops_when_its_token_fails(served: Any) -> None:
    import time
    key = MemKey()
    k = served("human", key)
    key.fail = True
    with pytest.raises(C.SignerRefused, match="token_error"):
        sign_grant(R.grant_body(), k)
    key.fail = False
    time.sleep(0.7)
    with pytest.raises(C.SignerDown):
        C.ask(k.path, b"{}\n", timeout=1)


@pytest.mark.skipif(not hsm.available(), reason="needs python-pkcs11 and a PKCS#11 library: docs/custody.md")
def test_the_whole_run_on_a_real_token(tmp_path: Path) -> None:
    assert R.main(["--out", str(tmp_path)]) == 0
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["pass"] and len(report["cases"]) == 25 and len(report["broken"]) == 5


def test_a_request_cut_off_before_its_newline_is_refused(tmp_path: Path) -> None:
    assert make(tmp_path).handle(canonical_bytes({"statement": hour()})) == {"ok": False, "reason": "bad_request"}


def test_a_journal_naming_one_hour_twice_stops_the_signer(tmp_path: Path) -> None:
    s = make(tmp_path)
    for x in "ab":
        s.journal._append({"slot": f"hour:{T}", "statement": x * 64})  # properly linked and signed, and still wrong
    s.journal.close()
    with pytest.raises(S.JournalError, match="line 3 is damaged"):
        make(tmp_path, init=False)


def test_an_hour_that_has_not_ended_is_refused(tmp_path: Path) -> None:
    s = make(tmp_path)
    for now, want in ((T + 3599.9, "not_ended"), (T + 3600, None)):
        s.clock = lambda now=now: now  # type: ignore[misc]
        assert ask(s, hour()).get("reason") == want
    s.clock = lambda: T + 3659.0
    assert ask(s, period(T + 3600))["reason"] == "not_ended"
    assert f"period:60:{T + 3600}" not in s.journal.signed


def test_a_key_begins_one_journal_for_one_role(tmp_path: Path) -> None:
    key = MemKey()
    s = S.Journal(tmp_path / "one", "evidence", key, True)
    with pytest.raises(S.JournalError, match="already begun"):
        S.Journal(tmp_path / "two", "evidence", key, True)
    s.close()
    with pytest.raises(S.JournalError, match="line 1 is damaged"):
        S.Journal(tmp_path / "one", "revoker", key)
