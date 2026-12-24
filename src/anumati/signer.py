"""The signer: one process, one key, one job (M14, decision 0021).

    echo '{"pin": "..."}' | python -m anumati.signer --role evidence --journal J --socket S [--init] [--ask-pin]

It alone opens the token, which must be named after the role, and takes its PIN on standard input, so the PIN is never in an argument or
an environment. Requests are one JSON line, ``{"statement": {...}}``, on a local socket. The signer
works out the kind of statement itself, builds the bytes itself, and refuses:

* ``wrong_kind``: a real statement this key does not sign;
* ``unknown_statement``: raw bytes, or a statement of no known kind;
* ``bad_request``: malformed, oversized, off its time boundary, or naming another signer;
* ``not_ended``: an hour or period that is not over yet by this machine's clock;
* ``already_signed``: a different statement for an hour or period it has signed;
* ``busy``: too many callers at once;
* ``token_error``, ``journal_failed``: something broke, so nothing is signed and the signer stops.

With ``--ask-pin`` (M15, decision 0022) every request must also carry the PIN, ``{"statement": {...}, "pin":
"..."}``, so that no program can have a grant signed without the person. ``pin_needed`` and ``wrong_pin``
are the answers without it. Five wrong PINs in a row are ``locked``: the signer stops until a person
starts it again. So are twenty in all since it started, or a program could guess a few between approvals.

What it signed for each hour and period is in a journal: one line each, linked to the line before,
signed by the same key under a context no request can reach, and flushed to the drive before the
signature is released. The same statement again gets the same signature. If the journal is missing,
damaged, edited or ends mid-line, or another signer has it open, this one does not start. The token
remembers that a journal was begun, so a second one cannot be. A copy, an older one, or one with its
last lines cut off whole, looks valid; comparing signed statements exposes that.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from anumati import custody as C
from anumati.canonical import EncodingError, canonical_bytes, leaf_hash
from anumati.decisionlog import flush_fd
from anumati.evidence import key_id

JOURNAL_SCHEMA = "anumati.signer-journal/0"
JOURNAL_CONTEXT = b"anumati.signer-journal/0\x00"
WEAKEN = ("forgets", "any-kind", "any-pin")
MAX_WRONG_PINS, MAX_WRONG_IN_ALL = 5, 20
STOPS = ("token_error", "journal_failed", "locked")
MAX_CALLERS = 32
CALLER_S = 10.0


class Key(Protocol):
    public_hex: str

    @property
    def started(self) -> bool: ...

    def mark_started(self) -> None: ...

    def sign(self, data: bytes) -> bytes: ...


class JournalError(Exception):
    """The record of what was signed cannot be trusted, so nothing may be signed."""


class Journal:
    def __init__(self, path: Path, role: str, key: Key, init: bool = False, forget: bool = False) -> None:
        self.path, self.key, self.signed, self.failed = path, key, dict[str, str](), False
        if init and key.started and not forget:
            raise JournalError("a journal was already begun for this key: refusing to begin another")
        flags = os.O_RDWR | os.O_APPEND | (os.O_CREAT | os.O_EXCL if init else 0)
        try:
            self.fd = os.open(path, flags, 0o600)
        except FileExistsError as e:
            raise JournalError("a journal exists: refusing to forget it") from e
        except FileNotFoundError as e:
            raise JournalError("no journal: refusing to start, since a signer that forgets can sign two histories") from e
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            os.close(self.fd)
            raise JournalError("another signer has this journal open") from e
        head = {"schema": JOURNAL_SCHEMA, "role": role, "key": key_id(key.public_hex)}
        self.last = "0" * 64
        if init:
            self._append(head)
            d = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(d)
            finally:
                os.close(d)
        else:
            try:
                self._load(head)
            except JournalError:
                os.close(self.fd)
                raise
        key.mark_started()

    def _load(self, head: dict[str, Any]) -> None:
        with os.fdopen(os.dup(self.fd), "rb") as f:  # the locked file itself, not whatever has its name now
            data = f.read()
        if not data.endswith(b"\n"):
            raise JournalError("the journal ends mid-line")
        for n, line in enumerate(data[:-1].split(b"\n")):
            try:
                doc = json.loads(line)
                body = doc["body"]
                if canonical_bytes(doc) != line or doc["prev"] != self.last or (n == 0 and body != head):
                    raise ValueError("does not follow")
                if n:
                    if set(body) != {"slot", "statement"} or body["slot"] in self.signed:
                        raise ValueError("bad entry")
                    self.signed[body["slot"]] = body["statement"]
            except (EncodingError, KeyError, TypeError, ValueError) as e:
                raise JournalError(f"journal line {n + 1} is damaged") from e
            self.last = hashlib.sha256(line).hexdigest()
        # The last line's signature covers its link to the line before, and so every line.
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.key.public_hex))
            pub.verify(bytes.fromhex(doc["signature"]), JOURNAL_CONTEXT + canonical_bytes({"prev": doc["prev"], "body": body}))
        except (InvalidSignature, KeyError, TypeError, ValueError) as e:
            raise JournalError("the journal's last line is not signed by this key") from e

    def _append(self, body: dict[str, Any]) -> None:
        entry = {"prev": self.last, "body": body}
        line = canonical_bytes({**entry, "signature": self.key.sign(JOURNAL_CONTEXT + canonical_bytes(entry)).hex()})
        try:
            if os.write(self.fd, line + b"\n") != len(line) + 1:
                raise OSError("short write")
            flush_fd(self.fd, "full")
        except OSError as e:
            self.failed = True  # what is on disk is no longer known: sign nothing more
            raise JournalError("the journal could not be written") from e
        self.last = hashlib.sha256(line).hexdigest()

    def claim(self, slot: str, statement_hash: str) -> bool:
        """True if this statement may be signed for ``slot``. Remembers it on disk first."""
        if self.failed:
            raise JournalError("the journal failed earlier")
        if slot in self.signed:
            return self.signed[slot] == statement_hash
        self._append({"slot": slot, "statement": statement_hash})
        self.signed[slot] = statement_hash
        return True

    def close(self) -> None:
        os.close(self.fd)


class Signer:
    def __init__(self, role: str, key: Key, journal: Journal, weaken: str | None = None, clock: Callable[[], float] = time.time,
                 pin: str | None = None) -> None:
        self.pin, self.wrong_pins, self.wrong_in_all = pin, 0, 0
        self.role, self.key, self.journal, self.weaken, self.clock = role, key, journal, weaken, clock
        self.broken = ""  # why, once the token or journal has failed
        self.key_id = key_id(key.public_hex)
        self._lock = threading.Lock()

    def handle(self, line: bytes) -> dict[str, Any]:
        with self._lock:
            reason, signature = (self.broken, None) if self.broken else self._handle(line)
            if reason in STOPS:  # what the token or drive did is unknown, or someone is guessing the PIN
                self.broken = reason
        return {"ok": True, "signature": signature.hex()} if signature else {"ok": False, "reason": reason}

    def _handle(self, line: bytes) -> tuple[str, bytes | None]:
        if len(line) > C.MAX_REQUEST or not line.endswith(b"\n"):
            return "bad_request", None
        try:
            q = json.loads(line)
        except (ValueError, RecursionError):
            return "bad_request", None
        if not isinstance(q, dict) or not {"statement"} <= set(q) <= ({"statement"} if self.pin is None else {"statement", "pin"}):
            return "bad_request", None
        if self.pin is not None:  # before anything else, so that a guess learns nothing more
            if "pin" not in q:
                return "pin_needed", None
            if self.weaken != "any-pin" and (not isinstance(q["pin"], str) or not hmac.compare_digest(q["pin"].encode("utf-8", "backslashreplace"), self.pin.encode())):
                self.wrong_pins, self.wrong_in_all = self.wrong_pins + 1, self.wrong_in_all + 1
                return ("locked" if self.wrong_pins >= MAX_WRONG_PINS or self.wrong_in_all >= MAX_WRONG_IN_ALL else "wrong_pin"), None
            self.wrong_pins = 0
        s = q["statement"]
        kind = C.kind_of(s)
        if kind is None:
            return "unknown_statement", None
        if kind not in C.ROLES[self.role] and self.weaken != "any-kind":
            return "wrong_kind", None
        try:
            if C.shape_error(kind, s, self.key_id) and self.weaken != "any-kind":
                return "bad_request", None
            if C.ends(kind, s) > self.clock():
                return "not_ended", None  # else a caller could use up hours that have not happened
            data, digest, slot = C.message(kind, s), leaf_hash(s), C.slot(kind, s)
        except (EncodingError, KeyError, TypeError, ValueError, RecursionError):
            return "bad_request", None
        try:
            if slot and not self.journal.claim(slot, digest):
                return "already_signed", None
        except JournalError:
            return "journal_failed", None
        except Exception:  # the token could not sign the journal line, which was not written
            return "token_error", None
        try:
            return "", self.key.sign(data)
        except Exception:  # whatever the token did, no signature leaves
            return "token_error", None


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, path: Path, signer: Signer) -> None:
        self.signer = signer
        self.places = threading.BoundedSemaphore(MAX_CALLERS)  # each caller holds an open file, and the token needs some too
        if path.is_socket():
            with socket.socket(socket.AF_UNIX) as s:
                if s.connect_ex(str(path)) == 0:
                    raise JournalError("another signer answers at this address")
            path.unlink()  # left by a signer that is gone
        old = os.umask(0o177)  # the socket is this user's only
        try:
            super().__init__(str(path), Handler)
        finally:
            os.umask(old)


class Handler(socketserver.StreamRequestHandler):
    server: Server

    def _line(self) -> bytes:
        """One line, all of it within the deadline: a caller sending a byte at a time gets no longer than one sending none."""
        end, data = time.monotonic() + CALLER_S, b""
        while b"\n" not in data and len(data) <= C.MAX_REQUEST:
            self.connection.settimeout(max(0.001, end - time.monotonic()))
            more = self.connection.recv(65536)
            if not more:
                break
            data += more
        return data

    def handle(self) -> None:
        signer = self.server.signer
        if not self.server.places.acquire(blocking=False):
            answer: dict[str, Any] = {"ok": False, "reason": "busy"}
        else:
            try:
                answer = signer.handle(self._line())
            except OSError:
                return
            finally:
                self.server.places.release()
        try:
            self.connection.settimeout(CALLER_S)
            self.wfile.write(json.dumps(answer).encode() + b"\n")
        except OSError:
            pass
        if signer.broken:
            self.server.shutdown()  # from this thread, not the one serving


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Hold one signing key in a PKCS#11 token and sign one kind of statement.")
    ap.add_argument("--role", choices=tuple(C.ROLES), required=True)
    ap.add_argument("--journal", type=Path, required=True)
    ap.add_argument("--socket", type=Path, required=True)
    ap.add_argument("--init", action="store_true", help="first start: create the journal")
    ap.add_argument("--ask-pin", action="store_true", help="every request must carry the PIN (the human's key)")
    ap.add_argument("--weaken", choices=WEAKEN, help="break it on purpose, for the custody run")
    a = ap.parse_args(argv)
    from anumati import hsm

    try:
        pin = json.loads(sys.stdin.readline())["pin"]
        key = hsm.TokenKey(a.role, pin)
        if a.weaken == "forgets" and a.journal.exists():
            a.journal = a.journal.with_name(f"{a.journal.name}.forgot-{os.getpid()}")
            a.init = True
        signer = Signer(a.role, key, Journal(a.journal, a.role, key, a.init, a.weaken == "forgets"), a.weaken, pin=pin if a.ask_pin else None)
        server = Server(a.socket, signer)
    except (hsm.TokenError, JournalError, OSError, KeyError, TypeError, ValueError) as e:
        print(f"REFUSED {a.role}: {e if isinstance(e, (hsm.TokenError, JournalError)) else type(e).__name__}", file=sys.stderr)
        return 3
    if a.weaken:
        print(f"WEAKENED {a.weaken}: for the custody run only", file=sys.stderr, flush=True)
    print(f"READY {key.public_hex}", flush=True)
    server.serve_forever()
    server.server_close()
    print(f"STOPPED {a.role}: {signer.broken}", file=sys.stderr)
    return 4


if __name__ == "__main__":
    sys.exit(main())
