"""A notary: someone outside who writes down what a log held, and when (decision 0030).

Run: PYTHONPATH=src python3 -m anumati.notary --name n1 --key FILE --data DIR [--port 8099]

It must be run, and its key held, by somebody other than the operator of the log. It sees hashes,
never payments. A log names its records so far with one mark; each record changes it. The notary
works the mark out itself from the hash of every new record, and signs the length, the mark and
its own time. A log that is changed later gives other marks.

``POST /v1/seen`` ``{"log", "after", "mark", "digests"}`` adds records. The sender's token
(``ANUMATI_HERALD_TOKENS``, ``log=token`` pairs) is for one log only. ``GET /v1/last?log=`` says how
far it is. ``GET /v1/statements?log=&after=N&nonce=X`` is for the auditor, needs no token, and ends with
a fresh signed answer to the nonce, so that nobody between can pass off an old one as the latest.

A statement is on disk before it is given out. The file is checked at the start.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import threading
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from anumati.authority import JsonHandler, Server, caller, now_us, tokens
from anumati.canonical import canonical_bytes
from anumati.decisionlog import flush_fd, mark_after
from anumati.keys import private

SCHEMA, FRESH = "anumati.notary/0", "anumati.notary-now/0"
CONTEXT = b"anumati.notary/0\x00"
MOST = 500  # digests in one request
PAGE = 1000
LOG = re.compile(r"[a-z0-9-]{1,40}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")


def signed(body: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    return {"body": body, "signature": key.sign(CONTEXT + canonical_bytes(body)).hex()}


def genuine(doc: Any, key: Ed25519PublicKey) -> bool:
    try:
        key.verify(bytes.fromhex(doc["signature"]), CONTEXT + canonical_bytes(doc["body"]))
        return True
    except Exception:  # whatever is wrong with it, it is not a statement of this notary
        return False


class Refused(ValueError):
    """What was sent does not continue what this notary saw."""


class Notary:
    def __init__(self, name: str, key: Ed25519PrivateKey, directory: Path, level: str = "full", clock: Callable[[], int] = now_us) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self.name, self.key, self.dir, self.level, self.clock = name, key, directory, level, clock
        self.lock = threading.Lock()
        self.said: dict[str, list[dict[str, Any]]] = {}
        self.fds: dict[str, int] = {}
        self.failed = False
        for path in sorted(directory.glob("*.seen")):
            self._open(path.stem)

    def _open(self, log: str) -> None:
        path = self.dir / f"{log}.seen"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.said[log] = self._read(path, log, fd)
        except BaseException:
            os.close(fd)
            raise
        self.fds[log] = fd

    def _read(self, path: Path, log: str, fd: int) -> list[dict[str, Any]]:
        data = path.read_bytes()
        good = data.rfind(b"\n") + 1
        said: list[dict[str, Any]] = []
        for line in data[:good].splitlines():
            doc = json.loads(line)
            if not genuine(doc, self.key.public_key()) or doc["body"]["log"] != log or said and doc["body"]["length"] <= said[-1]["body"]["length"]:
                raise SystemExit(f"{path}: line {len(said) + 1} is not what this notary wrote")
            said.append(doc)
        if good != len(data):  # cut off while being written, so never given out
            os.ftruncate(fd, good)
            flush_fd(fd, self.level)
        return said

    def last(self, log: str) -> tuple[int, str]:
        said = self.said.get(log)
        return (said[-1]["body"]["length"], said[-1]["body"]["mark"]) if said else (0, "")

    def seen(self, log: str, after: int, mark: str, digests: list[str]) -> dict[str, Any]:
        with self.lock:
            if self.failed:
                raise OSError("a write failed; restart the notary")
            length, now = self.last(log)
            if after != length:
                raise Refused(f"this notary saw {length} records")
            if mark != now:
                raise Refused(f"another log: its record {length} is not the one this notary saw")
            if log not in self.fds:
                self._open(log)
            for d in digests:
                now = mark_after(now, bytes.fromhex(d))
            at = max(self.clock(), self.said[log][-1]["body"]["seen_at_us"] if self.said[log] else 0)
            doc = signed({"schema": SCHEMA, "notary": self.name, "log": log, "length": length + len(digests), "mark": now, "seen_at_us": at}, self.key)
            line = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            try:
                if os.write(self.fds[log], line) != len(line):
                    raise OSError("short write")
                flush_fd(self.fds[log], self.level)
            except OSError:
                self.failed = True
                raise
            self.said[log].append(doc)
            return doc

    def _fresh(self, log: str, nonce: str) -> dict[str, Any]:
        length, mark = self.last(log)
        return signed({"schema": FRESH, "notary": self.name, "log": log, "length": length, "mark": mark, "nonce": nonce, "at_us": self.clock()}, self.key)

    def fresh(self, log: str, nonce: str) -> dict[str, Any]:
        with self.lock:
            return self._fresh(log, nonce)

    def answer(self, log: str, after: int, nonce: str) -> dict[str, Any]:
        """A page of statements and the fresh answer, of one moment. Until 2026-12-29 the page was
        taken first: a record that came in between made an honest notary look as if it left it out."""
        with self.lock:
            return {"statements": self.said.get(log, [])[after:after + PAGE], "now": self._fresh(log, nonce)}


def serve(notary: Notary, heralds: Mapping[str, str], host: str, port: int) -> Server:
    class Handler(JsonHandler):
        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
            log = q.get("log", "")
            if url.path == "/healthz":
                return self.answer(503 if notary.failed else 200, {"ok": not notary.failed, "notary": notary.name})
            if not LOG.match(log) or not q.get("after", "0").isdecimal():
                return self.answer(400, {"error": "log and after are needed"})
            if url.path == "/v1/last":
                length, mark = notary.last(log)
                return self.answer(200, {"length": length, "mark": mark})
            if url.path != "/v1/statements" or not 0 < len(q.get("nonce", "")) <= 64:
                return self.answer(404, {"error": "GET /v1/statements?log=&after=&nonce="})
            self.answer(200, notary.answer(log, int(q.get("after", "0")), q["nonce"]))

        def do_POST(self) -> None:
            try:
                doc = self.body()
                log, after, mark, digests = doc["log"], doc["after"], doc["mark"], doc["digests"]
                if not (isinstance(log, str) and LOG.match(log) and type(after) is int and isinstance(mark, str) and isinstance(digests, list)
                        and 0 < len(digests) <= MOST and all(isinstance(d, str) and _HEX.match(d) for d in digests)):
                    raise ValueError("fields")
            except (ValueError, KeyError, TypeError):
                self.close_connection = True
                return self.answer(400, {"error": "log, after, mark and digests are needed"})
            if self.path != "/v1/seen":
                return self.answer(404, {"error": "not found"})
            if caller(self.headers, {log: heralds[log]} if log in heralds else {}) is None:
                return self.answer(401, {"error": "the token of this log is needed"})
            try:
                self.answer(200, notary.seen(log, after, mark, digests))
            except Refused as e:
                self.answer(409, {"error": str(e)})
            except OSError as e:
                self.answer(503, {"error": str(e)})

    return Server((host, port), Handler)


def main() -> None:
    ap = argparse.ArgumentParser(description="Anumati notary")
    ap.add_argument("--name", required=True)
    ap.add_argument("--key", type=Path, required=True, help="python -m anumati.keys FILE makes one")
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8099)
    a = ap.parse_args()
    serve(Notary(a.name, private(a.key), a.data), tokens(os.environ.get("ANUMATI_HERALD_TOKENS", "")), a.host, a.port).serve_forever()


if __name__ == "__main__":
    main()
