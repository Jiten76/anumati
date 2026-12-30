"""The revocation authority as a service: signed records, on disk before anyone can read them.

Run: PYTHONPATH=src python3 -m anumati.authority --file DIR/revocations.jsonl [--port 8096]

One process issues every revocation (SPEC B6 to B8, decision 0002) and a heartbeat every
``HEARTBEAT_S``, so a region can tell "nothing was revoked" from "I hear nothing". Regions
read ``GET /v1/records?after=N``. ``POST /v1/revoke`` ``{"grant": <hash>}`` needs an operator
token (``ANUMATI_OPERATOR_TOKENS``, ``name=token`` pairs).

A record is flushed before it is served. Were one served and then lost, the next start would
give its sequence number to another record, and a region that holds the first would ignore the
second, which could be a revocation.

It also hands out grants signed by others (decision 0028): ``POST /v1/grants`` with a desk's token
(``ANUMATI_DESK_TOKENS``), ``GET /v1/grants?after=N``. It does not vouch for them. The decider
checks each signature against the keys it was started with, and the whole chain at each payment.

Its dates only grow, so one glimpse of a wrong clock would date every later record in the future, and a
withdrawal dated in the future does not work until then. It therefore compares its clock with one that
nothing can set. For ``DOUBT_S`` after they part it goes by that one, then it believes the clock
(decision 0031).

Without ``--key`` it signs with the lab key, which anyone can derive: anyone who can reach the
network between could then hide a withdrawal. ``ANUMATI_NOTARIES`` shows every record to notaries
outside (decision 0030). Every heartbeat stays in the
file and nothing compacts it: about 170,000 records a day.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import urllib.parse
from collections.abc import Mapping
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anumati.decisionlog import flush_fd, mark_after
from anumati.grants import Grant, refuse_unread
from anumati.revocation import Issuer, record_ok

HEARTBEAT_S = 0.5
PARTED_US = 1_000_000  # a clock is adjusted by less in the time between two heartbeats
DOUBT_S = 30
PAGE = 1000
_GRANT = re.compile(r"[0-9a-f]{64}\Z")


def now_us() -> int:
    return time.time_ns() // 1000


def steady_us() -> int:
    """Nobody can set this one. It says how much time went by, not what time it is."""
    return time.monotonic_ns() // 1000


def tokens(value: str) -> dict[str, str]:
    """``name=token`` pairs, comma separated. An empty token would admit a caller with none."""
    out = {}
    for pair in filter(None, (p.strip() for p in value.split(","))):
        name, _, token = pair.partition("=")
        if not name or not token:
            raise SystemExit("credentials are name=token pairs, neither part empty")
        out[name] = token
    return out


def caller(headers: Message, known: Mapping[str, str]) -> str | None:
    auth = headers.get("Authorization") or ""
    got = auth[7:].strip().encode() if auth.startswith("Bearer ") else b""
    return next((n for n, t in known.items() if hmac.compare_digest(got, t.encode())), None)


class JsonHandler(BaseHTTPRequestHandler):
    """What both services share. Keep-alive, no per-request log, bounded bodies."""

    protocol_version = "HTTP/1.1"
    timeout = 15
    disable_nagle_algorithm = True
    MAX_BODY = 1 << 16

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def answer(self, status: int, doc: Any) -> None:
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self) -> Any:
        """The JSON body, or ``ValueError``. The caller answers 400 and closes: unread bytes would spoil the next request."""
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 <= n <= self.MAX_BODY:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n))


class Server(ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True


class Authority:
    def __init__(self, path: Path, level: str = "full", key: Ed25519PrivateKey | None = None) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.level = level
        self.lock = threading.Lock()
        self.issuer = Issuer(key)
        self.digests: list[bytes] = []
        self.marks: list[str] = []
        self.records: list[dict[str, Any]] = []
        self.revoked: dict[str, dict[str, Any]] = {}
        self.failed = False
        self.believed = (now_us(), steady_us())
        self.parted_at: int | None = None
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # two issuers would use one sequence number twice
        data = path.read_bytes()
        good = data.rfind(b"\n") + 1
        for line in data[:good].splitlines():
            rec = json.loads(line)
            if not record_ok(rec, self.issuer.key.public_key()) or rec["body"]["seq"] != len(self.records) + 1:
                raise SystemExit(f"{path}: record {len(self.records) + 1} is not one this authority issued")
            self._keep(rec, line)
        if good != len(data):  # cut off while being written, so never served
            os.ftruncate(self.fd, good)
            flush_fd(self.fd, level)
        self.handed: list[dict[str, Any]] = []
        self.known: set[str] = set()
        grants = path.with_name(path.name + ".grants")
        self.grants_fd = os.open(grants, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
        data = grants.read_bytes()
        good = data.rfind(b"\n") + 1
        for line in data[:good].splitlines():
            self.handed.append(json.loads(line))
            self.known.add(self.handed[-1]["grant_hash"])
        if good != len(data):
            os.ftruncate(self.grants_fd, good)
            flush_fd(self.grants_fd, level)

    def hand_out(self, doc: Any) -> str:
        """Keep a grant for the deciders. ``ValueError`` if it is not one."""
        try:
            g = Grant(doc["body"], bytes.fromhex(doc["signature_hex"]))
        except (KeyError, TypeError, AttributeError) as e:
            raise ValueError(f"not a grant: {type(e).__name__}") from e
        refuse_unread(g.problems)
        with self.lock:
            if self.failed:
                raise OSError("the record file failed; restart the authority")
            if g.grant_hash not in self.known:
                rec = {"grant_hash": g.grant_hash, "body": dict(g.body), "signature_hex": g.signature.hex()}
                line = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                try:
                    if os.write(self.grants_fd, line) != len(line):
                        raise OSError("short write")
                    flush_fd(self.grants_fd, self.level)
                except OSError:
                    self.failed = True
                    raise
                self.handed.append(rec)
                self.known.add(g.grant_hash)
        return g.grant_hash

    def _keep(self, rec: dict[str, Any], line: bytes) -> None:
        self.digests.append(hashlib.sha256(line).digest())
        self.marks.append(mark_after(self.marks[-1] if self.marks else "", self.digests[-1]))
        body = rec["body"]
        self.records.append(rec)
        self.issuer.seq, self.issuer.last_us = body["seq"], body["issued_at_us"]
        if body["kind"] == "revoke":
            self.revoked.setdefault(body["grant"], rec)

    def _now_us(self) -> int:
        now, steady = now_us(), steady_us()
        should_be = self.believed[0] + steady - self.believed[1]
        if abs(now - should_be) > PARTED_US:
            if self.parted_at is None:
                self.parted_at = steady
                print(f"the clock moved by {(now - should_be) // 1000} ms at once: not believed for {DOUBT_S} s", file=sys.stderr, flush=True)
            if steady - self.parted_at < DOUBT_S * 1_000_000:
                return should_be
            print("the clock stays moved: believed", file=sys.stderr, flush=True)
        self.believed, self.parted_at = (now, steady), None
        return now

    def issue(self, kind: str, grant: str | None = None) -> tuple[dict[str, Any], bool]:
        """Issue and flush one record. A second revocation of a grant returns the first."""
        with self.lock:
            if self.failed:
                raise OSError("the record file failed; restart the authority")
            if grant is not None and grant in self.revoked:
                return self.revoked[grant], False
            rec = self.issuer.issue(self._now_us(), kind, grant)
            line = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            try:
                if os.write(self.fd, line) != len(line):
                    raise OSError("short write")
                flush_fd(self.fd, self.level)
            except OSError:
                self.failed = True
                raise
            self._keep(rec, line[:-1])
            return rec, True

    def after(self, seq: int) -> list[dict[str, Any]]:
        with self.lock:
            return self.records[max(seq, 0):max(seq, 0) + PAGE]

    def grants_after(self, n: int) -> dict[str, Any]:
        with self.lock:
            return {"grants": self.handed[max(n, 0):max(n, 0) + PAGE], "total": len(self.handed)}

    def beat(self) -> None:
        while True:
            self.issue("heartbeat")
            time.sleep(HEARTBEAT_S)


def serve(authority: Authority, operators: Mapping[str, str], host: str, port: int, desks: Mapping[str, str] | None = None) -> Server:
    class Handler(JsonHandler):
        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/healthz":
                return self.answer(503 if authority.failed else 200, {"ok": not authority.failed, "seq": authority.issuer.seq})
            if url.path not in ("/v1/records", "/v1/grants"):
                return self.answer(404, {"error": "not found"})
            try:
                after = int(urllib.parse.parse_qs(url.query).get("after", ["0"])[0])
            except ValueError:
                return self.answer(400, {"error": "after must be a sequence number"})
            self.answer(200, authority.grants_after(after) if url.path == "/v1/grants" else {"records": authority.after(after)})

        def do_POST(self) -> None:
            try:
                doc = self.body()
            except ValueError:
                self.close_connection = True
                return self.answer(400, {"error": "invalid JSON body"})
            desk = caller(self.headers, desks or {})
            if self.path == "/v1/grants":
                if desk is None:
                    return self.answer(401, {"error": "a desk's credential is needed"})
                try:
                    return self.answer(201, {"grant": authority.hand_out(doc)})
                except ValueError as e:
                    return self.answer(400, {"error": str(e)})
                except OSError as e:
                    return self.answer(503, {"error": str(e)})
            if self.path != "/v1/revoke":
                return self.answer(404, {"error": "not found"})
            if desk is None and caller(self.headers, operators) is None:
                return self.answer(401, {"error": "an operator credential is needed"})
            grant = doc.get("grant") if isinstance(doc, dict) else None
            if not isinstance(grant, str) or not _GRANT.match(grant):
                return self.answer(400, {"error": "grant must be 64 lowercase hex"})
            if desk is not None and grant not in authority.known:
                return self.answer(403, {"error": "a desk withdraws only grants that a desk handed out"})
            try:
                rec, new = authority.issue("revoke", grant)
            except OSError as e:
                return self.answer(503, {"error": str(e)})
            self.answer(201 if new else 200, {"record": rec})

    return Server((host, port), Handler)


def main() -> None:
    from anumati.herald import from_env
    from anumati.keys import private
    ap = argparse.ArgumentParser(description="Anumati revocation authority")
    ap.add_argument("--file", type=Path, required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8096)
    ap.add_argument("--key", type=Path, help="this authority's own private key (python -m anumati.keys FILE)")
    a = ap.parse_args()
    if not a.key:
        print("signing with the lab key, which anyone can derive; use --key", file=sys.stderr, flush=True)
    authority = Authority(a.file, key=private(a.key) if a.key else None)
    from_env("withdrawals", authority.digests, authority.marks, lambda: len(authority.marks))
    server = serve(authority, tokens(os.environ.get("ANUMATI_OPERATOR_TOKENS", "")), a.host, a.port,
                   tokens(os.environ.get("ANUMATI_DESK_TOKENS", "")))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    authority.beat()  # raises if the file fails: the process ends and must be restarted


if __name__ == "__main__":
    main()
