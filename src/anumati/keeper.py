"""A keeper: one of several servers that hold a copy of a region's decisions (decision 0027).

Run: PYTHONPATH=src python3 -m anumati.keeper --region r01 --data DIR [--port 8097]

An approval counts once a majority of the keepers have it on disk. A keeper decides nothing
about payments. It follows two rules of :mod:`anumati.quorum_rules`: it gives each term away
once, and it takes records only from the decider with the highest term it knows. That is what
stops a decider that was replaced and does not know it.

``POST /v1/promise`` ``{"region", "term"}`` promises a term and says how full its log is.
``POST /v1/records`` ``{"region", "term", "at", "before", "records": [[term, text], ...]}`` stores
records after its first ``at``; an empty list is a sign of life. ``GET /v1/records?after=N`` reads
them back: with ``&term=T`` for the decider that holds the promise, without it for one that stands by
(decision 0032). ``&before=TIP`` asks for them only if they follow that log. ``GET /v1/state`` says what it holds. All need the keeper token
(``ANUMATI_KEEPER_TOKENS``, ``name=token`` pairs).

Everything is on disk before it is answered. Records that lose their place, because the decider
that wrote them never secured them, are moved to a file beside the log and never deleted. A log
that is damaged in the middle stops the start; put the disk aside and start an empty keeper
**only while all the others are up**, since it has forgotten what it promised.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import threading
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from anumati.authority import JsonHandler, Server, caller, tokens
from anumati.decisionlog import HEADER, LogCorrupt, _flush_dir, flush_fd, frame, whole_frame_after
from anumati.quorum_rules import GAP, OLD, follows, may_promise, place

PAGE_BYTES = 4 << 20
TERM = 8  # bytes of the term in front of each record


def next_tip(before: str | None, term: int, text: bytes) -> str:
    """The name of a log up to and including this record."""
    return hashlib.sha256(b"anumati.tip/0\x00" + bytes.fromhex(before or "") + term.to_bytes(TERM, "big") + hashlib.sha256(text).digest()).hexdigest()


class Keeper:
    def __init__(self, region: str, directory: Path, level: str = "full") -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self.region, self.level = region, level
        self.path, self.promise_path = directory / f"{region}.kept", directory / f"{region}.promised"
        self.lock = threading.Lock()
        self.failed = False
        # when a decider last wrote or took charge, by this process's own clock; not used by any rule
        self.heard = time.monotonic()
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            raise SystemExit(f"{self.path} is open in another keeper") from e
        self.terms: list[int] = []
        self.tips: list[str] = []
        self.ends: list[int] = []  # where each record ends in the file
        self._load()
        promised: dict[str, Any] = json.loads(self.promise_path.read_text()) if self.promise_path.exists() else {"region": region, "term": 0}
        if promised["region"] != region:
            raise SystemExit(f"{self.promise_path} belongs to {promised['region']}")
        self.promised = int(promised["term"])
        if self.terms and self.promised < self.terms[-1]:
            raise SystemExit(f"{self.promise_path} is older than the records beside it")
        _flush_dir(self.path, level)

    def _load(self) -> None:
        data, off = self.path.read_bytes(), 0
        while off < len(data):
            end = off
            if len(data) - off >= HEADER.size:
                length, digest = HEADER.unpack_from(data, off)
                end = off + HEADER.size + length
            body = data[off + HEADER.size:end]
            if end == off or end > len(data) or hashlib.sha256(body).digest() != digest:
                if whole_frame_after(data, off):
                    raise LogCorrupt(f"{self.path}: the record at byte {off} is damaged and whole records follow it")
                self._cut(len(self.ends))  # cut off while being written, so never confirmed
                return
            self._keep(int.from_bytes(body[:TERM], "big"), body[TERM:], end)
            off = end

    def _keep(self, term: int, text: bytes, end: int) -> None:
        self.tips.append(next_tip(self.tips[-1] if self.tips else None, term, text))
        self.terms.append(term)
        self.ends.append(end)

    def _end(self, n: int) -> int:
        return self.ends[n - 1] if n else 0

    def _cut(self, keep: int) -> None:
        """Move what follows the first ``keep`` records to a file beside the log."""
        start = self._end(keep)
        size = os.fstat(self.fd).st_size
        if size == start:
            return
        n = 0
        while (side := self.path.with_name(f"{self.path.name}.aside-{start}-{n}")).exists():
            n += 1
        with open(side, "xb") as f:
            f.write(os.pread(self.fd, size - start, start))
            f.flush()
            flush_fd(f.fileno(), self.level)
        _flush_dir(side, self.level)
        os.ftruncate(self.fd, start)
        flush_fd(self.fd, self.level)
        del self.terms[keep:], self.tips[keep:], self.ends[keep:]

    def _promise(self, term: int) -> None:
        new = self.promise_path.with_name(self.promise_path.name + ".new")
        with open(new, "w") as f:
            json.dump({"region": self.region, "term": term}, f)
            f.flush()
            flush_fd(f.fileno(), self.level)
        os.replace(new, self.promise_path)
        _flush_dir(self.promise_path, self.level)
        self.promised = term

    def state(self) -> dict[str, Any]:
        with self.lock:
            return self._state()

    def _state(self) -> dict[str, Any]:
        return {"region": self.region, "promised": self.promised, "length": len(self.tips), "last_term": self.terms[-1] if self.terms else 0,
                "tip": self.tips[-1] if self.tips else None, "quiet_s": round(time.monotonic() - self.heard, 3)}

    def promise(self, term: int) -> dict[str, Any]:
        with self._writing():
            if not may_promise(self.promised, term):
                return {"promised": self.promised, "refused": OLD}
            self._promise(term)
            self.heard = time.monotonic()
            return self._state()

    def _writing(self) -> _Writing:
        return _Writing(self)

    def store(self, term: int, at: int, before: str | None, records: Sequence[tuple[int, bytes]]) -> dict[str, Any]:
        new, tip = [], before
        for t, text in records:
            tip = next_tip(tip, t, text)
            new.append(tip)
        with self._writing():
            where = place(self.promised, self.tips, term, at, before, new)
            if isinstance(where, str):
                return {"promised": self.promised, "refused": where, "length": len(self.tips)}
            if term > self.promised:  # it was away when this decider took over
                self._promise(term)
            keep, skip = where
            if keep < len(self.tips):
                self._cut(keep)
            if records[skip:]:
                data = b""
                for t, text in records[skip:]:
                    data += frame(t.to_bytes(TERM, "big") + text)
                if os.write(self.fd, data) != len(data):
                    raise OSError("short write")
                flush_fd(self.fd, self.level)
                end = self._end(keep)
                for t, text in records[skip:]:
                    end += HEADER.size + TERM + len(text)
                    self._keep(t, text, end)
            self.heard = time.monotonic()
            return {"promised": self.promised, "held": at + len(records)}

    def read(self, after: int, term: int | None, before: str | None = None) -> dict[str, Any]:
        """Records for the decider that holds the promise ``term``, until somebody else does. Without
        a term they are for one that stands by: some may still lose their place."""
        with self.lock:
            if term is not None and term != self.promised:
                return {"promised": self.promised, "refused": OLD}
            if before is not None and not follows(self.tips, after, before):
                return {"promised": self.promised, "refused": GAP, "length": len(self.ends)}
            out, size, n = [], 0, after
            # small pages for one that stands by: the decider in charge waits for this lock
            while n < len(self.ends) and size < (PAGE_BYTES if term is not None else PAGE_BYTES // 8):
                start = self._end(n)
                body = os.pread(self.fd, self.ends[n] - start, start)[HEADER.size:]
                out.append([self.terms[n], body[TERM:].decode()])
                size += len(body)
                n += 1
            return {"promised": self.promised, "length": len(self.ends), "records": out}


class _Writing:
    """The lock, and: a keeper whose disk failed once says nothing more until it is restarted."""

    def __init__(self, keeper: Keeper) -> None:
        self.keeper = keeper

    def __enter__(self) -> None:
        self.keeper.lock.acquire()
        if self.keeper.failed:
            self.keeper.lock.release()
            raise OSError("this keeper's disk failed; restart it")

    def __exit__(self, kind: type[BaseException] | None, *_: object) -> None:
        if kind is not None:
            self.keeper.failed = True
        self.keeper.lock.release()


def _whole(v: Any) -> bool:
    return type(v) is int and 0 <= v < 1 << 63


def serve(keeper: Keeper, deciders: Mapping[str, str], host: str, port: int) -> Server:
    class Handler(JsonHandler):
        MAX_BODY = 1 << 26

        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/healthz":
                return self.answer(503 if keeper.failed else 200, {"ok": not keeper.failed})
            if caller(self.headers, deciders) is None:
                return self.answer(401, {"error": "a keeper token is needed"})
            if url.path == "/v1/state":
                return self.answer(200, keeper.state())
            query = urllib.parse.parse_qs(url.query)
            try:
                after, term = int(query["after"][0]), int(query["term"][0]) if "term" in query else None
            except (KeyError, ValueError):
                return self.answer(400, {"error": "after is needed, and term is a number"})
            if url.path != "/v1/records" or after < 0:
                return self.answer(404, {"error": "not found"})
            self._say(keeper.read(after, term, query.get("before", [None])[0]))

        def _say(self, doc: dict[str, Any]) -> None:
            self.answer(409 if "refused" in doc else 200, doc)

        def do_POST(self) -> None:
            if caller(self.headers, deciders) is None:
                self.close_connection = True
                return self.answer(401, {"error": "a keeper token is needed"})
            try:
                doc = self.body()
                if not isinstance(doc, dict) or doc["region"] != keeper.region or not _whole(doc["term"]):
                    raise ValueError(f"a call for {keeper.region} with a term is needed")
                if self.path == "/v1/promise":
                    return self._say(keeper.promise(doc["term"]))
                if self.path != "/v1/records":
                    return self.answer(404, {"error": "not found"})
                at, before = doc["at"], doc["before"]
                records = [(t, text.encode()) for t, text in doc["records"]]
                if not _whole(at) or (before is None) != (at == 0) or (before is not None and len(bytes.fromhex(before)) != 32):
                    raise ValueError("at and before do not fit")
                if any(not _whole(t) or t > doc["term"] for t, _ in records):
                    raise ValueError("a record from a later term")
            except (KeyError, ValueError, TypeError, AttributeError) as e:
                self.close_connection = True
                return self.answer(400, {"error": f"{type(e).__name__}: {e}"})
            except OSError as e:
                return self.answer(503, {"error": str(e)})
            try:
                self._say(keeper.store(doc["term"], at, before, records))
            except OSError as e:
                self.answer(503, {"error": str(e)})

    return Server((host, port), Handler)


def main() -> None:
    ap = argparse.ArgumentParser(description="Anumati keeper: one copy of a region's decisions")
    ap.add_argument("--region", required=True)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8097)
    a = ap.parse_args()
    deciders = tokens(os.environ.get("ANUMATI_KEEPER_TOKENS", ""))
    if not deciders:
        raise SystemExit("ANUMATI_KEEPER_TOKENS is empty: no decider could write")
    serve(Keeper(a.region, a.data), deciders, a.host, a.port).serve_forever()


if __name__ == "__main__":
    main()
