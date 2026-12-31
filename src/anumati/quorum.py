"""The decider's side of the keepers (decision 0027): take charge, and secure every record.

The rules are in :mod:`anumati.quorum_rules`; the other side is :mod:`anumati.keeper`.

Taking charge: ask every keeper for a term nobody had before. With the promise of a majority,
continue from the fullest log among them. Any record an earlier decider released is in that log,
because its majority and this one share a keeper.

Standing by (decision 0032): read what a majority holds as it comes, so that little is missing when
this decider takes charge. What was read this way is a guess until then. It is used only if its tip, the
name of the whole log up to there, is also in the log that is continued; else all is read anew.

Securing: each keeper has its own thread, so a slow or lost one holds nobody up. An answer may
leave once a majority confirmed its record in this term. If no majority can be reached, the
decider waits, for as long as it takes, and answers nothing. If a keeper names a higher term,
another decider is in charge and this one stops for good (:class:`Replaced`).
"""

from __future__ import annotations

import http.client
import json
import secrets
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from anumati.keeper import next_tip
from anumati.quorum_rules import GAP, fullest, held_by_majority, majority, secured

TIMEOUT_S = 2.0
ALIVE_S = 0.4  # a sign of life at least this often
QUIET_S = 2.0  # a standby takes over when a majority has heard nothing for this long
BATCH = 512
_CONTEXT_BITS = 32


class Replaced(Exception):
    """Another decider is in charge of the region. This one must not answer again."""


class NoMajority(Exception):
    """Too few keepers answered. Nothing was decided; try again."""


class Link:
    """One kept-open connection to one keeper. Used by one thread at a time."""

    def __init__(self, url: str, token: str) -> None:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "http" or not u.hostname or not u.port:
            raise SystemExit(f"keeper {url!r}: http://host:port is needed")
        self.url, self.host, self.port = url, u.hostname, u.port
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        self.conn: http.client.HTTPConnection | None = None

    def ask(self, method: str, path: str, doc: Any = None) -> dict[str, Any]:
        """The keeper's answer (200, or 409 with why it refused). ``OSError`` for anything else:
        the keeper may or may not have acted, and asking again is safe."""
        try:
            if self.conn is None:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=TIMEOUT_S)
            self.conn.request(method, path, None if doc is None else json.dumps(doc, ensure_ascii=False).encode(), self.headers)
            r = self.conn.getresponse()
            body = r.read()
            if r.status not in (200, 409):
                raise OSError(f"{self.url} answered {r.status}: {body[:200]!r}")
            out = json.loads(body)
            if not isinstance(out, dict):
                raise OSError(f"{self.url} answered no object")
            return out
        except (OSError, http.client.HTTPException, ValueError) as e:
            self.close()
            raise e if isinstance(e, OSError) else OSError(f"{self.url}: {type(e).__name__}: {e}") from e

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None


class Quorum:
    def __init__(self, region: str, urls: list[str], token: str) -> None:
        if len(urls) < 3 or len(urls) % 2 == 0 or len(set(urls)) != len(urls):
            raise SystemExit("an odd number of different keepers is needed, three or more")
        self.region, self.token = region, token
        self.links = [Link(u, token) for u in urls]
        self.term = 0
        self.records: list[tuple[int, bytes]] = []
        self.tips: list[str] = []
        self.anew = 0  # how often what was read turned out not to be the region's log
        self.start = 0  # records before this one are from earlier terms
        self.held = [0] * len(urls)  # confirmed by each keeper in this term
        self.change = threading.Condition()
        self.sending = 0  # keepers may be sent this many
        self.replaced: str | None = None
        self.heard = [0.0] * len(urls)  # when the last request began that each keeper took from this decider

    # ---- before

    def _all(self, method: str, path: str, doc: Any = None) -> list[dict[str, Any] | None]:
        def one(link: Link) -> dict[str, Any] | None:
            try:
                return link.ask(method, path, doc)
            except OSError:
                return None

        with ThreadPoolExecutor(len(self.links)) as pool:
            return list(pool.map(one, self.links))

    def states(self) -> list[dict[str, Any] | None]:
        return self._all("GET", "/v1/state")

    def quiet(self, states: list[dict[str, Any] | None]) -> bool:
        """Has a majority heard from no decider for a while? Only a hint about when to try:
        taking over from a decider that is alive is safe, just a waste."""
        return sum(s is not None and s["quiet_s"] > QUIET_S for s in states) >= majority(len(self.links))

    def _read(self, i: int, more: str, upto: int) -> None:
        """One page from keeper ``i``, behind what is here. If its log is not the one read so far,
        all that was read is dropped, to be read anew."""
        n = len(self.records)
        page = self.links[i].ask("GET", f"/v1/records?after={n}{more}" + (f"&before={self.tips[-1]}" if n else ""))
        if "refused" in page:
            if page["refused"] != GAP:
                raise NoMajority("another decider is taking over")
            self.records, self.tips, self.anew = [], [], self.anew + 1
            return
        for term, text in page["records"][:upto - n]:
            self.records.append((term, text.encode()))
            self.tips.append(next_tip(self.tips[-1] if self.tips else None, *self.records[-1]))

    def behind(self, states: list[dict[str, Any] | None]) -> int:
        """How many records a majority holds that are not here."""
        return held_by_majority([s["length"] for s in states if s is not None and s["region"] == self.region], len(self.links)) - len(self.records)

    def keep_up(self, states: list[dict[str, Any] | None]) -> None:
        """Standing by: read one page."""
        there = [(i, s) for i, s in enumerate(states) if s is not None and s["region"] == self.region]
        i, _ = there[fullest([(s["last_term"], s["length"]) for _, s in there])]
        self._read(i, "", len(self.records) + self.behind(states))

    def take_charge(self) -> None:
        """After this ``records`` is the region's log. ``NoMajority`` if it did not work out this time."""
        states = [s for s in self.states() if s is not None]
        need = majority(len(self.links))
        if len(states) < need:
            raise NoMajority(f"{len(states)} of {len(self.links)} keepers answer")
        for s in states:
            if s["region"] != self.region:
                raise SystemExit(f"a keeper belongs to region {s['region']}")
        # The low bits are random, so two deciders that start at once ask for different terms.
        self.term = ((max(s["promised"] for s in states) >> _CONTEXT_BITS) + 1 << _CONTEXT_BITS) | secrets.randbits(_CONTEXT_BITS)
        said = self._all("POST", "/v1/promise", {"region": self.region, "term": self.term})
        got = [(i, s) for i, s in enumerate(said) if s is not None and "refused" not in s]
        if len(got) < need:
            raise NoMajority(f"{len(got)} of {len(self.links)} keepers promised")
        i, best = got[fullest([(s["last_term"], s["length"]) for _, s in got])]
        try:
            # asked even when nothing is missing: is what was read while standing by the beginning of its log?
            self._read(i, f"&term={self.term}", best["length"])
            while len(self.records) < best["length"]:
                self._read(i, f"&term={self.term}", best["length"])
        except OSError as e:
            raise NoMajority(str(e)) from e
        if (self.tips[-1] if self.tips else None) != best["tip"]:
            raise SystemExit(f"{self.links[i].url} gave records that are not the ones it named")
        self.start = len(self.records)

    def begin(self) -> None:
        self.sending = len(self.records)
        for n in range(len(self.links)):
            threading.Thread(target=self._follow, args=(n,), daemon=True, name=f"keeper-{n}").start()

    # ---- in charge

    def add(self, text: bytes) -> None:
        self.records.append((self.term, text))
        self.tips.append(next_tip(self.tips[-1] if self.tips else None, self.term, text))

    def send(self) -> None:
        with self.change:
            self.sending = len(self.records)
            self.change.notify_all()

    def secured(self) -> int:
        with self.change:
            return secured(self.held, len(self.links))

    def wait(self) -> None:
        """Return once everything added so far is secured. Raises :class:`Replaced`."""
        n = len(self.records)
        with self.change:
            while self.replaced is None and secured(self.held, len(self.links)) < n:
                self.change.wait(1.0)
            if self.replaced is not None:
                raise Replaced(self.replaced)

    def confirm(self) -> None:
        """Return once a majority took a request that began after this call: nobody had replaced this
        decider when it was made. For answers that write nothing. Raises :class:`Replaced`."""
        asked = time.monotonic()
        with self.change:
            while self.replaced is None and sum(h > asked for h in self.heard) < majority(len(self.links)):
                self.change.wait(1.0)
            if self.replaced is not None:
                raise Replaced(self.replaced)

    def _follow(self, k: int) -> None:
        link, at, back = self.links[k], self.start, 1
        down, met = False, False
        while True:
            with self.change:
                if self.replaced is not None:
                    return
                if met and self.held[k] >= self.sending:
                    self.change.wait(ALIVE_S)
                upto = min(self.sending, at + BATCH)
            began = time.monotonic()
            try:
                said = link.ask("POST", "/v1/records", {
                    "region": self.region, "term": self.term, "at": at, "before": self.tips[at - 1] if at else None,
                    "records": [[t, text.decode()] for t, text in self.records[at:upto]]})
            except OSError as e:
                if not down:
                    print(f"keeper lost: {e}", file=sys.stderr, flush=True)
                down = True
                time.sleep(0.2)
                continue
            if down:
                print(f"keeper back: {link.url}", file=sys.stderr, flush=True)
                down = False
            if said.get("refused") == GAP:
                has = int(said["length"])
                if has < self.held[k]:
                    print(f"KEEPER FORGOT: {link.url} confirmed {self.held[k]} records and has {has}. It is filled again; "
                          "find out why, two such keepers lose decisions", file=sys.stderr, flush=True)
                    with self.change:
                        self.held[k] = has
                at, back = max(0, min(has, at - back)), back * 2
                continue
            with self.change:
                if "refused" in said:
                    self.replaced = f"{link.url} has promised term {said['promised']}, this decider has {self.term}"
                else:
                    self.held[k], back = max(self.held[k], upto), 1
                    at, met = upto, True
                    self.heard[k] = began
                self.change.notify_all()
