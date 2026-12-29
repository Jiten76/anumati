"""Tells the notaries what a log holds, as it grows (decision 0030).

``ANUMATI_NOTARIES`` (URLs, comma separated) and ``ANUMATI_HERALD_TOKEN`` switch it on in the decider
and the revocation authority. Only hashes leave. Nothing waits for it: a notary that is away is told
later, and the audit names what was told too late. A notary that saw another log is reported on
standard error and never told anything else.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.request
from collections.abc import Callable

from anumati.notary import MOST

POLL_S = 0.25


class OtherLog(Exception):
    """This notary was shown another history under the same name."""


class Herald:
    def __init__(self, log: str, urls: list[str], token: str, digests: list[bytes], marks: list[str], ready: Callable[[], int]) -> None:
        """``ready`` says how many records are secured: only those are told."""
        self.log, self.token, self.digests, self.marks, self.ready = log, token, digests, marks, ready
        self.refused: dict[str, str] = {}
        for url in urls:
            threading.Thread(target=self._follow, args=(url,), daemon=True).start()

    def _ask(self, url: str, doc: object = None) -> dict[str, object]:
        body = None if doc is None else json.dumps(doc).encode()
        req = urllib.request.Request(url, body, {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            out: dict[str, object] = json.load(r)
            return out

    def _follow(self, url: str) -> None:
        at, quiet = -1, False
        while True:
            try:
                if at < 0:
                    said = self._ask(f"{url}/v1/last?log={self.log}")
                    at, mark = int(str(said["length"])), said["mark"]
                    if at > self.ready():  # not secured here yet, or this log is shorter than the one that was seen
                        if at > len(self.marks) and not quiet:
                            print(f"notary {url} saw {at} records of {self.log}, there are {len(self.marks)} here", file=sys.stderr, flush=True)
                            quiet = True
                        at = -1
                        time.sleep(POLL_S)
                        continue
                    if at and self.marks[at - 1] != mark:
                        raise OtherLog(f"record {at} here is not the one it saw")
                n = min(self.ready(), at + MOST)
                if n > at:
                    self._ask(f"{url}/v1/seen", {"log": self.log, "after": at, "mark": self.marks[at - 1] if at else "", "digests": [d.hex() for d in self.digests[at:n]]})
                    at = n
                    continue
                quiet = False
            except OtherLog as e:
                self.refused[url] = str(e)
                print(f"NOTARY {url} SAW ANOTHER {self.log}: {e}. Find out who changed it", file=sys.stderr, flush=True)
                return
            except Exception as e:  # away, or further than thought: ask again where it is
                if not quiet:
                    print(f"notary {url}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                at, quiet = -1, True
                time.sleep(1)
            time.sleep(POLL_S)


def from_env(log: str, digests: list[bytes], marks: list[str], ready: Callable[[], int]) -> Herald | None:
    urls = [u.strip().rstrip("/") for u in os.environ.get("ANUMATI_NOTARIES", "").split(",") if u.strip()]
    if not urls:
        print(f"no notaries are configured: whoever runs this can change {log} and nobody can tell", file=sys.stderr, flush=True)
        return None
    token = os.environ.get("ANUMATI_HERALD_TOKEN", "")
    if not token:
        raise SystemExit("ANUMATI_HERALD_TOKEN is needed with ANUMATI_NOTARIES")
    return Herald(log, urls, token, digests, marks, ready)
