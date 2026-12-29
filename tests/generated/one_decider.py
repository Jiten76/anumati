"""Payments under constant failure, on real processes (decision 0027).

Run: PYTHONPATH=src:tests python3 tests/generated/one_decider.py [--seed N] [--seconds S]

Two deciders and three keepers, each with its own disk. Every link between them goes through a
switch that can be cut or can swallow what is sent. Six callers pay through two gateways, resend
what got no answer, and send back the last log they saw, as the real gateway does. Meanwhile
servers are killed, frozen, cut off and put back from old copies, at most one keeper away at a
time, so a majority always keeps its disk.

The judge shares no code with the servers: it reads the keepers' files itself and compares them
with what the callers were told.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
import shutil
import signal
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from test_decider_service import CAP, REGION, _http
from test_one_decider import DECIDERS, KEEPERS, Switched

AMOUNT = 40  # so that the limit fills late in a run, not at its start


def drive(d: Path, seed: int, seconds: float) -> dict[str, Any]:
    rng = random.Random(seed)
    r = Switched(d)
    answers: list[dict[str, Any]] = []
    faults: collections.Counter[str] = collections.Counter()
    seen: dict[int, dict[str, Any] | None] = {0: None, 1: None}
    lock = threading.Lock()
    done = threading.Event()

    def pay(gateway: int, key: str) -> str:
        with lock:
            mark = seen[gateway]
        for name in DECIDERS:
            asked = time.monotonic()
            why, log = r.pay(name, key, AMOUNT, mark)
            if why and log:
                with lock:
                    answers.append({"key": key, "why": why, "log": log, "seen": mark, "asked": asked, "got": time.monotonic()})
                    if seen[gateway] is None or log["length"] > seen[gateway]["length"]:  # type: ignore[index]
                        seen[gateway] = log
                return why
        return ""

    def caller(n: int) -> None:
        own, open_ones, i = random.Random(f"{seed}/{n}"), [], 0
        while not done.is_set():
            if open_ones and own.random() < 0.5:
                key = own.choice(open_ones)
            else:
                key, i = f"{n}-{i}", i + 1
            if pay(n % 2, key):
                open_ones = [k for k in open_ones if k != key]
            elif key not in open_ones:
                open_ones.append(key)
            time.sleep(own.uniform(0, 0.03))

    def in_charge(name: str) -> bool:
        try:
            return not _http(r.url(name, "/healthz"))[1].get("standby")
        except OSError:
            return False

    def supervise() -> None:
        while not done.is_set():
            for name in DECIDERS:
                if r.procs[name].poll() is not None and name not in held:
                    faults["a decider stopped itself"] += 1
                    r.run(name)
            time.sleep(0.1)

    held: set[str] = set()
    for k in KEEPERS:
        r.run(k)
    for x in DECIDERS:
        r.run(x)
    threading.Thread(target=supervise, daemon=True).start()
    callers = [threading.Thread(target=caller, args=(n,)) for n in range(6)]
    for t in callers:
        t.start()
    copies: dict[str, bytes] = {}
    kinds = ["kill decider", "freeze decider", "cut decider", "split", "mute link", "old disk", "kill keeper", "freeze keeper", "empty keeper"]
    order: list[str] = []
    end = time.monotonic() + seconds
    try:
        time.sleep(2)
        while time.monotonic() < end:
            if not order:
                order = rng.sample(kinds, len(kinds))
            kind = order.pop()
            faults[kind] += 1
            k = rng.choice(KEEPERS)
            x = next((n for n in DECIDERS if in_charge(n)), "a") if rng.random() < 0.8 else rng.choice(DECIDERS)
            log = r.d / x / f"{REGION}.log"
            if kind in ("kill decider", "old disk"):
                held.add(x)
                r.kill(x)
                if kind == "old disk" and x in copies:
                    log.write_bytes(copies[x])
                if log.exists():
                    copies[x] = log.read_bytes()
                time.sleep(rng.uniform(0, 3))
                r.run(x)
                held.discard(x)
            elif kind == "freeze decider" and r.procs[x].poll() is None:
                p = r.procs[x]
                p.send_signal(signal.SIGSTOP)
                time.sleep(rng.uniform(1, 5))
                p.send_signal(signal.SIGCONT)
            elif kind in ("cut decider", "split"):
                # split: one decider keeps one keeper and the other has the other two
                some = [(x, y) for y in KEEPERS]
                if kind == "split":
                    y = rng.choice(KEEPERS)
                    some = [(x, z) for z in KEEPERS if z != y] + [(z, y) for z in DECIDERS if z != x]
                for link in some:
                    r.switch[link].how = rng.choice(("cut", "mute"))
                time.sleep(rng.uniform(3, 5))  # long enough to be replaced
                for link in some:
                    r.switch[link].how = "open"
            elif kind == "mute link":
                r.switch[x, k].how = "mute"
                time.sleep(rng.uniform(1, 3))
                r.switch[x, k].how = "open"
            elif kind == "kill keeper":
                r.kill(k)
                time.sleep(rng.uniform(0, 3))
                r.run(k)
            elif kind == "freeze keeper":
                r.procs[k].send_signal(signal.SIGSTOP)
                time.sleep(rng.uniform(1, 3))
                r.procs[k].send_signal(signal.SIGCONT)
            elif kind == "empty keeper":
                r.kill(k)
                now = len(answers)
                give_up = time.monotonic() + 12
                while len(answers) < now + 20 and time.monotonic() < give_up:  # the others now hold everything
                    time.sleep(0.05)
                if len(answers) >= now + 20:
                    shutil.move(r.d / k, r.d / f"{k}-lost-{time.monotonic_ns()}")
                    faults["a keeper lost its disk"] += 1
                r.run(k)
            time.sleep(rng.uniform(0, 1.5))
        time.sleep(1)
        healed = time.monotonic()
        while not (why := pay(0, "last")) and time.monotonic() < healed + 20:
            time.sleep(0.05)
        back = time.monotonic() - healed
        done.set()
        for t in callers:
            t.join()
        time.sleep(1.5)  # the slowest keeper is filled
        errors = {n: (r.d / f"{n}.err").read_text() for n in (*DECIDERS, *KEEPERS)}
        return {"answers": answers, "faults": dict(faults), "back_s": round(back, 1) if why else None,
                "kept": {k: (r.d / k / f"{REGION}.kept").read_bytes() for k in KEEPERS},
                "took_over": sum(e.count("in charge of") for e in errors.values()), "errors": errors}
    finally:
        done.set()
        for p in r.procs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGKILL)
                p.wait()


def judge(run: dict[str, Any]) -> tuple[dict[str, list[Any]], dict[str, Any]]:
    broken: dict[str, list[Any]] = collections.defaultdict(list)
    logs = {}
    for k, data in run["kept"].items():
        off, out = 0, []
        while off < len(data):
            n = struct.unpack_from(">I", data, off)[0]
            out.append(data[off + 36 + 8:off + 36 + n])
            off += 36 + n
        logs[k] = out
    full = max(logs.values(), key=len)
    for k, log in logs.items():
        if full[:len(log)] != log:
            broken["the keepers hold different histories"].append(k)
    if sum(len(log) == len(full) for log in logs.values()) < 2:
        broken["no majority holds the whole log"].append({k: len(v) for k, v in logs.items()})
    marks, mark = [], b""
    for text in full:
        mark = hashlib.sha256(b"anumati.mark/0\x00" + mark + hashlib.sha256(text).digest()).digest()
        marks.append(mark.hex())
    receipts = [json.loads(t)["receipt"] for t in full]
    allowed = [x["action"]["action_id"] for x in receipts if x["decision"] == "allow"]
    spent = sum(x["action"]["amount_minor"] for x in receipts if x["decision"] == "allow")
    if len(set(allowed)) != len(allowed):
        broken["one payment allowed twice"].append([a for a, n in collections.Counter(allowed).items() if n > 1][:3])
    if spent > CAP:
        broken["the limit is exceeded"].append(spent)
    told = collections.Counter()
    for a in run["answers"]:
        n, m = a["log"]["length"], a["log"]["mark"]
        if n > len(marks) or marks[n - 1] != m:
            broken["an answer is based on another history"].append(a)
        if a["seen"] and a["seen"]["length"] >= n:
            broken["an answer ignores what its gateway had seen"].append(a)
        told[a["key"]] += a["why"] == "ok"
    if sum(told.values()) > len(allowed) or any(n > 1 for n in told.values()):
        broken["a caller was told yes for more than is on the log"].append(told.most_common(2))
    by_end = sorted(run["answers"], key=lambda a: a["got"])
    top, i = 0, 0
    for a in sorted(run["answers"], key=lambda a: a["asked"]):
        while i < len(by_end) and by_end[i]["got"] < a["asked"]:
            top, i = max(top, by_end[i]["log"]["length"]), i + 1
        if a["log"]["length"] <= top:
            broken["an answer ignores one given before it was asked for"].append([a, top])
    if run["back_s"] is None:
        broken["payments did not come back by themselves"].append(None)
    counts = {"answers": len(run["answers"]), "told_ok": sum(told.values()), "allowed": len(allowed), "log": len(full),
              "took_over": run["took_over"], "back_s": run["back_s"], "faults": run["faults"]}
    return dict(broken), counts


def attack(seed: int, seconds: float) -> tuple[dict[str, list[Any]], dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="one-decider-") as d:
        run = drive(Path(d), seed, seconds)
    broken, counts = judge(run)
    if broken:
        counts["errors"] = {n: e[-1500:] for n, e in run["errors"].items()}
    return broken, counts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=40)
    a = ap.parse_args()
    broken, counts = attack(a.seed, a.seconds)
    print(json.dumps({"seed": a.seed, "broken": {k: [len(v), str(v[0])[:400]] for k, v in broken.items()}, **counts}, indent=1))
    sys.exit(bool(broken))
