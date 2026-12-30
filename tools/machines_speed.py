"""How fast Anumati answers when separate machines must agree (docs/speed-between-machines.md).

    PYTHONPATH=src python3 tools/machines_speed.py here            # try-out: every part on this computer
    PYTHONPATH=src python3 tools/machines_speed.py grants DIR      # permissions for the test, one file
    PYTHONPATH=src python3 tools/machines_speed.py load ...        # on the load machine
    PYTHONPATH=src python3 tools/machines_speed.py kept ANSWERS FILE FILE FILE   # the keepers' own files

Calls start on a clock, whether or not earlier ones came back, and the time counts from when a call was
due. So a slow decider shows as slow answers and does not quietly lower the rate. Made-up agents, no money.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import http.client
import json
import math
import multiprocessing as mp
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any

from anumati.adapters.runner import grants_doc
from anumati.authority import now_us
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.ids import derive_action_id
from anumati.keeper import HEADER, TERM

ROOT = Path(__file__).resolve().parents[1]
REGION, HUMAN, AGENTS = "r01", "human:speed-owner", 64
CAP = 10**12
RATES = (50, 100, 200, 400, 800, 1600)
# the rule, written before the first run on separate machines
LIMIT_P99_MS, LIMIT_P999_MS, LATE_MS = 100.0, 500.0, 20.0


def grants(out: Path) -> None:
    reg, named, now = Registry(), {}, now_us()
    for p in (HUMAN, *(f"agent:speed-{i}" for i in range(AGENTS))):
        reg.add_key(p, harness_private_key(p).public_key())
    for i in range(AGENTS):
        named[f"g{i}"] = reg.add(sign_grant({
            "grantor": HUMAN, "grantee": f"agent:speed-{i}", "parent": None, "rails": ["order"], "nonce": f"speed-{i}",
            "scope": {"order": {"instrument_classes": ["event_contract"], "sides": ["buy"], "venues": ["v"], "market_caps_minor": {"M": CAP}}},
            "limits": {"notional_cap_minor": CAP, "per_action_cap_minor": 10_000, "velocity": {"max_actions": 10**9, "per_seconds": 3600}},
            "region_shares_minor": {REGION: CAP}, "not_before_us": now - 60_000_000, "expires_us": now + 86_400_000_000}, harness_private_key(HUMAN)))
    out.mkdir(parents=True, exist_ok=True)
    (out / "speed.json").write_text(json.dumps(grants_doc(reg, named)))
    (out / "names.txt").write_text(json.dumps(named))


def percentile(sorted_ms: list[float], p: float) -> float:
    return round(sorted_ms[min(len(sorted_ms) - 1, math.ceil(p * len(sorted_ms)) - 1)], 2) if sorted_ms else math.nan


def worker(n: int, of: int, a: argparse.Namespace, named: dict[str, str], start: float, out: Any) -> None:
    """Every ``of``-th call, from as many threads as may be waiting at once."""
    urls = [urllib.parse.urlsplit(u) for u in a.url.split(",")]
    slots, lock, rows = iter(range(n, int(a.rate * a.seconds), of)), threading.Lock(), []
    best = [0]  # the decider that answered last
    seen: list[Any] = [None]

    def one() -> None:
        links: dict[int, http.client.HTTPConnection] = {}
        while True:
            with lock:
                i = next(slots, None)
            if i is None:
                return
            due = start + i / a.rate
            if (wait := due - time.time()) > 0:
                time.sleep(wait)
            left = time.time()
            agent = f"agent:speed-{i % AGENTS}"
            action = {"action_id": derive_action_id(agent, f"{a.name}-{i}"), "by": agent, "grant": named[f"g{i % AGENTS}"],
                      "principal_account": HUMAN, "policy_version": "p1", "client_ts_us": now_us(), "rail": "order", "venue": "v",
                      "instrument_class": "event_contract", "currency": "USD", "market": "M", "side": "buy", "quantity": 1, "amount_minor": 1}
            why, tries = "no answer", 0
            while time.time() < due + a.patience:
                at = best[0]
                tries += 1
                action["client_ts_us"] = now_us()  # as the gateway does: every attempt has the time it is made
                try:
                    if at not in links:
                        links[at] = http.client.HTTPConnection(urls[at].hostname or "", urls[at].port, timeout=a.patience)
                    links[at].request("POST", "/v1/check", json.dumps({"region": REGION, "action": action, "seen": seen[0]}),
                                      {"Authorization": f"Bearer {a.token}", "Content-Type": "application/json"})
                    r = links[at].getresponse()
                    doc = json.loads(r.read())
                    if r.status == 200:
                        why = doc["receipt"]["reason_code"] if doc["receipt"] else "empty"
                        # an answer that was lost and asked for again: the first yes, not a second one
                        if why == "replayed" and doc.get("earlier"):
                            why = "ok"
                        seen[0] = doc["log"]
                        break
                    why = f"{r.status}"
                    if r.status != 503:
                        break
                except (OSError, http.client.HTTPException, ValueError) as e:
                    links.pop(at).close() if at in links else None
                    why = type(e).__name__
                if len(urls) > 1 and best[0] == at:
                    best[0] = (at + 1) % len(urls)
                time.sleep(0.05)
            rows.append((due, (left - due) * 1000, (time.time() - due) * 1000, why, action["action_id"], tries))

    threads = [threading.Thread(target=one) for _ in range(a.threads)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    out.put(rows)


class Empty(asyncio.Protocol):
    """Says yes to everything at once: what the load machine can do by itself."""

    SAY = json.dumps({"receipt": {"reason_code": "ok"}, "log": None}).encode()

    def connection_made(self, transport: Any) -> None:
        self.out, self.buf = transport, b""

    def data_received(self, data: bytes) -> None:
        self.buf += data
        while (end := self.buf.find(b"\r\n\r\n")) >= 0:
            size = int(self.buf[:end].lower().split(b"content-length:")[1].split(b"\r\n")[0])
            if len(self.buf) < end + 4 + size:
                return
            self.buf = self.buf[end + 4 + size:]
            self.out.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(self.SAY) + self.SAY)


def empty(port: int) -> None:
    async def run() -> None:
        await (await asyncio.get_running_loop().create_server(Empty, "127.0.0.1", port, backlog=1024)).serve_forever()
    asyncio.run(run())


def once(a: argparse.Namespace, named: dict[str, str]) -> dict[str, Any]:
    out: Any = mp.Queue()
    start = time.time() + 1.5
    procs = [mp.Process(target=worker, args=(n, a.processes, a, named, start, out)) for n in range(a.processes)]
    [p.start() for p in procs]
    rows = [r for _ in procs for r in out.get()]
    [p.join() for p in procs]
    ms, late = sorted(r[2] for r in rows), sorted(r[1] for r in rows)
    why = Counter(r[3] for r in rows)
    if a.answers:
        with open(a.answers, "a") as f:
            f.writelines(f"{r[4]} {r[3]}\n" for r in rows)
    broke = [f"{sum(why.values()) - why['ok']} of {len(rows)} were no yes"] if set(why) - {"ok"} else []
    broke += [f"{name} {v} ms, limit {limit:g}" for name, v, limit in (("p99", percentile(ms, .99), LIMIT_P99_MS),
              ("p99.9", percentile(ms, .999), LIMIT_P999_MS)) if v > limit]
    measured = percentile(late, .99) <= LATE_MS
    return {"name": a.name, "rate": a.rate, "calls": len(rows), "answers": dict(why), "asked_twice": sum(r[5] > 1 for r in rows),
            "p50_ms": percentile(ms, .5), "p99_ms": percentile(ms, .99), "p999_ms": percentile(ms, .999), "slowest_ms": round(ms[-1], 1),
            "done_per_s": round(len(rows) / (max(r[0] + r[2] / 1000 for r in rows) - start), 1), "generator_late_p99_ms": percentile(late, .99),
            "passed": (not broke) if measured else None, "broke": broke if measured else [*broke, "the generator was late: not a measurement of Anumati"]}


def steps(a: argparse.Namespace, named: dict[str, str], tag: str, rates: tuple[int, ...] = RATES) -> int:
    """Each rate ``a.times`` times, upwards. The highest at which every run passed."""
    best = 0
    for rate in rates:
        a.rate, runs = rate, []
        for n in range(a.times):
            for again in ("", "-again", "-again-2"):  # only when the load machine itself was late: that measured nothing
                a.name = f"{tag}-{rate}-{n}{again}"
                run = once(a, named)
                print(json.dumps(run), flush=True)
                if run["passed"] is not None or a.once:
                    break
            runs.append(run)
        if not all(r["passed"] for r in runs):
            break
        best = rate
    print(json.dumps({"tag": tag, "highest_rate_where_every_run_passed": best}), flush=True)
    return best


def kept(answers: Path, files: list[Path]) -> list[str]:
    """What the keepers' own files say about the answers the load machine was given."""
    held = []
    for path in files:
        data, off, ids = path.read_bytes(), 0, Counter()
        while off < len(data):
            length, _ = HEADER.unpack_from(data, off)
            r = json.loads(data[off + HEADER.size + TERM:off + HEADER.size + length])["receipt"]
            off += HEADER.size + length
            if r["decision"] == "allow":
                ids[r["action"]["action_id"]] += 1
        held.append(ids)
    yes = [line.split()[0] for line in answers.read_text().splitlines() if line.endswith(" ok")]
    need, wrong = len(files) // 2 + 1, []
    if len(set(yes)) != len(yes):
        wrong.append("one call was counted twice")
    if missing := sum(sum(i in h for h in held) < need for i in yes):
        wrong.append(f"{missing} of {len(yes)} yeses are not held by {need} keepers")
    if twice := sum(n > 1 for h in held for n in h.values()):
        wrong.append(f"{twice} payments were allowed twice")
    print(json.dumps({"yes_answers": len(yes), "in_the_keepers": [len(h) for h in held], "wrong": wrong,
                      "files": [hashlib.sha256(p.read_bytes()).hexdigest()[:16] for p in files]}), flush=True)
    return wrong


def in_charge(urls: list[str]) -> int:
    """Which decider decides now; -1 for none."""
    for n, u in enumerate(urls):
        try:
            c = http.client.HTTPConnection(urllib.parse.urlsplit(u).netloc, timeout=2)
            c.request("GET", "/healthz")
            r = c.getresponse()
            doc = json.loads(r.read())
            if r.status == 200 and not doc.get("standby"):
                return n
        except (OSError, http.client.HTTPException, ValueError):
            pass
    return -1


def here(a: argparse.Namespace) -> int:
    """Everything on one computer. It shows that the test works. Its times are not a result."""
    with tempfile.TemporaryDirectory() as tmp:
        d, procs = Path(tmp), {}
        grants(d / "grants")
        named = json.loads((d / "grants" / "names.txt").read_text())
        names = ("k0", "k1", "k2", "authority", "a", "b", "alone")
        port = {}
        for n in (*names, "empty"):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port[n] = s.getsockname()[1]
        gw, k = secrets.token_hex(8), secrets.token_hex(8)
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANUMATI_GATEWAY_TOKENS": f"load={gw}", "ANUMATI_KEEPER_TOKENS": f"d={k}",
               "ANUMATI_KEEPER_TOKEN": k, "ANUMATI_OPERATOR_TOKENS": f"op={secrets.token_hex(8)}"}
        url = {n: f"http://127.0.0.1:{p}" for n, p in port.items()}

        def run(n: str) -> None:
            (d / n).mkdir(exist_ok=True)
            kind = "keeper" if n[0] == "k" else "authority" if n == "authority" else "decider"
            more = {"keeper": ["--region", REGION, "--data", str(d / n)], "authority": ["--file", str(d / n / "rev.jsonl")],
                    "decider": ["--region", REGION, "--data", str(d / n), "--grants", str(d / "grants"), "--policy", str(ROOT / "frozen/policy.json"),
                                "--authority", url["authority"], *(["--keepers", ",".join(url[x] for x in names[:3])] if n != "alone" else [])]}[kind]
            procs[n] = subprocess.Popen([sys.executable, "-m", f"anumati.{kind}", "--host", "127.0.0.1", "--port", str(port[n]), *more],
                                        env=env, stderr=open(d / f"{n}.err", "ab"))

        def ready(n: str) -> None:
            for _ in range(300):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port[n], timeout=2)
                    c.request("GET", "/healthz")
                    r = c.getresponse()
                    if json.loads(r.read()).get("ok") and r.status == 200:
                        return
                except (OSError, http.client.HTTPException, ValueError):
                    pass
                time.sleep(0.1)
            raise SystemExit(f"{n} did not start: {(d / f'{n}.err').read_text()[-1500:]}")

        try:
            for n in names:
                run(n)
                ready(n)
            while in_charge([url["a"], url["b"]]) < 0:
                time.sleep(0.1)
            a.token, a.answers = gw, None
            target = mp.Process(target=empty, args=(port["empty"],), daemon=True)
            target.start()
            a.url = url["empty"]
            time.sleep(1)
            steps(a, named, "empty", a.rates)
            a.url, a.answers = f"{url['a']},{url['b']}", str(d / "answers")
            steps(a, named, "three-keepers", a.rates)
            a.url, a.answers = url["alone"], None
            steps(a, named, "one-machine", a.rates)
            a.url, a.answers, a.rate, a.name, a.patience = f"{url['a']},{url['b']}", str(d / "answers"), a.rates[0], "killed", 30.0
            a.seconds = max(a.seconds, 15.0)
            first = in_charge([url["a"], url["b"]])
            threading.Timer(1.5 + a.seconds / 3, procs["ab"[first]].kill).start()
            lost = once(a, named)
            after = in_charge([url["a"], url["b"]])
            taken_over = set(lost["answers"]) == {"ok"} and after == 1 - first
            print(json.dumps({**lost, "passed": taken_over, "broke": [], "in_charge": ["ab"[first], after if after < 0 else "ab"[after]],
                              "longest_wait_when_the_decider_died_ms": lost["slowest_ms"]}), flush=True)
            time.sleep(1)
            wrong = kept(d / "answers", [d / x / f"{REGION}.kept" for x in names[:3]])
            return 1 if wrong or not taken_over else 0
        finally:
            for p in procs.values():
                p.kill()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    sub.add_parser("grants").add_argument("out", type=Path)
    sub.add_parser("in-charge").add_argument("urls")
    kp = sub.add_parser("kept")
    kp.add_argument("answers", type=Path)
    kp.add_argument("files", type=Path, nargs="+")
    for name in ("here", "load"):
        p = sub.add_parser(name)
        p.add_argument("--seconds", type=float, default=5 if name == "here" else 60)
        p.add_argument("--times", type=int, default=1 if name == "here" else 3)
        p.add_argument("--rates", type=lambda s: tuple(int(x) for x in s.split(",")), default=(50, 100) if name == "here" else RATES)
        p.add_argument("--processes", type=int, default=4 if name == "here" else 8)
        p.add_argument("--threads", type=int, default=16 if name == "here" else 32)
        p.add_argument("--patience", type=float, default=10.0)
        p.add_argument("--once", action="store_true", help="never repeat a run: for the one in which a decider is killed")
        if name == "load":
            p.add_argument("--url", help="the deciders, comma separated; without it, the load machine's own limit")
            p.add_argument("--names", type=Path, required=True, help="names.txt from 'grants'")
            p.add_argument("--tag", required=True)
            p.add_argument("--answers")
    a = ap.parse_args()
    if a.what == "grants":
        grants(a.out)
        return 0
    if a.what == "in-charge":
        print(in_charge(a.urls.split(",")))
        return 0
    if a.what == "kept":
        return 1 if kept(a.answers, a.files) else 0
    if a.what == "here":
        return here(a)
    a.token = os.environ.get("SPEED_TOKEN", "")
    if not a.url:
        mp.Process(target=empty, args=(18999,), daemon=True).start()
        a.url = "http://127.0.0.1:18999"
        time.sleep(1)
    steps(a, json.loads(a.names.read_text()), a.tag, a.rates)
    return 0


if __name__ == "__main__":
    sys.exit(main())
