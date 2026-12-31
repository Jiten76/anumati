"""How long is a region without a decider when the one in charge is killed, and does that grow with the past?

    PYTHONPATH=src python3 tools/takeover_time.py --decisions 3000,100000 --beats 0,172800

Real processes on this computer: an authority, three keepers, two deciders. The keepers' logs and the
authority's record are filled before the start, as if the region had been running for long; 172,800 records
of the authority are one day. The decider that is not in charge gets the time it needs to be up to date,
which is measured too. Then the other is killed while calls come in, and the clock runs from the kill to
the first yes (decision 0032). Made-up agents, no money.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import machines_speed as m

from anumati.authority import now_us
from anumati.check import Policy, RegionState
from anumati.decider import load_grants
from anumati.decisionlog import HEADER, DecisionLog, frame
from anumati.harness import _receipt_body
from anumati.ids import derive_action_id
from anumati.keeper import TERM
from anumati.revocation import make_record

POLICY = json.loads((m.ROOT / "frozen/policy.json").read_text())


def action(named: dict[str, str], key: str, i: int) -> dict[str, Any]:
    who = f"agent:speed-{i % m.AGENTS}"
    return {"action_id": derive_action_id(who, f"{key}-{i}"), "by": who, "grant": named[f"g{i % m.AGENTS}"], "principal_account": m.HUMAN,
            "policy_version": "p1", "client_ts_us": now_us(), "rail": "order", "venue": "v", "instrument_class": "event_contract",
            "currency": "USD", "market": "M", "side": "buy", "quantity": 1, "amount_minor": 1}


def past(d: Path, named: dict[str, str], decisions: int, beats: int) -> None:
    """Fill the log and the authority's record."""
    policy, reg = Policy.from_frozen(POLICY), load_grants(d / "grants")
    state = RegionState(region=m.REGION, policy_versions={policy.version}, revocation_watermark_us=now_us())
    log, _ = DecisionLog.open(d / "past.log", state, reg, level="none")
    for at in range(0, decisions, 256):
        state.revocation_watermark_us = now_us()
        got = log.decide([(action(named, "past", i), now_us()) for i in range(at, min(at + 256, decisions))], state, reg, policy,
                         lambda *a: _receipt_body(*a, {**POLICY, "clock_source": "system-utc"}))
        assert all(r["decision"] == "allow" for r in got)
    log.close()
    term, data, off = (1).to_bytes(TERM, "big"), (d / "past.log").read_bytes(), 0
    with open(d / "past.kept", "wb") as f:
        while off < len(data):
            end = off + HEADER.size + HEADER.unpack_from(data, off)[0]
            f.write(frame(term + data[off + HEADER.size:end]))
            off = end
    for k in ("k0", "k1", "k2"):
        (d / k).mkdir()
        shutil.copyfile(d / "past.kept", d / k / f"{m.REGION}.kept")
        (d / k / f"{m.REGION}.promised").write_text(json.dumps({"region": m.REGION, "term": 1}))
    (d / "a").mkdir()
    (d / "past.log").rename(d / "a" / f"{m.REGION}.log")
    (d / "past.kept").unlink()
    (d / "authority").mkdir()
    begin = now_us() - beats * 500_000
    with open(d / "authority" / "rev.jsonl", "w") as out:
        for n in range(beats):
            out.write(json.dumps(make_record(n + 1, begin + n * 500_000, "heartbeat", None), sort_keys=True, separators=(",", ":")) + "\n")


def ask(port: int, path: str, doc: Any = None) -> tuple[int, dict[str, Any]]:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET" if doc is None else "POST", path, doc and json.dumps(doc), {"Authorization": "Bearer t", "Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read())
    except (OSError, http.client.HTTPException, ValueError):
        return 0, {}


def once(decisions: int, beats: int, wait: float) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        d, port, procs = Path(tmp), {}, {}
        m.grants(d / "grants")
        named = json.loads((d / "grants" / "names.txt").read_text())
        past(d, named, decisions, beats)
        for n in ("k0", "k1", "k2", "authority", "a", "b"):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port[n] = s.getsockname()[1]
        env = {**os.environ, "PYTHONPATH": str(m.ROOT / "src"), "ANUMATI_GATEWAY_TOKENS": "g=t", "ANUMATI_KEEPER_TOKENS": "d=t",
               "ANUMATI_KEEPER_TOKEN": "t", "ANUMATI_OPERATOR_TOKENS": "op=t"}
        keepers = ",".join(f"http://127.0.0.1:{port[k]}" for k in ("k0", "k1", "k2"))

        def run(n: str) -> None:
            (d / n).mkdir(exist_ok=True)
            kind = "keeper" if n[0] == "k" else "authority" if n == "authority" else "decider"
            more = {"authority": ["--file", str(d / n / "rev.jsonl")], "keeper": ["--region", m.REGION, "--data", str(d / n)],
                    "decider": ["--region", m.REGION, "--data", str(d / n), "--grants", str(d / "grants"), "--policy", str(m.ROOT / "frozen/policy.json"),
                                "--authority", f"http://127.0.0.1:{port['authority']}", "--keepers", keepers]}[kind]
            with open(d / f"{n}.err", "ab") as err:
                procs[n] = subprocess.Popen([sys.executable, "-m", f"anumati.{kind}", "--host", "127.0.0.1", "--port", str(port[n]), *more], env=env, stderr=err)

        def until(what: str, ready: Any, seconds: float) -> float:
            start = time.monotonic()
            while time.monotonic() - start < seconds:
                if ready():
                    return time.monotonic() - start
                time.sleep(0.05)
            raise SystemExit(f"{what}: not within {seconds:.0f} s\n" + "".join(f"{n}: {(d / f'{n}.err').read_text()[-600:]}\n" for n in procs))

        def pays(n: str, key: str) -> bool:
            status, doc = ask(port[n], "/v1/check", {"region": m.REGION, "action": action(named, key, 0), "seen": None})
            return status == 200 and doc["receipt"]["reason_code"] == "ok"

        try:
            for n in ("k0", "k1", "k2", "authority"):
                run(n)
                until(n, lambda n=n: ask(port[n], "/healthz")[0] == 200, 300)
            run("a")
            first = until("a pays", lambda: pays("a", f"a{time.monotonic()}"), 900)
            run("b")
            until("b stands by", lambda: ask(port["b"], "/healthz")[1].get("standby"), 60)
            begun, caught = time.monotonic(), None
            while time.monotonic() - begun < wait and caught is None:
                doc = ask(port["b"], "/healthz")[1]
                if doc.get("missing") == 0 and doc.get("withdrawals_read"):
                    caught = round(time.monotonic() - begun, 1)
                time.sleep(0.1)
            for i in range(20):
                assert pays("a", f"before-{i}")
            procs["a"].kill()
            took = until("b pays", lambda: pays("b", f"b{time.monotonic()}"), 900)
            again = ask(port["b"], "/v1/check", {"region": m.REGION, "action": action(named, "before-19", 0), "seen": None})[1]["receipt"]["reason_code"]
            assert again == "replayed", again
            return {"decisions": decisions, "records_of_the_authority": beats, "first_start_s": round(first, 1), "standby_up_to_date_after_s": caught,
                    "without_a_decider_s": round(took, 2)}
        finally:
            for p in procs.values():
                p.kill()
                p.wait()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--decisions", default="3000,30000")
    ap.add_argument("--beats", default="0")
    ap.add_argument("--wait", type=float, default=600, help="the longest that the one standing by may take to be up to date")
    a = ap.parse_args()
    for n, b in zip(a.decisions.split(","), (a.beats.split(",") * 99), strict=False):
        print(json.dumps(once(int(n), int(b), a.wait)), flush=True)


if __name__ == "__main__":
    main()
