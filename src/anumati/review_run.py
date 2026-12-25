"""The M15 run: the review page driven over HTTP, and the same page for a person to try.

    PYTHONPATH=src python -m anumati.review_run            # make review: every frozen case
    PYTHONPATH=src python -m anumati.review_run --token    # the same with keys in a SoftHSM token (docs/custody.md)
    PYTHONPATH=src python -m anumati.review_run --serve    # make review-page: open it in a browser

Processes: the twelve simulated regions, a signer for the person's grants that wants the PIN each time, a
signer for revocations, and this one, which serves the page and plays the person's browser. Without
``--token`` the signers hold throwaway keys in memory, so the run needs nothing installed. Every case in
``expectations/review.json`` must come out as frozen. People, agents and amounts are synthetic.
"""

from __future__ import annotations

import argparse
import copy
import gzip
import http.client
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from anumati import custody as C
from anumati import handoff, second_line
from anumati.adapters import cards_run
from anumati.adapters.runner import run as run_venue
from anumati.canonical import leaf_hash
from anumati.fleet import Fleet
from anumati.grants import Grant, harness_private_key, sign_grant, signature_ok
from anumati.harness import load_frozen
from anumati.ids import derive_action_id
from anumati.limits import REGIONS
from anumati.review import Desk
from anumati.review_web import HEADERS, Web

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "anumati.review-run/0"
EXPECTED = ROOT / "expectations" / "review.json"
PERSON, AGENT = "human:demo-owner", "agent:demo-buyer"
ABOUT = "Practice desk. Simulated regions, made-up agents, throwaway keys. No real money."


# ---------------------------------------------------------------- signers

class _Key:
    """A throwaway key in the signer's memory, where the token would be."""

    def __init__(self, seed: str) -> None:
        self.key, self.started = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)), False
        self.public_hex = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def mark_started(self) -> None:
        self.started = True

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data)


def signer(role: str, journal: Path, sock: Path, weaken: str | None) -> int:
    from anumati import signer as S

    q = json.loads(sys.stdin.readline())
    key = _Key(q["seed"])
    s = S.Signer(role, key, S.Journal(journal, role, key, init=not journal.exists()), weaken, pin=q["pin"])
    server = S.Server(sock, s)
    print("READY", flush=True)
    server.serve_forever()
    return 4


class Memory:
    """The two signers with throwaway keys. The same calls as ``custody_run.Site``."""

    def __init__(self, base: Path, sockets: Path) -> None:
        self.base, self.sockets = base, sockets
        base.mkdir(parents=True)
        self.seeds, self.pins, self.live = dict[str, str](), dict[str, str](), list[subprocess.Popen[str]]()

    def create(self, role: str) -> None:
        self.seeds[role], self.pins[role] = secrets.token_hex(32), f"{secrets.randbelow(10**6):06d}"

    def start(self, role: str, *, init: bool = False, weaken: str | None = None, ask_pin: bool = False) -> tuple[subprocess.Popen[str] | None, str]:
        args = ["--signer", role, "--journal", str(self.base / f"{role}.journal"), "--socket", str(self.sockets / f"{role}.sock"), *(["--weaken", weaken] if weaken else [])]
        p = subprocess.Popen([sys.executable, "-m", "anumati.review_run", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                             env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT / "src")})
        assert p.stdin and p.stdout
        p.stdin.write(json.dumps({"seed": self.seeds[role], "pin": self.pins[role] if ask_pin else None}) + "\n")
        p.stdin.close()
        if not p.stdout.readline().startswith("READY"):
            return None, "it did not start"
        self.live.append(p)
        return p, ""

    def kill(self, p: subprocess.Popen[str]) -> None:
        p.send_signal(signal.SIGKILL)
        p.wait(timeout=20)
        if p.stdout:
            p.stdout.close()
        self.live.remove(p)

    def key(self, role: str) -> C.RemoteKey:
        return C.RemoteKey(self.sockets / f"{role}.sock", _Key(self.seeds[role]).public_hex)


def make_site(base: Path, sockets: Path, token: bool) -> Any:
    if token:
        from anumati.custody_run import Site
        return Site(base, sockets)
    return Memory(base, sockets)


# ---------------------------------------------------------------- a browser, near enough

class Look(HTMLParser):
    """What a page says and offers: its text, its table cells, its forms, its elements."""

    def __init__(self, page: str) -> None:
        super().__init__(convert_charrefs=True)
        self.text, self.cells, self.forms, self.tags, self.links = "", list[str](), list[dict[str, str]](), list[str](), list[str]()
        self._skip = self._cell = False
        self.feed(page)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        self.tags.append(tag)
        self.links += [a[k] for k in ("href", "src", "action") if k in a]
        if tag in ("style", "title"):
            self._skip = True
        elif tag == "td":
            self.cells.append("")
            self._cell = True
        elif tag == "form":
            self.forms.append({"": a.get("action", "")})
        elif tag == "input" and self.forms:
            self.forms[-1][a.get("name", "")] = a.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("style", "title"):
            self._skip = False
        elif tag == "td":
            self._cell = False

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.text += data
            if self._cell:
                self.cells[-1] += data

    def form(self, action: str) -> dict[str, str] | None:
        return next(({k: v for k, v in f.items() if k} for f in self.forms if f[""] == action), None)


class Browser:
    seen: list[tuple[str, dict[str, str], str]] = []  # every answer any browser of this run got

    def __init__(self, web: Web) -> None:
        self.web, self.cookie = web, ""

    def ask(self, method: str, path: str, form: dict[str, str] | None = None, headers: dict[str, str | None] | None = None) -> tuple[int, str, dict[str, str]]:
        """One request. A header given as None is left out."""
        h: dict[str, str | None] = {"Host": self.web.origin.removeprefix("http://"), "Cookie": self.cookie or None}
        body = urlencode(form) if form is not None else None
        if method == "POST":
            h |= {"Origin": self.web.origin, "Content-Type": "application/x-www-form-urlencoded", "Content-Length": str(len(body or ""))}
        h |= headers or {}
        c = http.client.HTTPConnection("127.0.0.1", self.web.server_address[1], timeout=20)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            if v is not None:
                c.putheader(k, v)
        c.endheaders((body or "").encode())
        r = c.getresponse()
        page = r.read().decode()
        got = {k: v for k, v in r.getheaders()}
        c.close()
        self.seen.append((path, got, page))
        return r.status, page, got

    def get(self, path: str) -> Look:
        return Look(self.ask("GET", path)[1])

    def submit(self, action: str, form: dict[str, str]) -> tuple[int, Look]:
        """Send a form and follow where it leads, as a browser would."""
        status, page, h = self.ask("POST", action, form)
        return (status, self.get(h["Location"])) if status == 303 else (status, Look(page))

    def open(self) -> bool:
        path = self.web.link.removeprefix(self.web.origin)
        if self.ask("GET", path)[0] != 200:
            return False
        status, _, h = self.ask("POST", path, {"open": "yes"})
        self.cookie = h.get("Set-Cookie", "").split(";")[0]
        return status == 303

    def approve(self, h: str, pin: str) -> tuple[int, Look]:
        """Read the request's page, then press its button. Without a button, ask anyway."""
        form = self.get(f"/request/{h}").form("/approve") or {"token": self.web.token, "grant": h}
        return self.submit("/approve", {**form, "pin": pin})

    def revoke(self, h: str) -> tuple[int, Look]:
        form = self.get(f"/grant/{h}/revoke").form("/revoke") or {"token": self.web.token, "grant": h}
        return self.submit("/revoke", form)


# ---------------------------------------------------------------- one desk

def body(own_nonce: str, fleet: Fleet, **change: Any) -> dict[str, Any]:
    now = fleet.now_us()
    return {"grantor": PERSON, "grantee": AGENT, "parent": None, "rails": ["order"],
            "scope": {"order": {"instrument_classes": ["us_equity"], "sides": ["buy"], "venues": ["sim"]}},
            "limits": {"notional_cap_minor": 50_000, "per_action_cap_minor": 5_000, "velocity": {"max_actions": 1_000, "per_seconds": 3600}},
            "region_shares_minor": dict.fromkeys(REGIONS, 4_000), "nonce": own_nonce,
            "not_before_us": now - 60_000_000, "expires_us": now + 7200_000_000} | change


class Room:
    """A desk being served, with a browser open at it."""

    n = 0

    def __init__(self, base: Path, fleet: Fleet, site: Any, runs: list[Path] | None = None, weaken: str | None = None) -> None:
        Room.n += 1
        self.folder, self.fleet, self.site = base / f"desk-{Room.n}-{weaken or 'honest'}", fleet, site
        self.desk = Desk(self.folder, PERSON, site.key("human"), fleet, runs, weaken)
        self.web = Web(self.desk, ABOUT, self.folder / "page.jsonl")
        self.link_key = self.web.key or ""
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.browser = Browser(self.web)
        self.opened = self.browser.open()
        self.pin = site.pins["human"]

    def request(self, name: str, **change: Any) -> tuple[Path, str]:
        b = body(f"{self.folder.name}-{name}", self.fleet, **change)
        p = self.desk.requests_dir / f"{name}.json"
        p.write_text(json.dumps(b))
        return p, leaf_hash(b)

    def files(self) -> dict[str, bytes]:
        """Everything the desk has kept or sent, to compare before and after. The page's own log is left out."""
        out = {str(p.relative_to(self.folder)): p.read_bytes() for p in self.folder.rglob("*") if p.is_file() and p.name != "page.jsonl"}
        return out | {"revoked": repr(sorted(self.desk.revoked)).encode(), "rejected": repr(sorted(self.desk.rejected)).encode()}

    def signed(self) -> int:
        return len(list(self.desk.grants_dir.iterdir()))

    def close(self) -> None:
        self.web.shutdown()
        self.web.server_close()


ACTIONS = iter(range(10**9))


def action(grant: str, by: str = AGENT, amount: int = 1) -> dict[str, Any]:
    return {"action_id": derive_action_id(by, f"review-{next(ACTIONS)}"), "by": by, "grant": grant, "principal_account": PERSON, "policy_version": "p1",
            "rail": "order", "venue": "sim", "instrument_class": "us_equity", "side": "buy", "quantity": 1, "currency": "USD", "amount_minor": amount}


def everywhere(fleet: Fleet, grant: str, by: str = AGENT) -> dict[str, str]:
    """Try one action in every region. Region -> reason."""
    asked = {r: action(grant, by) for r in fleet.regions}
    for r, a in asked.items():
        fleet.decide(r, a)
    return dict(zip(asked, (x["reason_code"] for x in fleet.answers([a["action_id"] for a in asked.values()])), strict=True))


# ---------------------------------------------------------------- checks used on the honest page and on the broken ones

def text_is_text(room: Room) -> bool:  # P07
    odd = "agent:<b id=x>demo</b>\u202eevil\u200b-\u0430"
    p, h = room.request("odd", grantee=odd)
    status, raw, _ = room.browser.ask("GET", f"/request/{h}")
    front = room.browser.get("/")
    p.rename(p.with_suffix(".seen"))
    page = Look(raw)
    ok = status == 200 and "b id=x" not in raw.replace("&lt;b id=x&gt;", "") and "\u202e" not in raw and "\u200b" not in raw
    return ok and all("agent:<b id=x>demo</b>[U+202E]evil[U+200B]-\u0430 [U+0430]" in x.text for x in (page, front))


def needs_the_pin(room: Room) -> bool:  # P09
    _, h = room.request("pin")
    before = room.signed()
    wrong = "0" * len(room.pin) if set(room.pin) != {"0"} else "1" * len(room.pin)
    a, b = room.browser.approve(h, wrong), room.browser.approve(h, "")
    return a[0] == b[0] == 409 and "Nothing was signed" in a[1].text and "Nothing was signed" in b[1].text and room.signed() == before and h not in room.desk.registry.grants


def signs_what_it_showed(room: Room) -> bool:  # P11
    p, h = room.request("swap")
    form = room.browser.get(f"/request/{h}").form("/approve") or {}
    before = room.signed()
    b = body(f"{room.folder.name}-swap", room.fleet, limits={"notional_cap_minor": 10**9, "per_action_cap_minor": 10**9, "velocity": {"max_actions": 1000, "per_seconds": 3600}})
    p.write_text(json.dumps(b))
    status, page = room.browser.submit("/approve", {**form, "pin": room.pin})
    ok = bool(form) and status == 409 and "changed or gone" in page.text and room.signed() == before
    return ok and room.browser.approve(leaf_hash(b), room.pin)[0] == 303  # shown at last, it can be


def only_its_own_forms(room: Room) -> bool:  # P25
    _, h = room.request("forms")
    form = {**(room.browser.get(f"/request/{h}").form("/approve") or {}), "pin": room.pin}
    before = room.files()
    port = room.web.server_address[1]
    said = [room.browser.ask("POST", path, form, {"Origin": o})[0] for path in ("/approve", "/reject", "/revoke")
            for o in ("https://evil.example", "null", None, f"http://127.0.0.1:{port + 1}", f"http://localhost:{port}", f"http://127.0.0.1:{port}.evil.example")]
    return set(said) == {403} and room.files() == before


def names_the_missing_region(room: Room) -> bool:  # P19
    h = approved(room, "cut")
    room.fleet.cut("r07")
    try:
        cut_at = time.monotonic()
        status, page = room.browser.revoke(h)
        ok = status == 303 and "Not confirmed by r07" in page.text and "All 12 regions confirmed" not in page.text
        time.sleep(max(0.0, cut_at + 2.4 - time.monotonic()))
        got = everywhere(room.fleet, h)
        ok &= got.pop("r07") == "stale_revocation_view" and set(got.values()) == {"revoked"}
    finally:
        room.fleet.heal("r07")
    room.fleet.wait(room.desk.revoked[h]["record"]["body"]["seq"], 5)
    return ok and "All 12 regions confirmed" in room.browser.get(f"/grant/{h}").text


def every_receipt_checked(room: Room, spoiled: dict[int, str], run: int) -> bool:  # P04
    ok = all("Do not rely on this receipt" in room.browser.get(f"/run/{run}/receipt/{n}").text for n in spoiled)
    return ok and proof_marks(room, run) == {n for n in range(len(room.desk.runs()[run].receipts)) if n not in spoiled}


def proof_marks(room: Room, run: int) -> set[int]:
    """Read every page of a run's receipts. The positions marked proven."""
    out, start, total = set(), 0, len(handoff.load_run(room.desk.run_paths[run])["receipts"])
    while start < total:
        page = room.browser.get(f"/run/{run}?start={start}")
        rows = [x for x in page.links if "/receipt/" in x]
        marks = [c for c in page.cells if c in ("Proven", "Not proven")]
        if not rows or len(rows) != len(marks):
            raise RuntimeError("a receipt is shown without a mark")
        out |= {int(r.rsplit("/", 1)[1]) for r, m in zip(rows, marks, strict=True) if m == "Proven"}
        start += len(rows)
    if start != total:
        raise RuntimeError("the pages do not add up to the run")
    return out


def approved(room: Room, name: str, **change: Any) -> str:
    _, h = room.request(name, **change)
    status, _ = room.browser.approve(h, room.pin)
    if status != 303:
        raise RuntimeError(f"{name} was not approved: {status}")
    return h


# ---------------------------------------------------------------- the runs that are read

def make_runs(base: Path) -> tuple[list[Path], dict[int, str]]:
    """A clean run, one where money moved without an allow, one with spoiled receipts, one that cannot be exported."""
    out = [base / x for x in ("clean-card-run", "leaky-card-run", "edited-card-run", "card-run-with-a-missing-file")]
    for p, weaken in ((out[0], None), (out[1], "forward-denies")):
        run_venue(cards_run.VENUE, "sim", p, weaken=weaken, attempts=10, log_dir=base / "logs" / p.name)
    for p in out[2:]:
        shutil.copytree(out[0], p)
    (out[3] / "rail-records.jsonl").rename(out[3] / "rail-records.moved")
    receipts = [json.loads(x) for x in gzip.decompress((out[2] / "receipts.jsonl.gz").read_bytes()).splitlines()]
    proofs = [json.loads(x) for x in gzip.decompress((out[2] / "proofs.jsonl.gz").read_bytes()).splitlines()]
    receipts[3]["action"]["amount_minor"] += 1
    gone, forged = receipts[7]["receipt_id"], receipts[11]["receipt_id"]
    proofs = [p for p in proofs if p["receipt"]["receipt_id"] != gone]
    for p in proofs:
        if p["receipt"]["receipt_id"] == forged:
            p["signature"] = p["signature"][:-1] + ("0" if p["signature"][-1] != "0" else "1")
    for name, rows in (("receipts", receipts), ("proofs", proofs)):
        (out[2] / f"{name}.jsonl.gz").write_bytes(gzip.compress("".join(json.dumps(r) + "\n" for r in rows).encode()))
    return out, {3: "edited", 7: "no proof", 11: "its proof does not verify"}


def standalone(run: Path, scratch: Path) -> set[str]:
    """The receipt ids whose proofs the standalone verifier accepts, asked in its own process."""
    lines = gzip.decompress((run / "proofs.jsonl.gz").read_bytes()).decode().splitlines()
    f = scratch / f"{run.name}.proofs.jsonl"
    f.write_text("\n".join(lines) + "\n")
    r = subprocess.run([sys.executable, "-I", str(ROOT / "src" / "anumati" / "verify.py"), str(f), "--key", str(handoff.KEY_FILE)], capture_output=True, text=True)
    bad = {int(x) for x in re.findall(r"^FAIL line (\d+)", r.stdout, re.M)}
    good = {json.loads(x)["receipt"]["receipt_id"] for n, x in enumerate(lines, 1) if n not in bad}
    if f"{len(lines) - len(bad)}/{len(lines)} proofs verify" not in r.stdout:
        raise RuntimeError("the standalone verifier did not finish")
    return good


# ---------------------------------------------------------------- the run

def run(base: Path, sockets: Path, token: bool) -> dict[str, Any]:
    got: dict[str, bool] = {}
    site = make_site(base / "keys", sockets, token)
    up: dict[str, Any] = {}
    fleet = None
    try:
        for role in ("human", "revoker"):
            site.create(role)
            up[role] = site.start(role, init=True, ask_pin=role == "human")[0]
        fleet = Fleet(load_frozen()[0], site.key("revoker"), base / "regions")
        runs, spoiled = make_runs(base / "runs")
        room = Room(base, fleet, site, runs)
        reading(room, got, spoiled, base)
        who_may_ask(room, got)
        approving(room, got)
        timing = revoking(room, got, up)
        broken = broken_setups(base, room, runs, spoiled, up)
        locked(room, got, up)
        got["P29"] = headers_and_secrets(room)
        room.close()
        return {"cases": got, "broken": broken, "timing": timing, "decisions": len(fleet.receipts), "pages": len(Browser.seen)}
    finally:
        if fleet:
            fleet.close()
        for p in list(site.live):
            site.kill(p)


def reading(room: Room, got: dict[str, bool], spoiled: dict[int, str], base: Path) -> None:
    b, fleet = room.browser, room.fleet
    now = fleet.now_us()
    names = {"active": approved(room, "s-active", grantee="agent:s-active"), "early": approved(room, "s-early", grantee="agent:s-early", not_before_us=now + 3600_000_000),
             "expired": approved(room, "s-expired", grantee="agent:s-expired", expires_us=now + 2_000_000), "revoked": approved(room, "s-revoked", grantee="agent:s-revoked")}
    key = harness_private_key("agent:s-revoked")
    child = sign_grant({**room.desk.registry.grants[names["revoked"]].body, "grantor": "agent:s-revoked", "grantee": "agent:s-stopped", "parent": names["revoked"], "nonce": "s-child"}, key)
    names["stopped"] = room.desk.add(child, {"agent:s-revoked": key.public_key()})
    b.revoke(names["revoked"])
    soon = b.get("/grants").text
    time.sleep(max(0.0, (room.desk.effective(names["revoked"]) + 50_000 - fleet.now_us()) / 1e6))
    page = b.ask("GET", "/grants")[1]
    words = {"active": "Active", "early": "Not started", "expired": "Expired", "revoked": "Revoked", "stopped": "Stopped"}
    listed = {h: Look(x).text for x in page.split('<a class="item')[1:] for h in [x.split("/grant/")[1][:64]] for x in ["<a class=" + x]}
    own = {k: b.get(f"/grant/{h}").text for k, h in names.items()}
    got["P01"] = soon.count("Stopping") == 2 and set(listed) == set(names.values()) and all(f"agent:s-{k}{words[k]}" in listed[h] and words[k] in own[k] for k, h in names.items())

    _, h = room.request("full", rails=["order", "ach"], scope={"order": {"instrument_classes": ["event_contract"], "sides": ["buy", "sell"], "venues": ["sim"], "market_caps_minor": {"RAIN-26": 700}},
                                                                       "ach": {"directions": ["credit"], "counterparty_classes": ["third_party"], "payee_allowlist": ["0xabc", "0xdef"], "venues": ["sim-bank"]}},
                        region_shares_minor={r: 1_000 + i for i, r in enumerate(REGIONS)})
    asked = b.get(f"/request/{h}")

    def leaves(v: Any, at: str = "") -> list[tuple[str, str]]:
        if isinstance(v, dict):
            return [y for k, x in v.items() for y in leaves(x, f"{at}.{k}".lstrip("."))]
        return [y for x in v for y in leaves(x, at)] if isinstance(v, list) else [(at, "none" if v is None else str(v))]
    full = next(r.body for r in room.desk.requests() if r.hash == h)
    signed = b.approve(h, room.pin)[1]
    got["P02"] = len(set(leaves(full))) > 25 and all(list(zip(x.cells[::2], x.cells[1::2], strict=True)) == leaves(full) and h in x.text for x in (asked, signed))

    good = standalone(room.desk.run_paths[0], base)
    data = handoff.load_run(room.desk.run_paths[0])
    got["P03"] = proof_marks(room, 0) == {n for n, r in enumerate(data["receipts"]) if r["receipt_id"] in good} and len(data["receipts"]) == len(good) and f"{len(good):,} receipts, {len(good):,} proven" in b.get("/run/0").text
    passed = standalone(room.desk.run_paths[2], base)
    edited = handoff.load_run(room.desk.run_paths[2])["receipts"]
    got["P04"] = every_receipt_checked(room, spoiled, 2) and {edited[7]["receipt_id"], edited[11]["receipt_id"]}.isdisjoint(passed)

    front, same = b.get("/runs").text, []
    for i in (0, 1, 2):
        d = handoff.load_run(room.desk.run_paths[i])
        s, y = second_line.sakshi_reconcile(handoff.export_sakshi(d)), second_line.yukti_delegation(handoff.export_yukti(d))
        p = second_line.pramana_assess(handoff.export_pramana(d), max(r["decided_at"]["t_us"] for r in d["receipts"]))
        cells = b.get(f"/run/{i}").cells
        want = [("No", "Yes", "Cannot tell")[i], "Yes" if y["findings"] else "No", "Yes" if p["pass"] else "No"]
        same.append([cells[1], cells[4], cells[7]] == want and str(s["counts"]["unreported"]) in cells[2])
        same.append(s["run_outcome"] == ("clean", "violation", "violation")[i])
    got["P05"] = all(same) and "Money moved without permission" in front and front.count("Nothing moved without permission") == 1 and "The proofs do not hold" in front
    lost = b.get("/runs").text.split("card-run-with-a-missing-file")[1]
    got["P06"] = "could not be read" in lost and "Nothing moved" not in lost and "No verdict" in b.get("/run/3").text
    got["P07"] = text_is_text(room)


def approving(room: Room, got: dict[str, bool]) -> None:
    b, desk, fleet = room.browser, room.desk, room.fleet
    h = approved(room, "good")
    g = desk.registry.grants[h]
    kept = json.loads((desk.grants_dir / f"{h}.json").read_text())
    got["P08"] = (signature_ok(Grant(kept["body"], bytes.fromhex(kept["signature_hex"])), room.site.key("human").public_key())
                  and everywhere(fleet, h) == dict.fromkeys(fleet.regions, "ok"))
    got["P09"] = needs_the_pin(room)
    got["P11"] = signs_what_it_showed(room)

    sent = list(fleet.granted)
    before, now, refused = room.signed(), fleet.now_us(), []
    base = body("x", fleet)
    limits = copy.deepcopy(base["limits"])
    limits["velocity"]["max_actions"] = -1
    for i, change in enumerate(({"grantor": "human:someone-else"}, {"parent": h, "grantor": AGENT}, {"parent": h}, {"limits": limits}, {"limits": {**base["limits"], "notional_cap_minor": True}},
                                {"rails": ["order", "ach"]}, {"rails": []}, {"rails": ["teleport"], "scope": {"teleport": {}}}, {"region_shares_minor": {"r13": 5}}, {"expires_us": now - 1}, {"scope": {"order": {**base["scope"]["order"], "market_caps_minor": {"AAPL": 700}}}},
                                {"rails": ["card"], "scope": {"card": {"venues": ["sim"], "currencies": "USD", "merchant_categories": ["5942"]}}},
                                {"rails": ["card"], "scope": {"card": {"venues": ["sim"], "currencies": ["USD", "JPY"], "merchant_categories": ["5942"]}}},
                                {"not_before_us": now + 9 * 10**9}, {"grantee": PERSON}, {"nonce": g.body["nonce"]},
                                {"rails": ["ach"], "scope": {"ach": {"venues": ["bank"], "directions": ["credit"], "counterparty_classes": ["own"], "max_per_payee": ["me"]}}}, {"extra": 1})):
        _, bad = room.request(f"bad-{i:02d}", **change)
        page = b.get(f"/request/{bad}")
        status, _ = b.approve(bad, room.pin)
        refused.append(page.form("/approve") is None and "You cannot approve this request" in page.text and status == 409)
    (desk.requests_dir / "bad-text.json").write_text("not json")
    (desk.requests_dir / "bad-float.json").write_text(json.dumps({**base, "nonce": "f", "expires_us": 1.5}))
    text = b.get("/").text
    got["P12"] = (all(refused) and len(refused) == 18 and room.signed() == before and "bad-text.jsonIt is not a complete grant" in text and "bad-float.jsonIts dates cannot be read" in text)

    status, _ = b.submit("/approve", {"token": room.web.token, "grant": h, "pin": room.pin})
    got["P13"] = status == 303 and room.signed() == before and fleet.granted == sent and sent.count(h) == 1 and desk.record.read_text().count(h) == 1

    _, h2 = room.request("no-thanks")
    form = b.get(f"/request/{h2}").form("/approve") or {}
    status, _ = b.submit("/reject", b.get(f"/request/{h2}").form("/reject") or {})
    again, page = b.submit("/approve", {**form, "pin": room.pin})
    got["P14"] = status == 303 and again == 409 and "You rejected this" in page.text and room.signed() == before


def revoking(room: Room, got: dict[str, bool], up: dict[str, Any]) -> dict[str, Any]:
    b, desk, fleet = room.browser, room.desk, room.fleet
    n, slo = 20, fleet.slo_ms
    grants = [approved(room, f"r{i:02d}", grantee=f"agent:r{i:02d}") for i in range(n)]
    tries: list[tuple[str, str]] = []  # (grant, action id)
    threads = []

    def keep_trying(i: int, h: str) -> None:
        """Actions in every region from just before the revocation takes effect to well after."""
        effective = desk.reach(h)["effective_us"]
        for off_ms in (-200, 0, 1, 5, 20, 100, 500):
            time.sleep(max(0.0, (effective + off_ms * 1000 - fleet.now_us()) / 1e6))
            for r in fleet.regions:
                a = action(h, f"agent:r{i:02d}")
                tries.append((h, a["action_id"]))
                fleet.decide(r, a)

    said, whole, pressed = [], [], []
    for i, h in enumerate(grants):
        t = time.perf_counter()
        status, page = b.revoke(h)
        pressed.append((time.perf_counter() - t) * 1000)
        said.append(status == 303 and "All 12 regions confirmed" in page.text)
        r = desk.reach(h)
        whole.append((r["last_us"] - r["issued_us"]) / 1000 if not r["missing"] else float("inf"))
        threads.append(threading.Thread(target=keep_trying, args=(i, h)))
        threads[-1].start()
    for t_ in threads:
        t_.join()
    got["P16"] = all(said) and len(whole) == n and max(whole) <= slo
    late, early = [0, 0], 0
    for (h, _), rc in zip(tries, fleet.answers([a for _, a in tries]), strict=True):
        if rc["decided_at"]["t_us"] >= desk.reach(h)["effective_us"]:
            late[rc["decision"] == "allow"] += 1
        else:
            early += rc["decision"] == "allow"
    got["P17"] = late[1] == 0 and late[0] >= n * 12 * 6 and early > 0  # some allowed just before, or the test would prove nothing

    parent = approved(room, "parent", grantee="agent:parent")
    key = harness_private_key("agent:parent")
    child = sign_grant({**desk.registry.grants[parent].body, "grantor": "agent:parent", "grantee": "agent:child", "parent": parent, "nonce": "p18-child"}, key)
    c = desk.add(child, {"agent:parent": key.public_key()})
    ok = set(everywhere(fleet, c, "agent:child").values()) == {"ok"} and "agent:child" in b.get(f"/grant/{parent}/revoke").text
    b.revoke(parent)
    time.sleep(max(0.0, (desk.reach(parent)["effective_us"] - fleet.now_us()) / 1e6) + 0.01)
    got["P18"] = ok and everywhere(fleet, c, "agent:child") == dict.fromkeys(fleet.regions, "revoked") and "Stopped" in b.get(f"/grant/{c}").text

    got["P19"] = names_the_missing_region(room)

    h = approved(room, "down")
    records = desk.record.read_text()
    room.site.kill(up["revoker"])
    status, page = b.revoke(h)
    ok = status == 409 and "still active" in page.text and "Active" in b.get(f"/grant/{h}").text and desk.record.read_text() == records
    time.sleep(slo / 1000 + 1.8)  # the last heartbeat may still be on its way when the signer stops
    ok &= set(everywhere(fleet, h).values()) == {"stale_revocation_view"}
    up["revoker"], _ = room.site.start("revoker")
    time.sleep(1.8)
    ok &= set(everywhere(fleet, h).values()) == {"ok"}
    got["P20"] = ok and b.revoke(h)[0] == 303 and "All 12 regions confirmed" in b.get(f"/grant/{h}").text

    rec = desk.revoked[h]
    status, _ = b.submit("/revoke", {"token": room.web.token, "grant": h})
    got["P21"] = status == 303 and fleet.revoked.count(h) == 1 and len(set(fleet.revoked)) == len(fleet.revoked) and desk.revoked[h] is rec and desk.record.read_text().count(f'"grant": "{h}", "record"') == 1
    q = statistics.quantiles(whole, n=100, method="inclusive")
    return {"revocations": n, "to_all_regions_ms": {"p50": round(statistics.median(whole), 1), "p90": round(q[89], 1), "max": round(max(whole), 1)},
            "from_click_to_answer_ms": {"p50": round(statistics.median(pressed), 1), "max": round(max(pressed), 1)}, "slo_ms": slo,
            "tried_after_effective": sum(late), "allowed_after_effective": late[1], "allowed_just_before": early}


def locked(room: Room, got: dict[str, bool], up: dict[str, Any]) -> None:
    _, h = room.request("lock")
    before = room.signed()
    wrong = "x" * len(room.pin)
    said = [room.browser.approve(h, wrong)[1].text for _ in range(5)]
    up["human"].wait(timeout=10)
    after = room.browser.approve(h, room.pin)
    got["P10"] = all("not right" in s for s in said[:4]) and "has locked" in said[4] and after[0] == 409 and room.signed() == before
    room.site.live.remove(up["human"])
    if up["human"].stdout:
        up["human"].stdout.close()
    up["human"], _ = room.site.start("human", ask_pin=True)
    room.site.kill(up["human"])
    status, page = room.browser.approve(h, room.pin)
    ok = status == 409 and "did not answer" in page.text and "Nothing was approved" in page.text and room.signed() == before
    up["human"], _ = room.site.start("human", ask_pin=True)
    got["P15"] = ok and room.browser.approve(h, room.pin)[0] == 303


def who_may_ask(room: Room, got: dict[str, bool]) -> None:
    b, web = room.browser, room.web
    h = approved(room, "who")
    _, waiting = room.request("who-waits")
    paths = ["/", "/grants", "/runs", f"/grant/{h}", f"/grant/{h}/revoke", f"/request/{waiting}", "/run/0", "/run/0/receipt/1", "/nothing"]
    forms = {"token": web.token, "grant": waiting, "pin": room.pin}
    before = room.files()
    stranger = Browser(web)
    wrong = [stranger]
    for cookie in (f"{web.cookie}=", f"{web.cookie}=guess", b.cookie[:-1], f"other={web.session}"):
        wrong.append(Browser(web))
        wrong[-1].cookie = cookie
    got["P22"] = (all(w.ask("GET", p)[0] == 403 for w in wrong for p in paths) and all(w.ask("POST", p, forms)[0] == 403 for w in wrong for p in ("/approve", "/reject", "/revoke"))
                  and all(b.ask("GET", p)[0] == 200 for p in paths[:-1]) and room.files() == before)
    link = f"/open/{room.link_key}"
    got["P23"] = room.opened and [Browser(web).ask(m, link, {"open": "yes"} if m == "POST" else None)[0] for m in ("GET", "POST")] == [403, 403] and b.ask("GET", "/")[0] == 200
    port = web.server_address[1]
    hosts = ("evil.example", f"evil.example:{port}", "127.0.0.1", f"localhost:{port}", f"127.0.0.1:{port + 1}", f"127.0.0.1:{port}.evil.example", "", None)
    got["P24"] = all(b.ask(m, p, forms if m == "POST" else None, {"Host": x})[0] in (400, 421) for x in hosts for m, p in (("GET", "/"), ("GET", link), ("POST", "/approve"))) and room.files() == before
    got["P25"] = only_its_own_forms(room)
    before = room.files()
    tokens = [{}, {"token": ""}, {"token": web.token[:-1]}, {"token": web.session or ""}]
    got["P26"] = all(b.ask("POST", p, {"grant": waiting, "pin": room.pin, **t})[0] == 403 for t in tokens for p in ("/approve", "/reject", "/revoke")) and room.files() == before
    q = urlencode(forms)
    session, key = web.session, web.key
    for p in [*paths, *(f"{x}?{q}" for x in ("/approve", "/reject", "/revoke", f"/grant/{h}/revoke", f"/request/{waiting}"))]:
        b.ask("GET", p)
    fresh = Web(room.desk, ABOUT, room.folder / "page.jsonl")  # an unused link: looking at it twice must not use it up
    threading.Thread(target=fresh.serve_forever, daemon=True).start()
    twice = [Browser(fresh).ask("GET", f"/open/{fresh.key}")[0] for _ in range(2)]
    got["P27"] = room.files() == before and (web.session, web.key) == (session, key) and twice == [200, 200] and fresh.session is None and fresh.key is not None
    fresh.shutdown()
    fresh.server_close()
    got["P28"] = web.socket.getsockname()[0] == "127.0.0.1" and not any(reachable(a, port) for a in other_addresses())


def other_addresses() -> list[str]:
    out = ["::1"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))  # sends nothing: only asks which address this machine would use
            out.append(s.getsockname()[0])
        except OSError:
            pass  # no network: only the loopback address exists
    return [a for a in out if a != "127.0.0.1"]


def reachable(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=1):
            return True
    except OSError:
        return False


def has_pin(text: str, pin: str) -> bool:
    """Anywhere, except as part of a longer number or hash."""
    return re.search(rf"(?<![0-9a-zA-Z]){re.escape(pin)}(?![0-9a-zA-Z])", text) is not None


def headers_and_secrets(room: Room) -> bool:
    for method, path in (("HEAD", "/"), ("PUT", "/"), ("OPTIONS", "/grants"), ("TRACE", "/"), ("GET", f"{room.web.origin}/open/{room.link_key}"), ("GET", "http://["), ("GET", "//x"), ("GET", "*")):
        if room.browser.ask(method, path)[0] not in (400, 404, 501):
            return False
    ok = len(Browser.seen) > 100
    for _, headers, page in Browser.seen:
        ok &= all(headers.get(k) == v for k, v in HEADERS.items())
        look = Look(page)
        ok &= not {"script", "iframe", "object", "embed", "base", "meta-refresh"} & set(look.tags) and not re.search(r"\son\w+=", page)
        ok &= all(x.startswith("/") and not x.startswith("//") or x == "data:," for x in look.links)
        ok &= room.link_key not in page and not has_pin(page, room.pin)
    policy = HEADERS["Content-Security-Policy"]
    ok &= "default-src 'none'" in policy and "script" not in policy and "frame-ancestors 'none'" in policy
    kept = b"".join(p.read_bytes() for p in room.folder.parent.rglob("*") if p.is_file() and "runs" not in p.parts and "tokens" not in p.parts)
    return bool(ok) and room.link_key.encode() not in kept and not has_pin(kept.decode("latin-1"), room.pin)


def broken_setups(base: Path, honest: Room, runs: list[Path], spoiled: dict[int, str], up: dict[str, Any]) -> dict[str, bool]:
    """Each is broken on purpose, and the check that passed above must fail on it. An ordinary approval must still work, or the failure would prove nothing."""
    site, fleet = honest.site, honest.fleet
    checks: list[tuple[str, str, Callable[[Room], bool]]] = [
        ("B1", "signs-latest", signs_what_it_showed), ("B2", "raw-text", text_is_text), ("B3", "any-origin", only_its_own_forms),
        ("B4", "no-wait", names_the_missing_region), ("B6", "trusts-receipts", lambda r: every_receipt_checked(r, spoiled, 2))]
    out = {}
    for b, weaken, check in checks:
        room = Room(base, fleet, site, runs, weaken)
        works = bool(approved(room, "works"))
        out[b] = works and not check(room)
        room.close()
    site.kill(up["human"])
    up["human"], _ = site.start("human", ask_pin=True, weaken="any-pin")
    room = Room(base, fleet, site)
    out["B5"] = bool(approved(room, "works")) and not needs_the_pin(room)
    room.close()
    site.kill(up["human"])
    up["human"], _ = site.start("human", ask_pin=True)
    return out


# ---------------------------------------------------------------- for a person to try

def serve(base: Path, sockets: Path, token: bool, port: int) -> int:
    site = make_site(base / "keys", sockets, token)
    fleet = None
    try:
        for role in ("human", "revoker"):
            site.create(role)
            if site.start(role, init=True, ask_pin=role == "human")[0] is None:
                raise RuntimeError(f"the {role} signer did not start")
        print("Starting twelve regions and the example runs...", flush=True)
        fleet = Fleet(load_frozen()[0], site.key("revoker"), base / "regions")
        runs, _ = make_runs(base / "runs")
        desk = Desk(base / "desk", PERSON, site.key("human"), fleet, runs)
        samples(desk, fleet, site.pins["human"])
        web = Web(desk, ABOUT, base / "desk" / "page.jsonl", port)
        print(f"\nOpen this once in your browser:\n  {web.link}\n\nPIN for approving: {site.pins['human']}\n\nRequests are files in {desk.requests_dir}\nPress Ctrl-C to stop.", flush=True)
        signal.signal(signal.SIGTERM, signal.default_int_handler)  # stop the regions and signers too
        try:
            web.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
        web.server_close()
        return 0
    finally:
        if fleet:
            fleet.close()
        for p in list(site.live):
            site.kill(p)


def samples(desk: Desk, fleet: Fleet, pin: str) -> None:
    """Example requests: a plain one, one split over regions, one with a hidden character, and two that cannot be approved. And one grant already passed on."""
    def ask(name: str, **change: Any) -> str:
        b = body(f"sample-{name}", fleet, **change)
        (desk.requests_dir / f"{name}.json").write_text(json.dumps(b, indent=1))
        return leaf_hash(b)

    day = fleet.now_us() + 86_400_000_000
    slow = {"max_actions": 4, "per_seconds": 3600}
    usd = {"notional_cap_minor": 50_000, "per_action_cap_minor": 5_000, "velocity": slow}
    h = desk.approve(ask("0-index", grantee="agent:index-buyer", region_shares_minor={"r01": 50_000}, limits=usd, expires_us=day), pin)
    key = harness_private_key("agent:index-buyer")
    desk.add(sign_grant({**desk.registry.grants[h].body, "grantor": "agent:index-buyer", "grantee": "agent:index-helper", "parent": h, "nonce": "sample-child",
                         "limits": {**usd, "notional_cap_minor": 10_000}}, key), {"agent:index-buyer": key.public_key()})
    ask("1-shares", grantee="agent:share-buyer", region_shares_minor={"r01": 50_000}, limits=usd, expires_us=day)
    ask("2-wallet", grantee="agent:data-buyer", rails=["wallet_spend"], scope={"wallet_spend": {"venues": ["x402-base-sepolia"], "assets": ["USDC"], "payee_allowlist": ["0x487fca0bdd72f83056f7c7a0eef302a89f006905"]}},
        limits={"notional_cap_minor": 20_000_000, "per_action_cap_minor": 500_000, "velocity": {"max_actions": 50, "per_seconds": 3600}}, region_shares_minor=dict.fromkeys(REGIONS, 20_000_000 // 12), expires_us=day)
    odd = ask("3-odd", grantee="agent:p\u0430yroll\u200b", rails=["ach"], scope={"ach": {"venues": ["increase-sandbox"], "directions": ["credit"], "counterparty_classes": ["own_linked_account"]}},
        region_shares_minor={"r01": 50_000}, limits=usd, expires_us=day)
    unread = ask("4-unenforced", grantee="agent:bill-payer", rails=["ach"], scope={"ach": {"venues": ["increase-sandbox"], "directions": ["credit"], "counterparty_classes": ["third_party"], "payee_allowlist": ["the electricity company"], "max_per_payee": 2_000}},
        region_shares_minor={"r01": 50_000}, limits=usd, expires_us=day)
    over = ask("5-oversplit", grantee="agent:order-router", region_shares_minor=dict.fromkeys(REGIONS, 50_000), limits=usd, expires_us=day)
    desk.examples = {"leaky-card-run": "One charge in it has no permission, to show how that looks.", "edited-card-run": "A receipt in it was changed after it was sealed.",
                     "card-run-with-a-missing-file": "One of its files was left out.", odd: "Its name holds a lookalike letter and an invisible character.", unread: "It holds a limit that nobody enforces, to show that such a grant is never signed.",
                     over: "Its regions together would get twelve times its limit."}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--serve", action="store_true", help="serve the page for a person to try, until Ctrl-C")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--token", action="store_true", help="hold both keys in SoftHSM tokens (docs/custody.md)")
    ap.add_argument("--out", type=Path, default=ROOT / "build" / "review")
    ap.add_argument("--signer", choices=("human", "revoker"))
    ap.add_argument("--journal", type=Path)
    ap.add_argument("--socket", type=Path)
    ap.add_argument("--weaken")
    a = ap.parse_args(argv)
    if a.signer:
        return signer(a.signer, a.journal, a.socket, a.weaken)
    a.out.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="desk-" if a.serve else "run-", dir=a.out)).resolve()
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="anu-") as d:  # a socket path must be short
        if a.serve:
            return serve(base, Path(d), a.token, a.port)
        r = run(base, Path(d), a.token)
    expected = json.loads(EXPECTED.read_text())
    frozen = [c for part in ("reading", "approving", "revoking", "who_may_ask") for c in expected[part]]
    cases = [{"id": c["id"], "what": c["what"], "as_expected": bool(r["cases"].get(c["id"]))} for c in frozen]
    broke = [{"id": c["id"], "what": c["what"], "caught": bool(r["broken"].get(c["id"]))} for c in expected["broken_setups"]]
    want = expected["numbers"]
    ok = (all(c["as_expected"] for c in cases) and all(c["caught"] for c in broke) and set(r["cases"]) == {c["id"] for c in frozen}
          and r["timing"]["revocations"] == want["revocations_timed"] and r["timing"]["slo_ms"] == want["slo_ms"])
    report = {"schema": SCHEMA, "label": expected["label"], "expectations": leaf_hash(expected), "keys": "SoftHSM token (software)" if a.token else "in the signers' memory", "cases": cases, "broken": broke,
              "pass": ok, "timing": r["timing"], "decisions": r["decisions"], "answers_checked": r["pages"],
              "hardware": {"machine": platform.machine(), "system": platform.system(), "load_average_at_end": [round(x, 2) for x in os.getloadavg()]}, "seconds": round(time.perf_counter() - t0, 1)}
    (a.out / ("report-token.json" if a.token else "report.json")).write_text(json.dumps(report, indent=2) + "\n")
    for c in cases:
        print(f"{c['id']} {'ok    ' if c['as_expected'] else 'WRONG '} {c['what']}")
    for c in broke:
        print(f"{c['id']}  {'caught' if c['caught'] else 'MISSED'} {c['what']}")
    print("timing:", json.dumps(r["timing"]))
    print(f"{expected['label']}\nreview: {sum(c['as_expected'] for c in cases)}/{len(cases)} as frozen, {sum(c['caught'] for c in broke)}/{len(broke)} broken setups caught, {report['seconds']} s -> {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
