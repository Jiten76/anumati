"""The review desk, page and PIN rule (M15, decision 0022), without region processes: a stand-in authority records what it is asked."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from anumati import custody as C
from anumati import review_run as X
from anumati import revocation
from anumati import signer as S
from anumati.check import Policy, RegionState, check, record
from anumati.fleet import Fleet
from anumati.grants import Grant, Registry, harness_private_key, sign_grant
from anumati.harness import load_frozen
from anumati.limits import REGIONS
from anumati.review import MAX_FILES, Refused, most_at_once, most_in_total, most_often, request_problems
from anumati.review_html import Pages, doing, lasting, money, show, values

PIN = "493817"


class Stand:
    """The authority, without regions. ``down`` makes it unable to sign; ``reached`` is who confirms."""

    regions = list(REGIONS)
    slo_ms = 2000

    def __init__(self) -> None:
        self.applied: dict[int, dict[str, int]] = {}
        self.added: list[Grant] = []
        self.issuer, self.down, self.reached = revocation.Issuer(), False, list(REGIONS)

    def now_us(self) -> int:
        return time.time_ns() // 1000

    def add(self, grant: Grant, keys: Mapping[str, bytes]) -> None:
        self.added.append(grant)

    def revoke(self, h: str) -> dict[str, Any]:
        if self.down:
            raise C.SignerDown("down")
        rec = self.issuer.issue(self.now_us(), "revoke", h)
        self.applied[rec["body"]["seq"]] = {r: rec["body"]["issued_at_us"] + 1000 for r in self.reached}
        return rec

    def wait(self, seq: int, seconds: float) -> dict[str, int]:
        return self.applied[seq]

    def trouble(self) -> str:
        return ""


@pytest.fixture
def room(tmp_path: Path) -> Iterator[X.Room]:
    with tempfile.TemporaryDirectory(prefix="anu-") as d:
        key = X._Key("11" * 32)
        s = S.Signer("human", key, S.Journal(tmp_path / "j", "human", key, init=True), pin=PIN)
        server = S.Server(Path(d) / "s", s)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        site = SimpleNamespace(key=lambda role: C.RemoteKey(Path(d) / "s", key.public_hex, timeout=5), pins={"human": PIN}, signer=s, server=server)
        r = X.Room(tmp_path, Stand(), site)  # type: ignore[arg-type]
        yield r
        r.close()
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------- the signer's PIN rule

def ask(s: S.Signer, **more: Any) -> dict[str, Any]:
    return s.handle(json.dumps({"statement": X.body("n", Stand()), **more}).encode() + b"\n")  # type: ignore[arg-type]


def pin_signer(tmp_path: Path, pin: str | None = PIN) -> S.Signer:
    key = X._Key("22" * 32)
    return S.Signer("human", key, S.Journal(tmp_path / "k", "human", key, init=True), pin=pin)


def test_the_signer_wants_the_pin_every_time(tmp_path: Path) -> None:
    s = pin_signer(tmp_path)
    assert ask(s)["reason"] == "pin_needed" and ask(s, pin=PIN)["ok"] and ask(s)["reason"] == "pin_needed"
    for bad in ("", "493818", PIN + " ", int(PIN), None, "\udc00"):
        assert ask(s, pin=bad)["reason"] == "wrong_pin"
        assert ask(s, pin=PIN)["ok"]  # the right one starts the count again
    assert ask(s, pin=PIN, more=1)["reason"] == "bad_request"


def test_five_wrong_pins_lock_it_and_leaving_it_out_is_no_guess(tmp_path: Path) -> None:
    s = pin_signer(tmp_path)
    assert [ask(s, pin="0")["reason"] for _ in range(4)] == ["wrong_pin"] * 4
    assert ask(s)["reason"] == "pin_needed"
    assert ask(s, pin="0")["reason"] == "locked" == s.broken and ask(s, pin=PIN)["reason"] == "locked"


def test_guesses_between_approvals_add_up(tmp_path: Path) -> None:
    s = pin_signer(tmp_path)
    said = []
    for i in range(20):
        said.append(ask(s, pin="0")["reason"])
        if i % 4 == 3 and i < 19:
            assert ask(s, pin=PIN)["ok"]
    assert said == ["wrong_pin"] * 19 + ["locked"] and ask(s, pin=PIN)["reason"] == "locked"


def test_a_signer_without_the_rule_is_as_before(tmp_path: Path) -> None:
    s = pin_signer(tmp_path, None)
    assert ask(s)["ok"] and ask(s, pin=PIN)["reason"] == "bad_request"


# ---------------------------------------------------------------- what may be offered

NOW = 1_800_000_000_000_000


def good(**change: Any) -> dict[str, Any]:
    return X.body("n", SimpleNamespace(now_us=lambda: NOW), **change)  # type: ignore[arg-type]


LIMITS = good()["limits"]
def CARD(currencies: list[str]) -> dict[str, Any]:
    return {"rails": ["card"], "scope": {"card": {"venues": ["sim"], "currencies": currencies, "merchant_categories": ["5942"], "merchant_countries": ["US"], "payee_allowlist": ["m-1"]}}}


CAPS = {"market_caps_minor": {"RAIN": 70}, "instrument_classes": ["event_contract"], "sides": ["buy"], "venues": ["sim"]}
ACH = {"venues": ["bank"], "directions": ["credit"], "counterparty_classes": ["own"]}


@pytest.mark.parametrize("change", [
    {"grantor": "human:other"}, {"grantor": ""}, {"grantor": 5}, {"parent": "a" * 64}, {"parent": ""}, {"grantee": "human:x"}, {"grantee": None}, {"nonce": ""}, {"nonce": 1},
    {"rails": []}, {"rails": ["order", "order"]}, {"rails": "order"}, {"rails": ["order", "ach"]}, {"rails": [["order"]]}, {"scope": {}}, {"scope": None}, {"scope": {"order": []}},
    {"rails": ["teleport"], "scope": {"teleport": {}}}, {"scope": {"order": {"venues": "sim"}}}, {"scope": {"order": {"venues": [1]}}}, {"scope": {"order": {"venues": ["a", "a"]}}},
    {"scope": {"order": {"market_caps_minor": ["A"]}}}, {"scope": {"order": {"market_caps_minor": {"A": -1}}}}, {"scope": {"order": {**CAPS, "instrument_classes": ["us_equity"]}}},
    {"scope": {"order": {"market_caps_minor": {"A": 1}}}}, CARD(["USD", "JPY"]), {"scope": {"order": {"venues": ["sim"], "currencies": ["USD", "EUR"]}}}, {"scope": {"order": {"payee_allowlist": ["x"]}}},
    {"rails": ["ach"], "scope": {"ach": {**ACH, "max_per_payee": ["x"]}}},
    {"limits": None}, {"limits": {**LIMITS, "more": 1}}, {"limits": {**LIMITS, "notional_cap_minor": True}}, {"limits": {**LIMITS, "per_action_cap_minor": -5}}, {"limits": {**LIMITS, "velocity": 5}},
    {"limits": {**LIMITS, "velocity": {"max_actions": 1, "per_seconds": 0}}}, {"limits": {**LIMITS, "velocity": {"max_actions": 1}}},
    {"region_shares_minor": {}}, {"region_shares_minor": {"r13": 1}}, {"region_shares_minor": {"r01": -1}}, {"region_shares_minor": [1]},
    {"expires_us": NOW}, {"expires_us": NOW - 1}, {"expires_us": 9 * 10**15 * 100}, {"expires_us": 1.5}, {"not_before_us": NOW * 2}, {"not_before_us": "now"},
    {"limits": {**LIMITS, "notional_cap_minor": 2**53}}, {"extra": 1}])
def test_a_request_the_person_must_not_sign_has_a_reason(change: dict[str, Any]) -> None:
    assert request_problems(good(), X.PERSON, NOW, {}) == []
    assert request_problems(good(**change), X.PERSON, NOW, {})


def test_reused_nonce_and_things_that_are_not_grants() -> None:
    assert request_problems(good(), X.PERSON, NOW, {"n": "other"}) and request_problems(good(), X.PERSON, NOW, {"m": "other"}) == []
    missing = good()
    del missing["scope"]
    assert all(request_problems(x, X.PERSON, NOW, {}) for x in (None, [], "x", 5, {}, missing))


def test_a_malformed_request_has_no_button_and_signs_nothing(room: X.Room) -> None:
    for i, change in enumerate(({"grantor": "human:x"}, {"extra": 1}, {"nonce": ""}, {"rails": []})):
        _, h = room.request(f"b{i}", **change)
        assert room.browser.get(f"/request/{h}").form("/approve") is None
        assert room.browser.approve(h, PIN)[0] == 409 and room.signed() == 0


# ---------------------------------------------------------------- the most it can move, against the real checker


def really(body: dict[str, Any], amount: int, wait_s: int = 0, **more: Any) -> tuple[int, int]:
    """(units moved, payments allowed) by the real checker when every region that cannot hear the others is asked until it denies."""
    body = {**body, "expires_us": NOW + 10**15}
    doc, _ = load_frozen()
    policy, key = Policy.from_frozen(doc), harness_private_key(X.PERSON)
    g = sign_grant(body, key)
    reg = Registry()
    reg.add_key(X.PERSON, key.public_key())
    reg.add(g)
    moved = count = 0
    for r in REGIONS:
        state, now = RegionState(r, {doc["policy_version"]}, NOW), NOW
        while True:
            now += wait_s * 1_000_000
            a = {**X.action(g.grant_hash, amount=amount), "client_ts_us": now, **more}
            state.revocation_watermark_us = now
            res = check(a, now, state, reg, policy)
            record(res, a, now, state)
            if not res.allowed:
                break
            moved, count = moved + amount, count + 1
    return moved, count


@pytest.mark.parametrize(("cap", "once", "shares"), [
    (500, 100, {"r01": 500}), (500, 100, {"r01": 200, "r02": 300}), (500, 100, {"r01": 125, "r02": 125}), (500, 100, dict.fromkeys(REGIONS, 41)), (500, 400, {"r01": 90, "r02": 0}),
    (500, 400, {"r01": 480, "r02": 20}), (150, 400, {"r01": 90, "r02": 60})])
def test_the_figures_on_the_page_are_what_the_checker_really_allows(cap: int, once: int, shares: dict[str, int]) -> None:
    def ask_for(times: int, scope: dict[str, Any] | None = None) -> dict[str, Any]:
        return good(limits={"notional_cap_minor": cap, "per_action_cap_minor": once, "velocity": {"max_actions": times, "per_seconds": 3600}}, region_shares_minor=shares,
                    **({"scope": {"order": scope}} if scope else {}))
    page = X.Look(Pages(SimpleNamespace(weaken=None), "").facts(ask_for(3))).text  # type: ignore[arg-type]
    total = really(ask_for(3), 1, wait_s=3601)[0]
    single, times = max((a for a in range(1, once + 1) if really(ask_for(3), a)[1]), default=0), really(ask_for(3), 1)[1]
    assert f"${total / 100:.2f}the most it can move in total" in page and f"${single / 100:.2f}the most in one go" in page and f"{times} timesat most, in any hour" in page
    b = ask_for(10**6, CAPS)
    assert request_problems(b, X.PERSON, NOW, {}) == []
    in_rain = really(b, 1, market="RAIN", instrument_class="event_contract")[0]
    assert f"RAIN: ${in_rain / 100:.2f}" in X.Look(Pages(SimpleNamespace(weaken=None), "").facts(b)).text  # type: ignore[arg-type]


def test_a_split_that_adds_up_to_more_than_the_limit_is_not_offered(room: X.Room) -> None:
    """R05: no approve button, and asking anyway signs nothing."""
    for shares in (dict.fromkeys(REGIONS, 50_000), {"r01": 50_000, "r02": 1}):
        before = room.signed()
        _, h = room.request("over", region_shares_minor=shares)
        page = room.browser.get(f"/request/{h}")
        assert "add up to more than its limit" in page.text and not page.form("/approve")
        facts = X.Look(Pages(SimpleNamespace(weaken=None), "").facts(good(region_shares_minor=shares))).text  # type: ignore[arg-type]
        assert "Nothing can move under it" in facts and "$0.00the most it can move in total" in facts and "0 timesat most" in facts
        assert room.browser.approve(h, PIN)[0] == 409 and room.signed() == before


def test_the_card_figure_covers_an_authorization_that_grows() -> None:
    """Split evenly, 50 is allowed at one merchant in a window, but an increase in the next window takes one authorization to 100."""
    b = good(**CARD(["USD"]), limits={"notional_cap_minor": 1000, "per_action_cap_minor": 100, "velocity": {"max_actions": 20, "per_seconds": 3600}}, region_shares_minor={"r01": 500, "r02": 500})
    assert most_at_once(b) == 100 and most_in_total(b) == 1000 and most_often(b) == 20
    tiny = good(scope={"order": {**CAPS, "market_caps_minor": {"RAIN": 1}}}, region_shares_minor={"r01": 500, "r02": 500})
    assert most_at_once(tiny) == most_in_total(tiny) == most_often(tiny) == 0


# ---------------------------------------------------------------- words and figures

def test_money_dates_and_lengths_read_as_they_should() -> None:
    assert money(123_456, ["USD"]) == "$1,234.56" and money(5, ["USD"]) == "$0.05"
    assert money(10_000, ["USDC"]) == "0.01 USDC" and money(1_234_567, ["USDC"]) == "1.234567 USDC" and money(20_000_000, ["USDC"]) == "20.00 USDC"
    assert money(500_000, ["USD", "USDC"]) == "$5,000.00 or 0.50 USDC" and money(5000, []) == "5,000 units"
    assert "$" not in money(5000, ["JPY"]) + money(5000, ["USD", "JPY"]) and "5,000 units of" in money(5000, ["JPY"]) and "JPY" in money(5000, ["JPY"])
    assert [lasting(x) for x in (0.2, 1, 90, 3600, 86400 * 2, 31_557_600 * 3)] == ["less than a second", "1 second", "1.5 minutes", "1 hour", "2 days", "3 years"]
    assert doing({"rails": ["order", "ach", "card"]}) == "place orders, send bank transfers and pay by card"


@pytest.mark.parametrize(("text", "drawn"), [("<b>&\"'", "&lt;b&gt;&amp;&quot;&#x27;"), ("\u202e", "<mark>[U+202E]</mark>"), ("\u200b", "<mark>[U+200B]</mark>"), ("\n", "<mark>[U+000A]</mark>"),
                                             ("\u0430", "<mark>\u0430 [U+0430]</mark>"), ("\u00a0", "<mark>[U+00A0]</mark>"), ("\ud800", "<mark>[U+D800]</mark>"), ("\u0301", "<mark>[U+0301]</mark>"), ("\u3164", "\u3164")])
def test_nothing_in_the_text_is_hidden(text: str, drawn: str) -> None:
    out = show(text)
    assert drawn in out
    assert all(f"[U+{ord(c):04X}]" in out for c in text if not " " <= c <= "~")
    out.encode()  # and the page can always be sent


def test_every_leaf_of_a_statement_is_listed() -> None:
    got = list(values({"a": {"b": [1, 2], "c": {}}, "d": [], "e": None, "f": False, "g": 0, "h": ""}))
    assert got == [("a.b", 1), ("a.b", 2), ("a.c", "(empty)"), ("d", "(empty)"), ("e", "none"), ("f", False), ("g", 0), ("h", "")]


# ---------------------------------------------------------------- the desk and the page

def test_the_same_checks_as_the_run(room: X.Room) -> None:
    assert room.opened and X.text_is_text(room) and X.needs_the_pin(room) and X.signs_what_it_showed(room) and X.only_its_own_forms(room)


def test_an_approval_reaches_the_authority_once(room: X.Room) -> None:
    h = X.approved(room, "a")
    assert [g.grant_hash for g in room.fleet.added] == [h] and room.browser.approve(h, "wrong")[0] == 303  # already signed: no PIN, no second one
    assert len(room.fleet.added) == room.signed() == 1


def test_a_grant_is_kept_before_it_is_used(room: X.Room, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_: Any) -> None:
        raise OSError("disk full")
    _, h = room.request("a")
    monkeypatch.setattr("anumati.review.os.fsync", full)
    with pytest.raises(Refused, match="disk"):
        room.desk.approve(h, PIN)
    assert not room.fleet.added and h not in room.desk.registry.grants
    status, page = room.browser.approve(h, PIN)
    assert status == 409 and "The disk could not be written" in page.text
    monkeypatch.undo()
    assert room.browser.approve(h, PIN)[0] == 303 and len(room.fleet.added) == room.signed() == 1


def test_an_approval_needs_its_line_in_the_record(room: X.Room) -> None:
    _, h = room.request("a")
    room.desk.record.mkdir()
    assert room.browser.approve(h, PIN)[0] == 409 and not room.fleet.added and room.desk.requests()[0].hash == h
    room.desk.record.rmdir()
    assert room.browser.approve(h, PIN)[0] == 303 and len(room.fleet.added) == 1


def test_a_revocation_stands_even_if_the_record_cannot_be_written(room: X.Room) -> None:
    h = X.approved(room, "a")
    room.desk.record.rename(room.desk.record.with_suffix(".was"))
    room.desk.record.mkdir()
    status, page = room.browser.revoke(h)
    assert status == 303 and "All 12 regions confirmed" in page.text and "could not be written" in page.text


def test_whoever_writes_requests_cannot_make_the_desk_wait(room: X.Room) -> None:
    h = X.approved(room, "a")
    os.mkfifo(room.desk.requests_dir / "pipe.json")
    (room.desk.requests_dir / "dir.json").mkdir()
    (room.desk.requests_dir / "link.json").symlink_to(room.desk.grants_dir / f"{h}.json")
    t0 = time.monotonic()
    page = room.browser.get("/")
    assert all(x in page.text for x in ("pipe.json", "dir.json", "link.json")) and room.browser.revoke(h)[0] == 303 and time.monotonic() - t0 < 3
    for i in range(MAX_FILES):
        (room.desk.requests_dir / f"flood{i:03d}.json").write_text("{}")
    assert "Only the first" in room.browser.get("/").text


def test_a_stuck_approval_does_not_hold_up_a_revocation(room: X.Room) -> None:
    h = X.approved(room, "a")
    _, h2 = room.request("b")
    with room.site.signer._lock:  # the signer hangs
        t = threading.Thread(target=room.browser.approve, args=(h2, PIN))
        t.start()
        time.sleep(0.2)
        t0 = time.monotonic()
        assert room.browser.revoke(h)[0] == 303 and time.monotonic() - t0 < 2
    t.join()


def test_stopping_is_not_stopped(room: X.Room) -> None:
    h = X.approved(room, "a")
    room.browser.revoke(h)
    assert room.desk.state(h)[0] == "stopping" and "No agent can" not in room.browser.get("/grants").text
    room.desk.revoked[h]["record"]["body"]["issued_at_us"] -= 2_000_000
    assert room.desk.state(h)[0] == "revoked" and "No agent can" in room.browser.get("/grants").text


def test_a_passed_on_grant_that_cannot_be_shown_is_not_taken(room: X.Room) -> None:
    h = X.approved(room, "a", grantee="agent:a")
    key, top = harness_private_key("agent:a"), room.desk.registry.grants[h].body
    for change in ({"limits": {}}, {"nonce": top["nonce"]}, {"nonce": "z", "scope": {"order": {"odd": ["x"]}}}):
        with pytest.raises(ValueError):
            room.desk.add(sign_grant({**top, "grantor": "agent:a", "grantee": "agent:b", "parent": h, **change}, key), {"agent:a": key.public_key()})
    assert len(room.fleet.added) == room.signed() == 1


def test_a_dead_region_or_a_clock_that_slept(tmp_path: Path) -> None:
    f = Fleet(load_frozen()[0], harness_private_key("signer:x"), tmp_path / "regions")
    try:
        assert f.trouble() == ""
        f.procs[4].kill()
        f.procs[4].join()
        seq = f.revoke("a" * 64)["body"]["seq"]
        assert set(REGIONS) - set(f.wait(seq, 3)) == {"r05"} and "r05" in f.trouble()  # the others still get theirs
        f.t0_ns += 3_600 * 10**9  # an hour asleep
        assert "clock" in f.trouble()
        with pytest.raises(C.SignerDown):
            f.revoke("b" * 64)
    finally:
        f.close()


def test_revoked_says_who_has_not_confirmed(room: X.Room) -> None:
    h = X.approved(room, "a")
    room.fleet.reached = [r for r in REGIONS if r not in ("r03", "r09")]
    _, page = room.browser.revoke(h)
    assert "Not confirmed by r03, r09" in page.text and "All 12" not in page.text
    room.fleet.applied[1] |= {"r03": 1, "r09": 1}
    assert "All 12 regions confirmed" in room.browser.get(f"/grant/{h}").text


def test_a_revocation_that_was_not_signed_is_not_shown_as_one(room: X.Room) -> None:
    h = X.approved(room, "a")
    room.fleet.down = True
    status, page = room.browser.revoke(h)
    assert status == 409 and "still active" in page.text and room.desk.state(h) == ("active", "")
    with pytest.raises(Refused, match="unknown"):
        room.desk.revoke("0" * 64)


def test_a_grant_the_checker_would_deny_is_not_shown_as_active(room: X.Room) -> None:
    h = X.approved(room, "a", grantee="agent:a")
    key, top = harness_private_key("agent:a"), room.desk.registry.grants[h].body
    child = {**top, "grantor": "agent:a", "grantee": "agent:b", "parent": h}
    wide = sign_grant({**child, "nonce": "w", "limits": {**top["limits"], "notional_cap_minor": 10**9}}, key)
    forged = sign_grant({**child, "nonce": "f"}, harness_private_key("agent:evil"))
    orphan = sign_grant({**child, "nonce": "o", "parent": "0" * 64}, key)
    fine = sign_grant({**child, "nonce": "k"}, key)
    for g, state in ((wide, "invalid"), (forged, "invalid"), (orphan, "invalid"), (fine, "active")):
        assert room.desk.state(room.desk.add(g, {"agent:a": key.public_key()}))[0] == state
    page = room.browser.get("/grants")
    assert page.text.count("Not valid") == 3 and "2 grants are active" in page.text


@pytest.mark.parametrize(("headers", "form", "status"), [
    ({"Content-Type": "application/json"}, {}, 400), ({"Content-Length": "99999"}, {}, 400), ({"Content-Length": "-1"}, {}, 400), ({"Content-Length": None}, {}, 400),
    ({"Transfer-Encoding": "chunked"}, {}, 400), ({"Cookie": None}, {}, 403), ({}, {"token": "x"}, 403), ({}, {"grant": "../x"}, 404), ({}, {}, 303)])
def test_forms_that_are_not_ours(room: X.Room, headers: dict[str, str | None], form: dict[str, str], status: int) -> None:
    _, h = room.request("a")
    assert room.browser.ask("POST", "/approve", {"token": room.web.token, "grant": h, "pin": PIN} | form, headers)[0] == status
    assert room.signed() == (status == 303)


def test_unreadable_things_are_named_and_never_offered(room: X.Room) -> None:
    d = room.desk.requests_dir
    (d / "a.json").write_text("{")
    (d / "b.json").write_bytes(b"\xff\xfe")
    (d / "c.json").write_text("[" * 100_000)
    (d / "d.json").write_text(json.dumps({"x": "y" * 70_000}))
    (d / "e.json").write_text(json.dumps({"x": 1.5}))
    (d / "f.json").write_text('{"nonce": "\\ud800"}')
    page = room.browser.get("/")
    assert all(f"{x}.json" in page.text for x in "abcde") and "6 requests" in page.text and not page.forms
    for path in ("/request/" + "0" * 64, "/run/0", "/run/99/receipt/1", "/grant/" + "0" * 64 + "/revoke", "/approve", "/%2e%2e/x", "/run/0?start=%D9%A3"):
        assert room.browser.ask("GET", path)[0] == 404


def test_the_regions_run_unchanged_without_the_new_arguments() -> None:
    import inspect

    from anumati.regions import region_main
    p = inspect.signature(region_main).parameters
    assert p["authority"].default is None and p["live"].default is False


def test_nothing_secret_and_no_missing_header_on_any_answer(room: X.Room, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(X.Browser, "seen", [])
    h = X.approved(room, "a")
    room.browser.revoke(h)
    for _ in range(110):
        room.browser.get("/grants")
    assert X.headers_and_secrets(room)
    log = room.folder / "page.jsonl"
    before = log.read_bytes()
    for leak in (f"approved with pin {PIN}\n", room.link_key):
        log.write_bytes(before + leak.encode())
        assert not X.headers_and_secrets(room)
    log.write_bytes(before)
    path, headers, page = X.Browser.seen[0]
    for bad in ((path, headers, page + f"<input value={PIN}>"), (path, {k: v for k, v in headers.items() if k != "X-Frame-Options"}, page), (path, headers, page + "<script>1</script>")):
        X.Browser.seen.append(bad)
        assert not X.headers_and_secrets(room)
        X.Browser.seen.pop()


def test_both_pages_list_every_field_and_a_second_click_sends_nothing(room: X.Room) -> None:
    _, h = room.request("a", region_shares_minor={r: 100 + i for i, r in enumerate(REGIONS)})
    asked = room.browser.get(f"/request/{h}")
    _, signed = room.browser.approve(h, PIN)
    for page in (asked, signed):
        rows = dict(zip(page.cells[::2], page.cells[1::2], strict=True))
        assert all(rows[f"region_shares_minor.{r}"] == str(100 + i) for i, r in enumerate(REGIONS)) and rows["grantor"] == X.PERSON and len(rows) > 24
    room.browser.revoke(h)
    room.browser.submit("/revoke", {"token": room.web.token, "grant": h})
    assert room.fleet.issuer.seq == 1


def test_what_was_decided_leaves_the_list(room: X.Room) -> None:
    X.approved(room, "a")
    _, h = room.request("b")
    token = {"token": room.web.token, "grant": h}
    assert "1 request is waiting" in room.browser.get("/").text and room.browser.submit("/reject", token)[0] == 303
    assert "Nothing is waiting" in room.browser.get("/").text
    assert room.browser.submit("/approve", {**token, "pin": PIN})[0] == 409 and room.browser.submit("/reject", token)[0] == 303
    assert room.desk.record.read_text().count("rejected") == 1


def test_the_headers_themselves() -> None:
    """Written out, since every other check compares with the same table."""
    policy = X.HEADERS["Content-Security-Policy"]
    assert policy.startswith("default-src 'none'; style-src 'sha256-") and "unsafe" not in policy and "script" not in policy
    assert all(x in policy for x in ("form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'"))
    assert {k: X.HEADERS[k] for k in ("X-Frame-Options", "X-Content-Type-Options", "Cache-Control", "Referrer-Policy")} == {
        "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "same-origin"}
