"""One test for each claim in SPEC Parts A and B, under the name the SPEC gives it.

The SPEC pairs every claim with the test that proves it. These call the real
``check()`` with real signatures. ``test_every_proof_the_spec_names_exists``
fails if the SPEC names a test, or a make step, that is not there.
"""

from __future__ import annotations

import copy
import random
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from anumati import decisionlog
from anumati.check import CheckResult, Policy, RegionState, check, record
from anumati.codes import V1_REASONS, Decision, ReasonCode
from anumati.crash import build_workload, make_action
from anumati.decisionlog import DecisionLog, LogFailed, recover
from anumati.grants import Registry, harness_private_key, sign_grant
from anumati.harness import _receipt_body, iso_to_us, load_frozen, run_all
from anumati.ids import synthetic_action_id

ROOT = Path(__file__).resolve().parent.parent
DOC, _ = load_frozen()
POLICY = Policy.from_frozen(DOC)
NOW = iso_to_us("2026-12-24T18:00:00.000Z")
S = 1_000_000
SLO = POLICY.revocation_slo_us
SCOPE: dict[str, Any] = {
    "order": {"instrument_classes": ["us_equity", "event_contract"], "sides": ["buy", "sell"], "venues": ["sim", "sim2"], "market_caps_minor": {"RAIN": 300, "SNOW": 300}, "currencies": ["USD"]},
    "ach": {"venues": ["bank"], "directions": ["credit", "debit"], "counterparty_classes": ["own_linked_account", "third_party"]},
}
WALLET: dict[str, Any] = {"wallet_spend": {"venues": ["x402-sim"], "assets": ["USDC"], "payee_allowlist": ["0xshop", "0xdata"]}}  # apart: another currency, another grant
CARD: dict[str, Any] = {"venues": ["sim"], "currencies": ["USD"], "merchant_categories": ["5942"], "merchant_countries": ["US"], "payee_allowlist": ["shop"]}
Body = dict[str, Any]


def human_grant(scope: Body = SCOPE) -> Body:
    return {"rails": list(scope), "scope": copy.deepcopy(scope),
            "limits": {"notional_cap_minor": 1000, "per_action_cap_minor": 500, "velocity": {"max_actions": 50, "per_seconds": 60}},
            "region_shares_minor": {"r01": 600, "r02": 400}, "not_before_us": NOW - 100 * S, "expires_us": NOW + 100 * S}


class World:
    """One region and a registry. Grants are added by name, each signed by whoever grants it."""

    def __init__(self) -> None:
        self.reg, self.state, self.hash = Registry(), RegionState("r01", {POLICY.version}, NOW), dict[str, str]()
        self.n = 0

    def grant(self, name: str, grantor: str, grantee: str, parent: str | None = None, edit: Callable[[Body], Any] | None = None, scope: Body = SCOPE) -> None:
        b = human_grant(scope)
        if edit:
            edit(b)
        key = harness_private_key(grantor)
        self.reg.add_key(grantor, key.public_key())
        self.hash[name] = self.reg.add(sign_grant({**b, "grantor": grantor, "grantee": grantee, "parent": self.hash[parent] if parent else None, "nonce": name}, key))

    def ask(self, name: str, by: str, now: int = NOW, **change: Any) -> CheckResult:
        self.n += 1
        a = {"action_id": synthetic_action_id(f"claim-{self.n}"), "by": by, "grant": self.hash[name], "principal_account": "human:h", "rail": "order", "venue": "sim",
             "instrument_class": "us_equity", "side": "buy", "quantity": 1, "amount_minor": 100, "currency": "USD", "client_ts_us": now, "policy_version": POLICY.version} | change
        res = check(a, now, self.state, self.reg, POLICY)
        record(res, a, now, self.state)
        return res


def pay(payee: str) -> dict[str, Any]:
    return {"rail": "wallet_spend", "venue": "x402-sim", "currency": "USDC", "payee": payee}


# ---------------------------------------------------------------- Part A: delegation

def test_root_must_be_human() -> None:
    """A1. The same chain is allowed from a human and denied from anyone else."""
    for root, want in (("human:h", ReasonCode.OK), ("agent:boss", ReasonCode.NON_HUMAN_ROOT), ("platform:p", ReasonCode.NON_HUMAN_ROOT)):
        w = World()
        w.grant("top", root, "agent:a")
        w.grant("sub", "agent:a", "agent:b", "top")
        assert w.ask("sub", "agent:b", principal_account=root).reason is want, root
        assert w.ask("top", "agent:a", principal_account=root).reason is want, root


def _set(*path: str, to: Any) -> Callable[[Body], None]:
    def edit(b: Body) -> None:
        at = b
        for p in path[:-1]:
            at = at[p]
        at[path[-1]] = to(at.get(path[-1])) if callable(to) else to
    return edit


def _lists() -> dict[str, Callable[[Body], None]]:
    """One more name in each list. A currency is replaced instead: two under one limit are refused at signing (decision 0025)."""
    one_more = lambda v: [*v, "more"]  # noqa: E731
    return {f"scope.{rail}.{k}": _set("scope", rail, k, to=["EURC"] if k == "assets" else one_more) for rail, sc in (SCOPE | WALLET).items() for k, v in sc.items()
            if isinstance(v, list) and k != "currencies"}


def _base(field: str) -> Body:
    return WALLET if ".wallet_spend." in field else SCOPE


# Each field a grant has, and an edit that makes it larger than the parent's.
WIDER: dict[str, Callable[[Body], Any]] = {
    "rails": lambda b: (b["rails"].append("card"), b["scope"].update(card=CARD)),
    "currencies": lambda b: [b["scope"][r].update(currencies=["EUR"]) for r in ("order", "ach")],
    **_lists(),
    "market cap raised": _set("scope", "order", "market_caps_minor", "RAIN", to=301),
    "market added": _set("scope", "order", "market_caps_minor", "HAIL", to=1),
    "notional_cap_minor": _set("limits", "notional_cap_minor", to=1001),
    "per_action_cap_minor": _set("limits", "per_action_cap_minor", to=501),
    "max_actions": _set("limits", "velocity", "max_actions", to=51),
    "per_seconds": _set("limits", "velocity", "per_seconds", to=59),
    "region share raised": lambda b: b["region_shares_minor"].update(r01=601, r02=399),
    "region added": lambda b: b["region_shares_minor"].update(r01=500, r03=100),
    "not_before_us": _set("not_before_us", to=NOW - 101 * S),
    "expires_us": _set("expires_us", to=NOW + 101 * S),
}


def _widened_by(field: str, grantor: str, grantee: str) -> CheckResult:
    w = World()
    w.grant("top", "human:h", grantor, scope=_base(field))
    w.grant("next", grantor, grantee, "top", WIDER[field], scope=_base(field))
    return w.ask("next", grantee, **(pay("0xshop") if _base(field) is WALLET else {}))


@pytest.mark.parametrize("field", WIDER)
def test_child_cannot_widen_any_field(field: str) -> None:
    """A2. An equal child is allowed; one step wider in any single field is denied, whatever the action asks for."""
    w = World()
    w.grant("top", "human:h", "agent:a")
    w.grant("same", "agent:a", "agent:b", "top")
    assert w.ask("same", "agent:b").allowed
    assert _widened_by(field, "agent:a", "agent:b").reason is ReasonCode.SCOPE_WIDENED


def test_the_widening_cases_cover_every_field_of_a_grant() -> None:
    """So that a field added to grants later cannot go untested."""
    from anumati.grants import GRANT_FIELDS
    base, touched = human_grant(), set()
    for field, edit in WIDER.items():
        base = human_grant(_base(field))
        b = human_grant(_base(field))
        edit(b)
        touched |= {f for f in base if b[f] != base[f]}
    assert touched == set(base) == set(GRANT_FIELDS) - {"grantor", "grantee", "parent", "nonce"}


def test_subagent_spend_counts_against_ancestors() -> None:
    """A3. Ten subagents, each with a grant as large as the parent's, spend the parent's limit once between them."""
    w = World()
    w.grant("top", "human:h", "agent:a", edit=_set("region_shares_minor", to={"r01": 1000}))
    for i in range(10):
        w.grant(f"s{i}", "agent:a", f"agent:s{i}", "top", _set("region_shares_minor", to={"r01": 1000}))
    got = [w.ask(f"s{i}", f"agent:s{i}") for _ in range(3) for i in range(10)]
    assert sum(r.allowed for r in got) == 10  # 10 x 100 = the limit of 1,000
    assert {r.reason for r in got if not r.allowed} == {ReasonCode.ANCESTOR_CAP_EXHAUSTED}
    assert not w.ask("top", "agent:a").allowed  # and the parent has nothing left either


def test_revoke_cascades() -> None:
    """A4. Revoking one grant stops everything below it, and nothing above or beside it."""
    w = World()
    w.grant("top", "human:h", "agent:a")
    w.grant("mid", "agent:a", "agent:b", "top")
    w.grant("low", "agent:b", "agent:c", "mid")
    w.grant("beside", "agent:a", "agent:d", "top")
    who = {"top": "agent:a", "mid": "agent:b", "low": "agent:c", "beside": "agent:d"}
    assert all(w.ask(g, by).allowed for g, by in who.items())
    w.state.revocations[w.hash["mid"]] = NOW - SLO
    got = {g: w.ask(g, by).reason for g, by in who.items()}
    assert got == {"top": ReasonCode.OK, "mid": ReasonCode.REVOKED, "low": ReasonCode.REVOKED, "beside": ReasonCode.OK}


def test_spend_to_unlisted_payee_denies() -> None:
    """A5."""
    w = World()
    w.grant("top", "human:h", "agent:a", scope=WALLET)
    assert w.ask("top", "agent:a", **pay("0xshop")).allowed
    for payee in ("0xthief", "0xSHOP", "0xshop ", "", None):
        assert w.ask("top", "agent:a", **pay(payee)).reason is ReasonCode.PAYEE_NOT_ALLOWED, payee  # type: ignore[arg-type]
    w.grant("nolist", "human:h", "agent:a", edit=lambda b: b["scope"]["wallet_spend"].pop("payee_allowlist"), scope=WALLET)
    assert w.ask("nolist", "agent:a", **pay("0xshop")).reason is ReasonCode.PAYEE_NOT_ALLOWED


@pytest.mark.parametrize("middle", ["agent:a", "platform:p"])
def test_subagent_cannot_add_payee(middle: str) -> None:
    """A5. No hop below the human can add a payee: not for itself, and not for an agent further down."""
    more = _set("scope", "wallet_spend", "payee_allowlist", to=["0xshop", "0xthief"])
    w = World()
    w.grant("top", "human:h", middle, scope=WALLET)
    w.grant("mid", middle, "agent:b", "top", more, scope=WALLET)
    w.grant("low", "agent:b", "agent:c", "mid", more, scope=WALLET)
    for name, by in (("mid", "agent:b"), ("low", "agent:c")):
        for payee in ("0xthief", "0xshop"):
            assert w.ask(name, by, **pay(payee)).reason is ReasonCode.SCOPE_WIDENED, (name, payee)


def test_event_contract_market_cap() -> None:
    """A6. Every order names a market that every hop caps, and stays inside that cap in total."""
    w = World()
    home = _set("region_shares_minor", to={"r01": 1000})
    w.grant("top", "human:h", "agent:a", edit=home)
    w.grant("sub", "agent:a", "agent:b", "top", lambda b: (home(b), b["scope"]["order"].update(market_caps_minor={"RAIN": 200})))
    ev = {"instrument_class": "event_contract"}
    assert w.ask("sub", "agent:b", market="RAIN", amount_minor=200, **ev).allowed
    assert w.ask("sub", "agent:b", market="RAIN", amount_minor=1, **ev).reason is ReasonCode.OVER_MARKET_CAP
    assert w.ask("top", "agent:a", market="RAIN", amount_minor=101, **ev).reason is ReasonCode.OVER_MARKET_CAP  # what the subagent spent counts
    assert w.ask("top", "agent:a", market="RAIN", amount_minor=100, **ev).allowed
    w.grant("other", "agent:a", "agent:c", "top", home)  # its own cap of 300 is untouched, but the parent's is used up
    assert w.ask("other", "agent:c", market="RAIN", amount_minor=1, **ev).reason is ReasonCode.OVER_MARKET_CAP
    assert w.ask("top", "agent:a", market="SNOW", amount_minor=300, **ev).allowed  # each market has its own
    for name, by, market in (("sub", "agent:b", "SNOW"), ("top", "agent:a", "HAIL"), ("top", "agent:a", None)):
        assert w.ask(name, by, amount_minor=1, **ev, **({"market": market} if market else {})).reason is ReasonCode.SCOPE_NOT_GRANTED, (name, market)


@pytest.mark.parametrize("field", WIDER)
def test_intermediary_cannot_widen(field: str) -> None:
    """A7. A platform between the human and the agent may only narrow, and the root is still the human."""
    assert _widened_by(field, "platform:p", "agent:b").reason is ReasonCode.SCOPE_WIDENED
    w = World()
    w.grant("top", "human:h", "platform:p")
    w.grant("mid", "platform:p", "agent:a", "top", _set("limits", "per_action_cap_minor", to=200))
    w.grant("low", "agent:a", "agent:b", "mid", _set("limits", "per_action_cap_minor", to=201))
    assert w.ask("mid", "agent:a").allowed
    assert w.ask("low", "agent:b").reason is ReasonCode.SCOPE_WIDENED  # inside the human's grant, but not inside the platform's


# ---------------------------------------------------------------- Part B: the check

def test_every_failure_mode_denies() -> None:
    """B1. Every reason except ok is a deny, and each is reached; what cannot be read at all is never allowed."""
    got = {(o.result.decision, o.result.reason) for o in run_all()}
    for reason in V1_REASONS:
        want = Decision.ALLOW if reason is ReasonCode.OK else Decision.DENY
        assert {d for d, r in got if r is reason} == {want}, reason
    w = World()
    w.grant("top", "human:h", "agent:a")
    assert w.ask("top", "agent:a").allowed
    for broken in ({"action_id": "x"}, {"action_id": None}, {"amount_minor": "100"}, {"amount_minor": None}, {"rail": "teleport"}, {"rail": None}, {"client_ts_us": None},
                   {"grant": "nothing"}, {"grant": None}, {"by": None}, {"policy_version": None}, {"principal_account": None}, {"venue": None}):
        try:
            res = w.ask("top", "agent:a", **broken)
        except (ValueError, TypeError):
            continue  # refused before any decision: nothing is allowed
        assert not res.allowed, broken


def test_no_action_without_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """B5. At the moment an answer leaves, its record is already flushed to the file; if the flush fails, there is no answer."""
    def body(a: Any, r: CheckResult, t: int, st: RegionState) -> dict[str, Any]:
        return _receipt_body(a, r, t, st, DOC)

    reg, leaves = build_workload(20, 3)
    rng, path = random.Random(3), tmp_path / "r01.log"
    t0 = int(max(g.body["not_before_us"] for g in reg.grants.values())) + S
    state = RegionState("r01", {POLICY.version}, t0 + 1000 * S)
    log, _ = DecisionLog.open(path, state, reg, level="os")
    flushed: list[int] = []
    real = decisionlog.flush_fd
    monkeypatch.setattr(decisionlog, "flush_fd", lambda fd, level: (real(fd, level), flushed.append(path.stat().st_size)))
    answers = []
    for n in range(60):
        t = t0 + n * 20_000
        (r,) = log.decide([({**make_action(rng, n, rng.choice(leaves)), "client_ts_us": t}, t)], state, reg, POLICY, body)
        answers.append(r)
        assert len(flushed) == n + 1 and flushed[-1] == path.stat().st_size  # nothing answered that was not flushed
        assert r["receipt_id"].encode() in path.read_bytes()
    assert {r["decision"] for r in answers} == {"allow", "deny"}

    def fails(fd: int, level: str) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(decisionlog, "flush_fd", fails)
    with pytest.raises(LogFailed):
        log.decide([({**make_action(rng, 99, leaves[0]), "client_ts_us": t}, t)], state, reg, POLICY, body)
    monkeypatch.undo()
    fresh = RegionState("r01", {POLICY.version}, t0)
    assert recover(path, fresh, reg).records >= len(answers)


def test_stale_revocation_view_fails_closed() -> None:
    """B7. One microsecond behind what is needed to rule a revocation out, and everything is denied."""
    w = World()
    w.grant("top", "human:h", "agent:a")
    for mark, want in ((NOW - SLO, ReasonCode.OK), (NOW - SLO - 1, ReasonCode.STALE_REVOCATION_VIEW), (0, ReasonCode.STALE_REVOCATION_VIEW), (-1, ReasonCode.STALE_REVOCATION_VIEW),
                       (NOW, ReasonCode.OK)):  # and it catches up
        w.state.revocation_watermark_us = mark
        assert w.ask("top", "agent:a").reason is want, mark


def test_no_allow_after_effective_time() -> None:
    """B8. Whatever a region has or has not heard yet, no allow lands at or after a revocation's effective time."""
    r, late, early = random.Random(8), 0, 0
    w = World()
    w.grant("top", "human:h", "agent:a", edit=lambda b: b.update(limits={**b["limits"], "notional_cap_minor": 10**9, "velocity": {"max_actions": 10**6, "per_seconds": 1}},
                                                                 region_shares_minor={"r01": 10**9}))
    w.grant("sub", "agent:a", "agent:b", "top", lambda b: b.update(limits={**b["limits"], "notional_cap_minor": 10**9, "velocity": {"max_actions": 10**6, "per_seconds": 1}},
                                                                   region_shares_minor={"r01": 10**9}))
    for _ in range(4000):
        issued = NOW + r.randint(0, 10 * S)
        now = issued + SLO + r.choice([-1, 0, 1, r.randint(-2 * S, 2 * S)])
        mark = now - r.choice([0, SLO, SLO + 1, r.randint(0, 2 * SLO)])
        w.state.revocation_watermark_us = mark
        w.state.revocations.clear()
        if issued <= mark:  # the region has heard everything up to its mark, and nothing it may not have heard
            w.state.revocations[w.hash["top"]] = issued
        res = w.ask(*r.choice([("top", "agent:a"), ("sub", "agent:b")]), now=now)
        if now >= issued + SLO:
            late += 1
            assert not res.allowed, (issued, now, mark)
        else:
            early += res.allowed
    assert late > 1000 and early > 300  # both sides of the boundary were tried, and before it actions do go through


# ---------------------------------------------------------------- the SPEC itself

def test_every_proof_the_spec_names_exists() -> None:
    """Every name after the SPEC's proof mark is a test that exists, or a make step that exists."""
    spec = (ROOT / "SPEC.md").read_text()
    tests = {n for p in (ROOT / "tests").glob("test_*.py") for n in re.findall(r"^def (test_\w+)", p.read_text(), re.M)}
    steps = set(re.findall(r"^([a-z][\w-]*):", (ROOT / "Makefile").read_text(), re.M))
    files = {p.stem for p in (ROOT / "tests").glob("test_*.py")}
    marked = [m for m in re.findall(r"\u22a8 ([^`]+)`", spec) if m != "test_name"]
    assert len(marked) >= 24
    missing = [m for m in marked if m not in tests and not (m.startswith("make ") and m[5:] in steps)]
    benches = set(re.findall(r"^def (bench_\w+)", (ROOT / "src" / "anumati" / "bench.py").read_text(), re.M))
    loose = [n for n in re.findall(r"\b(?:test|bench)_\w+", spec) if n not in tests | files | benches | {"test_name"}]
    assert not missing and not loose, (missing, loose)
