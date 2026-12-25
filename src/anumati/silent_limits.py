"""No signed limit is ignored (decision 0025): invented limits, and every measure in expectations/no-silent-limits.json.

Run: PYTHONPATH=src python3 -m anumati.silent_limits

Each generated chain of one to three grants is signed, loaded and used as it is:
payments the grants plainly cover must pass, and payments outside a list or in
another currency must not. Then a limit the checker has never heard of is put
into one grant, somewhere, and

* signing must refuse it and name it, and so must loading one signed elsewhere;
* put in past both, it must stop the kind of payment it is about, or every kind
  when it is about the whole grant, and no other.

What should happen follows from where this file put the limit and from the table
``ENFORCED`` below, written from the SPEC. It does not ask ``anumati.limits``.

The plain run also runs the eight frozen checkers that are broken on purpose, and
fails if one is not caught. Everything is synthetic; every signature is real.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import random
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from anumati import check as C
from anumati import grants as G
from anumati import limits as L
from anumati import scope as SC
from anumati.canonical import EncodingError
from anumati.check import Policy, RegionState, check, record
from anumati.decisionlog import DecisionLog
from anumati.grants import GrantRefused, Registry, harness_private_key
from anumati.harness import ROOT, _receipt_body, iso_to_us, load_frozen, plant_grant, sign_anyway
from anumati.ids import synthetic_action_id
from anumati.review import request_problems
from anumati.review_html import Pages

EXPECTED = json.loads((ROOT / "expectations" / "no-silent-limits.json").read_text())
RUN = EXPECTED["invented_limits_run"]
SEED = 20261225
DOC, _ = load_frozen()
POLICY = Policy.from_frozen(DOC)
NOW = iso_to_us("2026-12-25T18:00:00.000Z")
S = 1_000_000
HUMAN = "human:h"
Body = dict[str, Any]
SHOPS, STOCKS = ["acct-1", "acct-2", "acct-3"], ["VTI", "BND", "GLD"]
ENFORCED = {
    "order": {"venues", "instrument_classes", "sides", "instruments", "currencies", "market_caps_minor"},
    "ach": {"venues", "directions", "counterparty_classes", "payee_allowlist", "currencies"},
    "card": {"venues", "currencies", "merchant_categories", "any_merchant_categories", "merchant_countries", "payee_allowlist"},
    "wallet_spend": {"venues", "assets", "payee_allowlist"},
}
WORDS = ["daily_cap_minor", "weekly_cap_minor", "max_per_payee", "max_price", "symbols", "payees", "currency", "venue", "blocked_payees", "hours", "requires_human", "max_quantity",
         "Venues", "venues ", "payee_allowlist_v2", "min_balance", "max_amount_minor", "note", *sorted(set().union(*ENFORCED.values()))]
VALUES: list[Any] = [0, 1, 100, -1, True, None, "", "acct-1", [], ["acct-1"], {}, {"acct-1": 5}]


# ---------------------------------------------------------------- the broken checkers

class _Any(list):  # type: ignore[type-arg]
    def __contains__(self, _: object) -> bool:
        return True


_unread, _widenings, _names, _currencies = C.unread_limit, SC.widenings, L.names, L.currencies


def _leaf_only(chain: list[Any], rail: Any) -> str | None:
    return _unread(chain[-1:], rail)


def _every_kind(chain: list[Any], rail: Any) -> str | None:
    return next((p.text for g in chain for p in g.problems if p.about), None)


def _drops_allowed(c: Any, p: Any) -> list[str]:
    return [w for w in _widenings(c, p) if w not in ("scope.order.instruments", "scope.ach.payee_allowlist")]


NOTHING: tuple[Any, str, Any] = (G, "refuse_unread", lambda problems: None)
BROKEN: dict[str, list[tuple[Any, str, Any]]] = {
    "N-B1": [NOTHING, (C, "unread_limit", lambda chain, rail: None), (C, "widenings", _drops_allowed), (C, "currencies", lambda rail, scope: _Any())],
    "N-B2": [(C, "unread_limit", lambda chain, rail: None)],
    "N-B3": [NOTHING],
    "N-B4": [(C, "unread_limit", _leaf_only)],
    "N-B5": [(C, "unread_limit", _every_kind)],
    "N-B6": [(C, "widenings", _drops_allowed)],
    "N-B7": [(C, "currencies", lambda rail, scope: _Any(_currencies(rail, scope)))],
    "N-B8": [(L, "names", lambda v: isinstance(v, str) or _names(v))],
}


# ---------------------------------------------------------------- grants and payments

def dollars(rails: list[str], unit: str = "USD") -> Body:
    scope: Body = {
        "order": {"instrument_classes": ["us_equity"], "sides": ["buy", "sell"], "venues": ["sim"]},
        "ach": {"directions": ["credit"], "counterparty_classes": ["third_party"], "venues": ["bank"]},
        "card": {"venues": ["cards"], "currencies": [unit], "merchant_categories": ["5942"], "merchant_countries": ["US"], "payee_allowlist": list(SHOPS)},
        "wallet_spend": {"venues": ["chain"], "assets": ["USDC"], "payee_allowlist": list(SHOPS)},
    }
    if unit != "USD":
        scope["order"]["currencies"] = scope["ach"]["currencies"] = [unit]
    return {"rails": list(rails), "scope": {r: scope[r] for r in rails},
            "limits": {"notional_cap_minor": 100_000, "per_action_cap_minor": 10_000, "velocity": {"max_actions": 100, "per_seconds": 60}},
            "region_shares_minor": {"r01": 100_000}, "not_before_us": NOW - S, "expires_us": NOW + 3600 * S}


LISTS = {"order": ("instruments", STOCKS, "market"), "ach": ("payee_allowlist", SHOPS, "payee"), "card": ("payee_allowlist", SHOPS, "payee"), "wallet_spend": ("payee_allowlist", SHOPS, "payee")}


def make_chain(r: random.Random) -> list[Body]:
    rails = ["wallet_spend"] if r.random() < 0.15 else r.sample(["order", "ach", "card"], r.randint(1, 3))
    top = dollars(rails, "USD" if r.random() < 0.7 else "EUR")
    if "order" in rails and r.random() < 0.4:  # caps on single markets, beside ordinary stock orders
        top["scope"]["order"]["instrument_classes"].append("event_contract")
        top["scope"]["order"]["market_caps_minor"] = {"RAIN": 5_000}
    out = [top]
    for hop in range(r.choice(RUN["chain_lengths"])):
        b = out[-1] if not hop else copy.deepcopy(out[-1])
        for rail in b["rails"]:
            key, all_, _ = LISTS[rail]
            has = b["scope"][rail].get(key)
            if has is None and r.random() < 0.35:
                b["scope"][rail][key] = r.sample(all_, r.randint(1, 3))
            elif has and len(has) > 1 and r.random() < 0.3:
                b["scope"][rail][key] = has[:-1]
        if hop:
            out.append(b)
    return out


def currency(b: Body, rail: str) -> str:
    sc = b["scope"][rail]
    return str(sc["assets"][0] if rail == "wallet_spend" else sc.get("currencies", ["USD"])[0])


def payment(b: Body, rail: str, **change: Any) -> Body:
    """A payment this grant plainly covers."""
    key, all_, field = LISTS[rail]
    a: Body = {"rail": rail, "venue": b["scope"][rail]["venues"][0], "amount_minor": 100, "currency": currency(b, rail), field: b["scope"][rail].get(key, all_)[0]}
    more: dict[str, Body] = {"order": {"instrument_class": "us_equity", "side": "buy", "quantity": 1}, "ach": {"direction": "credit", "payee_class": "third_party"}, "wallet_spend": {},
          "card": {"merchant_category": "5942", "merchant_country": "US", "authorization_kind": "initial"}}
    return a | more[rail] | change


class World:
    """One region with fresh books. Every payment is asked on its own unless ``keep`` is set."""

    def __init__(self) -> None:
        self.reg, self.state, self.n = Registry(), RegionState("r01", {POLICY.version}, NOW), 0
        self.reg.keys = {p: harness_private_key(p).public_key() for p in (HUMAN, "agent:a0", "agent:a1", "agent:a2")}

    def bodies(self, chain: list[Body], tag: str) -> list[tuple[Body, Any]]:
        """Each hop's full body and its signature, whatever it says."""
        out: list[tuple[Body, Any]] = []
        for n, b in enumerate(chain):
            who = HUMAN if n == 0 else f"agent:a{n - 1}"
            body = {**b, "grantor": who, "grantee": f"agent:a{n}", "parent": out[-1][1].grant_hash if out else None, "nonce": f"{tag}-{n}"}
            out.append((body, sign_anyway(body, harness_private_key(who))))
        return out

    def ask(self, leaf: str, depth: int, a: Body, keep: bool = False) -> C.CheckResult:
        self.n += 1
        action = {"action_id": synthetic_action_id(f"sl-{self.n}"), "by": f"agent:a{depth - 1}", "grant": leaf, "principal_account": HUMAN, "client_ts_us": NOW, "policy_version": POLICY.version, **a}
        res = check(action, NOW, self.state, self.reg, POLICY)
        if keep:
            record(res, action, NOW, self.state)
        return res


def refusal(do: Callable[[], Any]) -> str | None:
    """What a refusal says, or None if there was none."""
    try:
        do()
    except GrantRefused as e:
        return str(e)
    except EncodingError:
        return ""  # stopped, but the person is not told which limit
    except ValueError as e:
        return str(e)  # the older test of a grant's fields, behind this one
    return None


def sign(body: Body) -> Any:
    return G.sign_grant(body, harness_private_key(body["grantor"]))


# ---------------------------------------------------------------- one generated chain

def invent(r: random.Random, b: Body) -> tuple[str, str, str | None]:
    """Put one limit nobody enforces into ``b``. Returns (place, its name, the kind of payment it is about, or None for all)."""
    place, value = r.choice(["scope", "scope", "limits", "velocity", "rails", "top"]), copy.deepcopy(r.choice(VALUES))
    if place == "rails":
        name = r.choice(["wire", "check", "Order", "cash", "ach "])
        b["rails"].append(name)
        b["scope"][name] = r.choice([{}, {"venues": ["bank"]}])
        return place, name, name
    if place == "scope":
        rail = r.choice(b["rails"])
        name = r.choice([w for w in WORDS if w not in ENFORCED[rail]] + [f"x{r.getrandbits(24):06x}"])
        b["scope"][rail][name] = value
        return place, name, rail
    name = r.choice([*WORDS, f"x{r.getrandbits(24):06x}"])
    if place == "top":  # beside rails, scope and limits. Not in the frozen list: added after the review
        b[name] = value
        return place, name, None
    (b["limits"] if place == "limits" else b["limits"]["velocity"])[name] = value
    return place, name, None


def run_chain(i: int, seed: int) -> Counter[str]:
    r, w, out = random.Random(f"{seed}:{i}"), World(), Counter({"grants_generated": 1})
    chain = make_chain(r)
    leaf, depth = "", len(chain)
    out[f"hops_{depth}"] += 1
    for body, g in w.bodies(chain, f"good-{i}"):
        if refusal(lambda b=body: sign(b)) or refusal(lambda g=g: w.reg.add(g)):  # type: ignore[misc]
            out["good_grants_refused_at_signing"] += 1
            plant_grant(w.reg, g)
        leaf = g.grant_hash
    last = chain[-1]
    for rail in last["rails"]:
        key, _, field = LISTS[rail]
        out["good_payments"] += 1
        out["payments_denied_under_a_good_grant_that_the_rules_allow"] += not w.ask(leaf, depth, payment(last, rail)).allowed
        other = {"currency": "EUR" if currency(last, rail) == "USD" else "USD"}
        for wrong in [other] + ([{field: "someone-else"}, {field: last["scope"][rail][key][0][:-1]}] if key in last["scope"][rail] else []):
            out["forbidden_payments"] += 1
            out["allowed_outside_a_list_or_in_another_currency"] += w.ask(leaf, depth, payment(last, rail, **wrong)).allowed

    held = [r_ for r_ in last["rails"] if r_ in ("order", "ach") and LISTS[r_][0] in last["scope"][r_]]
    if held and depth < 3:  # pass it on without a list
        rail = r.choice(held)
        child = copy.deepcopy(last)
        del child["scope"][rail][LISTS[rail][0]]
        for _, g in w.bodies([*chain, child], f"good-{i}")[-1:]:
            w.reg.add(g)
            out["lists_dropped"] += 1
            out["allowed_after_a_list_was_dropped"] += w.ask(g.grant_hash, depth + 1, payment(last, rail)).allowed

    longer = [r_ for r_ in last["rails"] if set(last["scope"][r_].get(LISTS[r_][0], LISTS[r_][1])) != set(LISTS[r_][1])]
    if longer and depth < 3:  # pass it on with one more name than it holds
        rail = r.choice(longer)
        key, all_, field = LISTS[rail]
        extra = next(x for x in all_ if x not in last["scope"][rail][key])
        child = copy.deepcopy(last)
        child["scope"][rail][key] = [*last["scope"][rail][key], extra]
        (_, g), = w.bodies([*chain, child], f"good-{i}")[-1:]
        w.reg.add(g)
        out["lists_lengthened"] += 1
        out["allowed_after_a_list_was_lengthened"] += w.ask(g.grant_hash, depth + 1, payment(last, rail, **{field: extra})).allowed

    bad, hop, inherits = copy.deepcopy(chain), r.randrange(depth), r.random() < 0.5
    place, name, about = invent(r, bad[hop])
    out[f"place_{place}"] += 1
    if inherits:  # the grants below it repeat the limit, or leave it out
        for b in bad[hop + 1:]:
            if place == "scope" and about in b["scope"]:
                b["scope"][about][name] = copy.deepcopy(bad[hop]["scope"][about][name])
            elif place in ("limits", "velocity"):
                src, dst = (x["limits"] if place == "limits" else x["limits"]["velocity"] for x in (bad[hop], b))
                dst[name] = copy.deepcopy(src[name])
    signed = w.bodies(bad, f"bad-{i}")
    body, g = signed[hop]
    before = dict(w.reg.grants)
    said = refusal(lambda: sign(body)), refusal(lambda: w.reg.add(g))
    out["accepted_at_signing_with_an_invented_limit"] += said[0] is None
    out["accepted_on_loading_with_an_invented_limit"] += said[1] is None
    out["refused_without_naming_the_limit"] += any(s is not None and name not in s for s in said)
    out["registry_changed_by_a_refused_grant"] += said[1] is not None and w.reg.grants != before
    for _, x in signed:
        plant_grant(w.reg, x)
    leaf = signed[-1][1].grant_hash
    for rail in last["rails"]:
        res = w.ask(leaf, depth, payment(last, rail))
        if about in (None, rail):
            out["stopped_kinds"] += 1
            out["allowed_past_signing_for_the_kind_the_limit_is_about"] += res.allowed
        else:
            out["other_kinds"] += 1
            out["denied_past_signing_for_a_kind_it_is_not_about"] += not res.allowed
    if place == "rails":
        out["stopped_kinds"] += 1
        out["allowed_past_signing_for_the_kind_the_limit_is_about"] += w.ask(leaf, depth, {**payment(last, last["rails"][0]), "rail": name, "venue": "bank"}).allowed
    return out


# ---------------------------------------------------------------- the written cases

def edit(b: Body, *path: str, to: Any) -> Body:
    b = copy.deepcopy(b)
    at = b
    for p in path[:-1]:
        at = at[p]
    at[path[-1]] = to
    return b


def signing_cases() -> dict[str, list[tuple[Body, list[str] | None]]]:
    """Each case: a grant, and the words its refusal must hold, or None when it must be accepted."""
    all3, order = dollars(["order", "ach", "card"]), dollars(["order"])
    wallet, both = dollars(["wallet_spend"]), dollars(["order", "wallet_spend"])
    events = edit(order, "scope", "order", "market_caps_minor", to={"RAIN": 500})
    mixed = edit(events, "scope", "order", "instrument_classes", to=["us_equity", "event_contract"])
    named = list[tuple[Body, list[str] | None]]
    cap, speed = ("limits", "notional_cap_minor"), ("limits", "velocity")
    return {
        "S01": [(edit(b, "scope", rail, "max_per_payee", to=5), ["max_per_payee", rail]) for b in (all3, wallet) for rail in b["rails"]],
        "S02": [(edit(order, "limits", "daily_cap_minor", to=5), ["daily_cap_minor", "notional_cap_minor"]), (edit(order, *speed, "max_amount_minor", to=5), ["max_amount_minor", "per_action_cap_minor"])],
        "S03": [(edit(edit(order, "rails", to=["order", "wire"]), "scope", "wire", to={}), ["wire"])],
        "S04": named([(edit(order, "scope", "order", "venues", to=v), ["venues"]) for v in ("sim", [1], [""], [["sim"]], None, {"sim": 1})]
               + [(edit(all3, "scope", "ach", "payee_allowlist", to="acct-1"), ["payee_allowlist"]), (edit(order, "rails", to="order"), ["rails"])]),
        "S05": named([(edit(order, *where, to=v), [where[-1]]) for where in (cap, ("limits", "per_action_cap_minor"), (*speed, "max_actions"), (*speed, "per_seconds")) for v in (-1, 1.5, True, "5", None)]
               + [(edit(order, *speed, "per_seconds", to=0), ["per_seconds"]), (edit(mixed, "scope", "order", "market_caps_minor", to={"RAIN": -1}), ["market_caps_minor"])]),
        "S06": [(both, ["USD", "USDC"]), (edit(order, "scope", "order", "currencies", to=["USD", "EUR"]), ["USD", "EUR"]), (edit(wallet, "scope", "wallet_spend", "assets", to=["USDC", "ETH"]), ["USDC", "ETH"]),
                (edit(all3, "scope", "ach", "currencies", to=["EUR"]), ["USD", "EUR"])],
        "S07": [(mixed, None)],
        "S08": [(events, ["market_caps_minor", "event contracts"])],
    }


class Key:
    """A key that counts how often it signs."""

    def __init__(self) -> None:
        self.used = 0

    def sign(self, message: bytes) -> bytes:
        self.used += 1
        return harness_private_key(HUMAN).sign(message)


def written_cases() -> dict[str, bool]:
    got: dict[str, bool] = {}
    w, loads, stored, page = World(), [], [], []
    head = {"grantor": HUMAN, "grantee": "agent:a0", "parent": None, "nonce": "written"}
    (_, good), = w.bodies([dollars(["order"])], "before")
    plant_grant(w.reg, good)
    for name, items in signing_cases().items():
        ok = []
        for b, words in items:
            body, key, before = {**b, **head}, Key(), dict(w.reg.grants)
            said = refusal(lambda b=body, k=key: G.sign_grant(b, k))  # type: ignore[misc]
            ok.append(said is None if words is None else said is not None and all(x in said for x in words))
            if words is not None:
                try:
                    g = sign_anyway(body, harness_private_key(HUMAN))
                    loads.append((loaded := refusal(lambda g=g: w.reg.add(g))) is not None and loaded == said)  # type: ignore[misc]
                except EncodingError:
                    pass  # a fraction has no signed form, so nobody can have signed it elsewhere
                stored.append(key.used == 0 and w.reg.grants == before)
            page.append((request_problems(body, HUMAN, NOW, {}) == []) == (said is None))
        got[name] = all(ok)
    got["S09"] = all(loads)
    got["S10"] = all(stored) and w.ask(good.grant_hash, 1, payment(dollars(["order"]), "order")).allowed
    full = edit(edit(dollars(["order", "ach"], "EUR"), "scope", "order", "instruments", to=["VTI"]), "scope", "ach", "payee_allowlist", to=["acct-water"])
    shown = [Pages(SimpleNamespace(weaken=None), "").facts({**b, **head}) for b in (full, dollars(["order", "ach"]))]  # type: ignore[arg-type]
    got["S11"] = all(page) and all(x in shown[0] for x in ("VTI", "acct-water", "EUR")) and "USD" in shown[1] and "any" in shown[1]
    return got | payment_cases()


def malformed(do: Callable[[], Any]) -> bool:
    try:
        do()
    except GrantRefused:
        return False
    except ValueError:
        return True
    return False


def payment_cases() -> dict[str, bool]:
    got: dict[str, bool] = {}

    def world(max_total: int = 1_000, times: int = 100, extra: str | None = None) -> tuple[World, str, Body]:
        b = dollars(["order"])
        b["limits"] = {"notional_cap_minor": max_total, "per_action_cap_minor": 1_000, "velocity": {"max_actions": times, "per_seconds": 60}}
        b["region_shares_minor"] = {"r01": max_total}
        if extra:
            b["rails"].append(extra)
            b["scope"][extra] = {"venues": ["sim"]}
        w = World()
        (_, g), = w.bodies([b], "pay")
        return w, plant_grant(w.reg, g), b

    w, h, b = world()
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r01.log"
        log, _ = DecisionLog.open(path, w.state, w.reg, level="os")
        size, ok = path.stat().st_size, []
        for i, amount in enumerate((-1, 1.5, True, False, "100", None)):
            a = {"action_id": synthetic_action_id(f"bad-{i}"), "by": "agent:a0", "grant": h, "principal_account": HUMAN, "client_ts_us": NOW, "policy_version": POLICY.version, **payment(b, "order", amount_minor=amount)}
            fine = {**a, "action_id": synthetic_action_id(f"fine-{i}"), "amount_minor": 1}
            ok.append(malformed(lambda a=a: check(a, NOW, w.state, w.reg, POLICY)))  # type: ignore[misc]
            ok.append(malformed(lambda a=a, f=fine: log.decide([(f, NOW), (a, NOW)], w.state, w.reg, POLICY, lambda act, res, at, st: _receipt_body(act, res, at, st, DOC))))  # type: ignore[misc]
        got["N01"] = all(ok) and path.stat().st_size == size and not w.state.ledger and not w.state.decided_action_ids
        log.close()

    w, h, b = world()
    for _ in range(20):
        w.ask(h, 1, payment(b, "order", amount_minor=500), keep=True)
        malformed(lambda: w.ask(h, 1, payment(b, "order", amount_minor=-500), keep=True))
    got["N02"] = sum(e.amount_minor for e in w.state.ledger) == 1_000

    w, h, b = world(times=1)
    got["N03"] = [w.ask(h, 1, payment(b, "order", amount_minor=0), keep=True).reason.value for _ in range(2)] == ["ok", "velocity"]
    w, h, b = world(extra="wire")
    got["N04"] = not w.ask(h, 1, {**payment(b, "order"), "rail": "wire"}).allowed and w.ask(h, 1, payment(b, "order")).allowed
    return got


# ---------------------------------------------------------------- the run

ZERO = [k for k, v in RUN.items() if v == 0 and k != "grants_generated"]
ALSO_ZERO = ["accepted_on_loading_with_an_invented_limit", "registry_changed_by_a_refused_grant", "allowed_outside_a_list_or_in_another_currency", "allowed_after_a_list_was_dropped", "allowed_after_a_list_was_lengthened"]
REACHED = ["good_payments", "forbidden_payments", "lists_dropped", "lists_lengthened", "stopped_kinds", "other_kinds", *(f"place_{p}" for p in ("scope", "limits", "velocity", "rails", "top")), *(f"hops_{n}" for n in (1, 2, 3))]


def part(start: int, stop: int, seed: int, weaken: str | None) -> tuple[Counter[str], list[str]]:
    """A stretch of chains; the first stretch also runs the written cases. Returns the counts and the cases that failed."""
    c: Counter[str] = Counter()
    with ExitStack() as stack:
        for where, name, broken in BROKEN[weaken] if weaken else []:
            stack.enter_context(mock.patch.object(where, name, broken))
        for i in range(start, stop):
            c.update(run_chain(i, seed))
        return c, [k for k, ok in written_cases().items() if not ok] if start == 0 else []


def run(n: int, seed: int, weaken: str | None, pool: ProcessPoolExecutor, workers: int) -> tuple[Counter[str], list[str]]:
    step = max(50, n // (workers * 4))
    c, failed = Counter[str](), list[str]()
    for x, f in pool.map(part, *zip(*((a, min(a + step, n), seed, weaken) for a in range(0, n, step)), strict=True)):
        c.update(x)
        failed += f
    return c, failed


def wrong(c: Counter[str], failed: list[str]) -> list[str]:
    return [f"{k}: {c[k]}" for k in ZERO + ALSO_ZERO if c[k]] + [f"case {k}" for k in failed]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chains", type=int, default=RUN["grants_generated"])
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--weaken", choices=sorted(BROKEN))
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--report", default="build/silent-limits/report.json")
    args = ap.parse_args(argv)
    began = time.time()
    with ProcessPoolExecutor(args.workers) as pool:
        c, failed = run(args.chains, args.seed, args.weaken, pool, args.workers)
        problems = wrong(c, failed)
        if args.weaken:
            print(f"{args.weaken} ({EXPECTED['broken_checkers_must_be_caught'][args.weaken]}): {problems}")
            return 1 if problems else 0
        broken = [{"id": k, "what": what, "found": (f := wrong(*run(min(args.chains, 800), args.seed, k, pool, args.workers))), "caught": bool(f)}
                  for k, what in EXPECTED["broken_checkers_must_be_caught"].items()]
    problems += [f"never tried: {k}" for k in REACHED if not c[k]] + [f"{b['id']} was not caught: {b['what']}" for b in broken if not b["caught"]]
    if args.chains < RUN["grants_generated"]:
        problems.append("fewer grants than the frozen number")
    names = [x["id"] for k in ("signing_and_loading", "payments") for x in EXPECTED[k]]
    report = {"label": EXPECTED["label"], "seed": args.seed, "grants_generated": c["grants_generated"], "measures": {k: c[k] for k in ZERO + ALSO_ZERO}, "stats": dict(sorted(c.items())),
              "cases": {k: k not in failed for k in names}, "broken": broken, "pass": not problems, "problems": problems, "seconds": round(time.time() - began, 1)}
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1) + "\n")
    print(f"{c['grants_generated']:,} generated grant chains (synthetic), one invented limit in each: {c['stopped_kinds']:,} payments it is about, {c['other_kinds']:,} it is not about, "
          f"{c['good_payments']:,} under the same grants without it")
    for k in ZERO + ALSO_ZERO:
        print(f"  {k.replace('_', ' ')}: {c[k]}")
    print(f"written cases: {len(names) - len(failed)}/{len(names)}")
    for b in broken:
        print(f"  {'caught' if b['caught'] else 'MISSED'} {b['id']} {b['what']}: {', '.join(b['found'][:3])}{' and more' if len(b['found']) > 3 else ''}")
    print(("PASS" if not problems else "FAIL\n  " + "\n  ".join(problems)) + f"  ({report['seconds']} s)")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
