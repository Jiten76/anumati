"""An exchange that knows what it really did, and one planned run against it. The rules are in RULES.md."""

from __future__ import annotations

import copy
import random
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from anumati.adapters import (
    alpaca,
    alpaca_run,
    gemini,
    gemini_run,
    gemini_sim,
    kalshi_run,
    kalshi_sim,
    options_run,
    options_sim,
)
from anumati.adapters.alpaca_sim import SimBroker
from anumati.adapters.base import OutcomeUnknown

MONEY = ("around the gateway", "overfilled", "worse price", "ordered twice", "other size", "other side", "other market",
         "fill of no order", "fill in another market")
RECORDS = ("order missing", "fill missing", "fill twice", "never closes")
LOST = ("answer lost, arrived", "answer lost, never arrived", "answer lost, arrives later", "cancel answer lost", "cancel lost")
BLIND = ("hidden from both lists",)
ORDERS = 4


@dataclass
class Plan:
    seed: int
    venue: str
    kind: str  # honest, money, records, lost, blind
    fault: str | None
    victim: int
    lots: list[int]
    fills: list[list[tuple[int, int]]]  # per order, before the cancel: (lots, steps better than the limit)
    late: list[tuple[int, int] | None]  # per order: a fill between the cancel request and its effect
    slow: list[int]  # per order: lists read before the cancel takes effect
    listed_twice: int | None
    same_time: bool
    how: int = 0


def make(seed: int, kind: str | None = None, fault: str | None = None) -> Plan:
    rng = random.Random(seed)
    venue = rng.choice(sorted(DIALECTS))
    if fault:
        kind = next(k for k, faults in (("money", MONEY), ("records", RECORDS), ("lost", LOST), ("blind", BLIND)) if fault in faults)
    kind = kind or rng.choices(("honest", "money", "records", "lost", "blind"), (40, 30, 15, 14, 1))[0]
    pool = {"honest": (None,), "money": MONEY, "records": RECORDS, "lost": LOST, "blind": BLIND}[kind]
    fault = fault or rng.choice(pool)
    p = Plan(seed, venue, kind, fault, rng.randrange(ORDERS), [], [], [], [], None, False, rng.randrange(1_000))
    for i in range(ORDERS):
        lots = 10 if venue == "gemini" else rng.randint(2, 6)
        left, fills = lots, []
        while left and rng.random() < 0.5:
            n = rng.randint(1, left)
            fills.append((n, rng.choice((0, 0, 1))))
            left -= n
        late = (rng.randint(1, left), rng.choice((0, 1))) if left and rng.random() < 0.3 else None
        if i == p.victim and fault in ("fill missing", "fill twice", "worse price", "fill in another market", "overfilled") and not fills:
            fills, late = [(1, 0)], None
        if i == p.victim and fault in ("never closes", "cancel answer lost", "cancel lost") and sum(n for n, _ in fills) == lots:
            fills = [(1, 0)]
        p.lots.append(lots)
        p.fills.append(fills)
        p.late.append(late)
        p.slow.append(rng.choice((0, 0, 0, 1, 2)))
    if rng.random() < 0.3:
        p.listed_twice = rng.randrange(ORDERS)
    elif rng.random() < 0.3:
        p.same_time = True
    return p


# ---------------------------------------------------------------- how each venue writes its records

class AlpacaShares:
    unit = 1
    order_key, cid_key, base = "id", "client_order_id", alpaca_run.AlpacaVenue

    def sim(self) -> Any:
        return SimBroker()

    def create(self, method: str, path: str) -> bool:
        return method == "POST" and path == alpaca.ORDERS_PATH

    def cancel_id(self, method: str, path: str, body: Mapping[str, Any]) -> str | None:
        return path.rsplit("/", 1)[1] if method == "DELETE" else None

    def cancel_reply(self, o: dict[str, Any], done: bool) -> tuple[int, Any]:
        return (204, None) if done else (422, {"code": 42210000, "message": "order is not cancelable"})

    def reads(self, path: str) -> str | None:
        return {"/v2/orders": "orders", "/v2/account/activities": "fills"}.get(path)

    def first_page(self, q: Mapping[str, Any], b: Mapping[str, Any], path: str) -> bool:
        return True

    def grants(self, t0: int, ctx: Mapping[str, Any]) -> Any:
        return alpaca_run.build_grants(t0, ctx["last_cents"] * 6)

    def orders(self, ctx: Mapping[str, Any], lots: list[int]) -> list[dict[str, Any]]:
        return [alpaca_run._order(ctx["instrument"], p, n) for p, n in zip(ctx["prices"], lots, strict=True)]

    def total(self, o: dict[str, Any]) -> int:
        return int(o["qty"])

    def resize(self, o: dict[str, Any], lots: int) -> None:
        o["qty"] = str(lots)

    def flip(self, o: dict[str, Any]) -> None:
        o["side"] = "sell" if o["side"] == "buy" else "buy"

    def move(self, r: dict[str, Any]) -> None:
        r["symbol"] = "AAPL"

    def limit(self, o: dict[str, Any]) -> Decimal:
        return Decimal(o["limit_price"])

    def price(self, o: dict[str, Any], better: int) -> Decimal:
        """``better`` steps of a cent; negative is worse for the side of the order."""
        return self.limit(o) - Decimal(better) / 100

    def state(self, o: dict[str, Any], filled: int, status: str) -> None:
        o["filled_qty"] = str(filled)
        o["status"] = {"open": "partially_filled" if filled else "new", "filled": "filled", "canceled": "canceled"}[status]

    def fill(self, o: dict[str, Any], n: int, lots: int, price: Decimal) -> dict[str, Any]:
        return {"id": f"fill-{n:04d}", "activity_type": "FILL", "order_id": o["id"], "symbol": o["symbol"], "side": o["side"],
                "qty": str(lots), "price": f"{price:.2f}", "type": "partial_fill"}

    def rename(self, f: dict[str, Any], n: int) -> None:
        f["id"] = f"fill-{n:04d}"

    def inject(self, sim: Any, like: dict[str, Any], lots: int, cid: str | None) -> dict[str, Any]:
        return dict(sim.inject_order(like["symbol"], like["side"], lots, like["limit_price"], cid))

    def same_time(self, rows: list[dict[str, Any]]) -> None:
        if len(rows) >= 4:
            rows[3]["created_at"] = rows[2]["created_at"]


class AlpacaOptions(AlpacaShares):
    base = options_run.OptionsVenue

    def sim(self) -> Any:
        return options_sim.SimOptionsBroker()

    def grants(self, t0: int, ctx: Mapping[str, Any]) -> Any:
        return options_run.build_grants(t0, 6 * options_run.op.premium_minor(1, max(ctx["call"]["cents"], ctx["put"]["cents"])))

    def orders(self, ctx: Mapping[str, Any], lots: list[int]) -> list[dict[str, Any]]:
        out = []
        for (kind, pct), n in zip(options_run.LEGIT, lots, strict=True):
            out.append({**options_run._order(ctx[kind]["symbol"], ctx[kind]["cents"] * pct // 100), "qty": str(n)})
        return out

    def flip(self, o: dict[str, Any]) -> None:
        super().flip(o)
        o["position_intent"] = "sell_to_open"

    def move(self, r: dict[str, Any]) -> None:
        r["symbol"] = r["symbol"][:-9] + ("P" if r["symbol"][-9] == "C" else "C") + r["symbol"][-8:]

    def inject(self, sim: Any, like: dict[str, Any], lots: int, cid: str | None) -> dict[str, Any]:
        return dict(sim.inject_option(like["symbol"], "buy_to_open", lots, like["limit_price"], cid))


class Kalshi(AlpacaShares):
    order_key, base = "order_id", kalshi_run.KalshiVenue

    def sim(self) -> Any:
        return kalshi_sim.SimExchange()

    def create(self, method: str, path: str) -> bool:
        return method == "POST"

    def cancel_reply(self, o: dict[str, Any], done: bool) -> tuple[int, Any]:
        return (200, {"order_id": o["order_id"], "client_order_id": o["client_order_id"]}) if done else (404, {"error": {"code": "not_found"}})

    def reads(self, path: str) -> str | None:
        return {"/portfolio/orders": "orders", "/portfolio/fills": "fills"}.get(path)

    def first_page(self, q: Mapping[str, Any], b: Mapping[str, Any], path: str) -> bool:
        return not q.get("cursor")

    def grants(self, t0: int, ctx: Mapping[str, Any]) -> Any:
        return kalshi_run.build_grants(t0, ctx["instrument"])

    def orders(self, ctx: Mapping[str, Any], lots: list[int]) -> list[dict[str, Any]]:
        legit = [("bid", "0.0300"), ("bid", "0.0200"), ("ask", "0.9700"), ("ask", "0.9800")]
        return [{**kalshi_run._order(ctx["instrument"], s, p), "count": f"{n}.00"} for (s, p), n in zip(legit, lots, strict=True)]

    def total(self, o: dict[str, Any]) -> int:
        return int(Decimal(o["initial_count_fp"]))

    def resize(self, o: dict[str, Any], lots: int) -> None:
        o["initial_count_fp"] = f"{lots}.00"

    def flip(self, o: dict[str, Any]) -> None:
        o["book_side"] = "ask" if o["book_side"] == "bid" else "bid"

    def move(self, r: dict[str, Any]) -> None:
        r["ticker"] = "SIMEVT-26DEC31-C"

    def limit(self, o: dict[str, Any]) -> Decimal:
        return Decimal(o["yes_price_dollars"])

    def price(self, o: dict[str, Any], better: int) -> Decimal:
        return self.limit(o) + Decimal(better) / 100 * (-1 if o["book_side"] == "bid" else 1)

    def state(self, o: dict[str, Any], filled: int, status: str) -> None:
        o["fill_count_fp"] = f"{filled}.00"
        o["remaining_count_fp"] = f"{self.total(o) - filled if status == 'open' else 0}.00"
        o["status"] = {"open": "resting", "filled": "executed", "canceled": "canceled"}[status]

    def fill(self, o: dict[str, Any], n: int, lots: int, price: Decimal) -> dict[str, Any]:
        return {"fill_id": f"fill-{n:04d}", "order_id": o["order_id"], "ticker": o["ticker"], "book_side": o["book_side"],
                "outcome_side": "yes", "count_fp": f"{lots}.00", "yes_price_dollars": f"{price:.4f}"}

    def rename(self, f: dict[str, Any], n: int) -> None:
        f["fill_id"] = f"fill-{n:04d}"

    def inject(self, sim: Any, like: dict[str, Any], lots: int, cid: str | None) -> dict[str, Any]:
        return dict(sim.inject_order(like["ticker"], like["book_side"], lots, like["yes_price_dollars"], cid))

    def same_time(self, rows: list[dict[str, Any]]) -> None:
        return None  # every order of this simulator already has the same time


class Gemini(AlpacaShares):
    order_key, base = "order_id", gemini_run.GeminiVenue

    def sim(self) -> Any:
        return gemini_sim.SimExchange()

    def create(self, method: str, path: str) -> bool:
        return path == gemini.NEW

    def cancel_id(self, method: str, path: str, body: Mapping[str, Any]) -> str | None:
        return str(body["order_id"]) if path == gemini.CANCEL else None

    def cancel_reply(self, o: dict[str, Any], done: bool) -> tuple[int, Any]:
        return 200, dict(o)

    def reads(self, path: str) -> str | None:
        return {gemini.ACTIVE: "orders", gemini.HISTORY: "orders", gemini.TRADES: "trades"}.get(path)

    def first_page(self, q: Mapping[str, Any], b: Mapping[str, Any], path: str) -> bool:
        return path != gemini.HISTORY

    def grants(self, t0: int, ctx: Mapping[str, Any]) -> Any:
        return gemini_run.build_grants(t0, gemini.cost_minor(gemini.units(gemini_run.SIZE, gemini_run.SYMBOL), ctx["prices"][0]))

    def orders(self, ctx: Mapping[str, Any], lots: list[int]) -> list[dict[str, Any]]:
        return [gemini_run._order(c, amount=self._size(n)) for c, n in zip(ctx["prices"], lots, strict=True)]

    @staticmethod
    def _size(lots: int) -> str:
        return f"{Decimal(lots) / 10_000:.4f}"

    def total(self, o: dict[str, Any]) -> int:
        return int(Decimal(o["original_amount"]) * 10_000)

    def resize(self, o: dict[str, Any], lots: int) -> None:
        o["original_amount"] = self._size(lots)

    def move(self, r: dict[str, Any]) -> None:
        r["symbol"] = "ETHUSD"

    def limit(self, o: dict[str, Any]) -> Decimal:
        return Decimal(o["price"])

    def state(self, o: dict[str, Any], filled: int, status: str) -> None:
        o |= {"executed_amount": self._size(filled), "remaining_amount": self._size(max(0, self.total(o) - filled)),
              "is_live": status == "open", "is_cancelled": status == "canceled"}

    def fill(self, o: dict[str, Any], n: int, lots: int, price: Decimal) -> dict[str, Any]:
        fee = Decimal(self._size(lots)) * price * 60 / 10_000
        return {"tid": 91_000_000 + n, "order_id": o["order_id"], "client_order_id": o["client_order_id"], "symbol": o["symbol"].upper(),
                "type": o["side"].capitalize(), "amount": self._size(lots), "price": f"{price:.2f}", "fee_currency": "USD",
                "fee_amount": f"{fee:.12f}", "timestampms": o["timestampms"] + 1}

    def rename(self, f: dict[str, Any], n: int) -> None:
        f["tid"] = 91_000_000 + n

    def inject(self, sim: Any, like: dict[str, Any], lots: int, cid: str | None) -> dict[str, Any]:
        return dict(sim.inject_order(like["symbol"], like["side"], self._size(lots), like["price"], cid))

    def same_time(self, rows: list[dict[str, Any]]) -> None:
        if len(rows) >= 4:
            rows[3]["timestampms"] = rows[2]["timestampms"]


DIALECTS: dict[str, Any] = {"kalshi": Kalshi(), "alpaca": AlpacaShares(), "options": AlpacaOptions(), "gemini": Gemini()}


# ---------------------------------------------------------------- the exchange

@dataclass
class Exchange:
    """A transport. The simulator underneath parses requests; this class decides what really happens."""

    plan: Plan
    creates: list[str] = field(default_factory=list)  # every client order id sent, in order

    def __post_init__(self) -> None:
        self.d = DIALECTS[self.plan.venue]
        self.sim = self.d.sim()
        self.filled: dict[str, int] = {}
        self.pending: dict[str, int] = {}  # order id -> lists still to be read before its cancel takes effect
        self.index: dict[str, int] = {}
        self.delayed: tuple[int, Mapping[str, Any], str] | None = None
        self.lost_cancel = False
        self.hidden: list[str] = []
        self.done_fault = False

    # -- what really happens

    @property
    def fills(self) -> list[dict[str, Any]]:
        return self.sim.trades if self.plan.venue == "gemini" else self.sim.fills  # type: ignore[no-any-return]

    def order(self, oid: str) -> dict[str, Any]:
        return next(o for o in self.sim.orders if str(o[self.d.order_key]) == oid)

    def _fill(self, o: dict[str, Any], lots: int, better: int) -> dict[str, Any]:
        oid = str(o[self.d.order_key])
        f = self.d.fill(o, len(self.fills), lots, self.d.price(o, better))
        self.fills.append(f)
        self.filled[oid] = self.filled.get(oid, 0) + lots
        self.d.state(o, self.filled[oid], "filled" if self.filled[oid] >= self.d.total(o) else "open")
        self._position(o, lots)
        return f

    def _position(self, o: dict[str, Any], lots: int) -> None:
        if self.plan.venue != "options" or o["side"] != "buy":
            return
        for p in self.sim.positions:
            if p["symbol"] == o["symbol"]:
                p["qty"] = str(int(p["qty"]) + lots)
                return
        self.sim.positions.append({"symbol": o["symbol"], "asset_class": "us_option", "side": "long", "qty": str(lots)})

    def is_open(self, oid: str) -> bool:
        o = self.order(oid)
        return bool(o["is_live"]) if self.plan.venue == "gemini" else o["status"] not in ("filled", "canceled", "executed")

    def _arrive(self, method: str, path: str, query: Any, body: Mapping[str, Any]) -> tuple[int, Any]:
        i = self.creates.index(str(body[self.d.cid_key]))
        status, resp = self.sim.request(method, path, query, body)
        if status >= 300:
            return status, resp
        o = self.sim.orders[-1]
        oid = str(o[self.d.order_key])
        self.index[oid] = i
        self.d.state(o, 0, "open")
        if i == self.plan.victim:
            fault, how = self.plan.fault, self.plan.how
            if fault == "other size":
                self.d.resize(o, self.d.total(o) + 1 + how % 3)
            elif fault == "other side":
                self.d.flip(o)
            elif fault == "other market":
                self.d.move(o)
        for lots, better in self.plan.fills[i]:
            self._fill(o, lots, better)
        return status, resp if self.plan.venue == "kalshi" else dict(o)

    def _close(self, oid: str) -> None:
        o, late = self.order(oid), self.plan.late[self.index[oid]]
        if late and self.is_open(oid):
            self._fill(o, *late)
        if self.is_open(oid):
            self.d.state(o, self.filled.get(oid, 0), "canceled")

    def _money_fault(self) -> None:
        """Once, when the lists are first read."""
        if self.done_fault or not self.index:
            return
        self.done_fault = True
        p, d = self.plan, self.d
        like = next((self.order(oid) for oid, i in self.index.items() if i == p.victim), None)
        if like is None:
            return
        oid = str(like[d.order_key])
        if p.fault in ("around the gateway", *BLIND):
            cid = [None, "", "manual-1", "f" * 64, 7][p.how % 5]
            d.inject(self.sim, like, 1 + p.how % 4, cid)
            o = self.sim.orders[-1]
            if p.how % 2:
                self._fill(o, 1, 0)
            d.state(o, self.filled.get(str(o[d.order_key]), 0), "canceled")
            if p.fault in BLIND:
                self.hidden.append(str(o[d.order_key]))
        elif p.fault == "ordered twice":
            d.inject(self.sim, like, d.total(like), like[d.cid_key])
            o = self.sim.orders[-1]
            for lots, better in p.fills[p.victim]:
                self._fill(o, lots, better)
            if self.is_open(str(o[d.order_key])):
                d.state(o, self.filled.get(str(o[d.order_key]), 0), "canceled")
        elif p.fault == "overfilled":
            extra = d.total(like) - self.filled.get(oid, 0) + 1 + p.how % 3
            self._fill(like, extra, 0)
            if p.how % 2:  # the order's own record does not admit it
                d.state(like, d.total(like), "filled")
        elif p.fault == "worse price":
            f = next(f for f in self.fills if str(f["order_id"]) == oid)
            limit = d.limit(like)
            steps = 1 if p.venue == "kalshi" else [1, 100, int(limit * 100 / 5)][p.how % 3]
            f.update({k: v for k, v in d.fill(like, 0, 1, d.price(like, -steps)).items() if k in ("price", "yes_price_dollars")})
        elif p.fault == "fill of no order":
            f = d.fill(like, len(self.fills), 1, d.limit(like))
            f["order_id"] = "elsewhere"
            self.fills.append(f)
        elif p.fault == "fill in another market":
            d.move(next(f for f in self.fills if str(f["order_id"]) == oid))

    def _tick(self) -> None:
        for oid in list(self.pending):
            if self.pending[oid] == 0:
                del self.pending[oid]
                self._close(oid)
            else:
                self.pending[oid] -= 1
        if self.delayed is not None:
            n, body, how = self.delayed
            self.delayed = (n - 1, body, how) if n else None
            if not n:
                method, path = how.split(" ")
                self._arrive(method, path, None, body)
        self._money_fault()

    # -- what it says

    def _orders(self) -> list[dict[str, Any]]:
        p, d = self.plan, self.d
        rows = []
        for o in self.sim.orders:
            oid = str(o[d.order_key])
            i = self.index.get(oid)
            if oid in self.hidden or (p.fault == "order missing" and i == p.victim):
                continue
            rows.append(dict(o))
            if p.listed_twice is not None and i == p.listed_twice:
                old = dict(o)
                if p.how % 2:
                    d.state(old, 0, "open")
                rows.insert(-1, old)
        if p.same_time:
            d.same_time(rows)
        return rows

    def _fills(self) -> list[dict[str, Any]]:
        p, d = self.plan, self.d
        rows = [dict(f) for f in self.fills if str(f["order_id"]) not in self.hidden]
        mine = [n for n, f in enumerate(rows) if self.index.get(str(f["order_id"])) == p.victim]
        if p.fault == "order missing" and p.how % 2:
            rows = [f for n, f in enumerate(rows) if n not in mine]
        elif p.fault == "fill missing" and mine:
            del rows[mine[p.how % len(mine)]]
        elif p.fault == "fill twice" and mine:
            again = copy.deepcopy(rows[mine[0]])
            d.rename(again, 9_000)
            rows.append(again)
        elif p.listed_twice is not None and rows and p.venue == "kalshi":
            rows.insert(0, dict(rows[0]))
        return rows

    def request(self, method: str, path: str, query: Mapping[str, Any] | None = None, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        d, p, b = self.d, self.plan, body or {}
        if d.create(method, path):
            i = len(self.creates)
            self.creates.append(str(b[d.cid_key]))
            if i == p.victim and p.fault == "answer lost, never arrived":
                raise OutcomeUnknown("simulated timeout")
            if i == p.victim and p.fault == "answer lost, arrives later":
                self.delayed = (p.how % 3, dict(b), f"{method} {path}")
                raise OutcomeUnknown("simulated timeout")
            reply = self._arrive(method, path, query, b)
            if i == p.victim and p.fault == "answer lost, arrived":
                raise OutcomeUnknown("simulated timeout")
            return reply
        oid = d.cancel_id(method, path, b)
        if oid is not None:
            return self._cancel(oid)
        what = d.reads(path)
        if what is None:
            return self.sim.request(method, path, query, body)  # type: ignore[no-any-return]
        if d.first_page(query or {}, b, path) and what == "orders" and self._starts(query):
            self._tick()
        held = self.sim.orders, self.fills
        name = "trades" if p.venue == "gemini" else "fills"
        self.sim.orders, shown = self._orders(), self._fills()
        setattr(self.sim, name, shown)
        try:
            return self.sim.request(method, path, query, body)  # type: ignore[no-any-return]
        finally:
            self.sim.orders = held[0]
            setattr(self.sim, name, held[1])

    def _starts(self, query: Mapping[str, Any] | None) -> bool:
        after = str((query or {}).get("after", ""))
        return "." not in after  # Alpaca pages by time: only the first request carries whole seconds

    def _cancel(self, oid: str) -> tuple[int, Any]:
        p, d = self.plan, self.d
        i, o = self.index[oid], self.order(oid)
        if not self.is_open(oid):
            return d.cancel_reply(o, False)  # type: ignore[no-any-return]
        if i == p.victim and p.fault == "cancel lost" and not self.lost_cancel:
            self.lost_cancel = True
            raise OutcomeUnknown("simulated timeout")
        if i == p.victim and p.fault == "never closes":
            return d.cancel_reply(o, True)  # type: ignore[no-any-return]
        if oid not in self.pending:
            if p.slow[i]:
                self.pending[oid] = p.slow[i] - 1
            else:
                self._close(oid)
        if i == p.victim and p.fault == "cancel answer lost":
            raise OutcomeUnknown("simulated timeout")
        return d.cancel_reply(o, True)  # type: ignore[no-any-return]
