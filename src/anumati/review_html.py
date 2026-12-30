"""How the review desk looks (M15, decision 0022). Plain HTML, no scripts.

Everything that came from a file goes through ``show``: escaped, and every character outside printable
ASCII spelled out by its code, so a hidden, reversed or lookalike character cannot pass unseen.
"""

from __future__ import annotations

import html
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

from anumati.limits import DOLLARS_UNLESS_SAID, FLOOR, OPTIONAL, currencies
from anumati.review import MAX_FILES, Desk, Request, Run, most_at_once, most_in_total, most_often
from anumati.scope import shares_sound

PAGE_ROWS = 50
RAILS = {"order": "place orders", "wallet_spend": "pay from a wallet", "ach": "send bank transfers", "card": "pay by card"}
RULES = {"venues": "Where", "instrument_classes": "What it can trade", "sides": "Buy or sell", "market_caps_minor": "Most in each market (event contracts only)", "instruments": "Which ones", "assets": "Paying with",
         "payee_allowlist": "Who can be paid", "directions": "Direction", "counterparty_classes": "Kinds of account", "currencies": "Currency",
         "merchant_categories": "Merchant categories", "any_merchant_categories": "Categories where any merchant is allowed", "merchant_countries": "Merchant countries"}
STATES = {"active": "Active", "early": "Not started", "expired": "Expired", "revoked": "Revoked", "stopping": "Stopping", "stopped": "Stopped", "invalid": "Not valid"}
REASONS = {
    "ok": "Inside its limits", "over_notional": "Over the money limit", "velocity": "Too many in too short a time", "expired": "The grant had expired",
    "not_yet_valid": "The grant had not started", "revoked": "The grant was revoked", "stale_revocation_view": "The region could not be sure nothing was revoked",
    "scope_widened": "An agent was given more than the one above it had", "scope_not_granted": "Not something the grant covers", "wrong_principal": "The wrong agent or account",
    "non_human_root": "No person at the start of the chain", "chain_broken": "A link in the chain is missing", "bad_signature": "A signature does not verify",
    "missing_delegation": "No such grant", "replayed": "Already used once", "clock_skew": "The clock was too far off", "ancestor_cap_exhausted": "A grant above it had run out",
    "region_share_exhausted": "The region had used its share", "payee_not_allowed": "The payee is not on the signed list", "over_market_cap": "Over the limit for that market",
    "policy_version_mismatch": "The rules version is not held", "merchant_category_not_allowed": "The merchant's category is not allowed"}
REFUSALS = {
    "wrong_pin": ("That PIN is not right", "Nothing was signed. After five wrong PINs in a row the signer locks."),
    "pin_needed": ("The PIN is needed to approve", "Nothing was signed."),
    "locked": ("The signer has locked", "Too many wrong PINs. Nothing was signed, and nothing can be until you start the signer again."),
    "signer_down": ("The signer did not answer", "Nothing was approved. Check that it is running, then try again."),
    "changed": ("This request has changed or gone", "Nothing was signed. Go back and read what is there now."),
    "rejected": ("You rejected this request", "Nothing was signed. The agent has to ask again with a new request."),
    "not_offered": ("This request cannot be approved", "Nothing was signed. The request's own page says why."),
    "already_approved": ("This is already approved", "To stop it, revoke the grant."),
    "disk": ("The disk could not be written", "Nothing was changed. Check the disk, then try again."),
    "unknown": ("There is no such grant", "Nothing was changed."),
    "not_revoked": ("Not revoked: the grant is still active",
                    "The revocation could not be signed, so none was sent. While its signer is down the regions stop hearing from it, and within about "
                    "{slo} seconds they deny everything. Start the signer, or the desk, then revoke again."),
}

CSS = """
:root{color-scheme:light dark;--bg:#f7f6f2;--card:#fff;--ink:#1c1b18;--soft:#5d5a52;--line:#dedbd2;--go:#1d6b46;--stop:#a8281c;--warn:#7a4d00;--warnbg:#fdf1d8;--mark:#ffe08a;--markink:#1c1b18}
@media(prefers-color-scheme:dark){:root{--bg:#171614;--card:#211f1c;--ink:#efece4;--soft:#b0aba0;--line:#3a3732;--go:#7fcfa5;--stop:#ff9a8c;--warn:#f3c877;--warnbg:#3a2d12;--mark:#6b5200;--markink:#fff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;font-variant-numeric:lining-nums}
main,header{max-width:860px;margin:0 auto;padding:0 20px}
header{display:flex;flex-wrap:wrap;gap:4px 24px;align-items:baseline;padding-top:20px;padding-bottom:14px;border-bottom:1px solid var(--line)}
header b{font:600 19px Georgia,serif;margin-right:auto}
nav{display:flex;gap:20px}nav a{color:var(--soft);text-decoration:none;padding:4px 0}
nav a[aria-current]{color:var(--ink);font-weight:600;border-bottom:2px solid var(--ink)}
.sim{color:var(--soft);font-size:14px;max-width:860px;margin:10px auto 0;padding:0 20px}
h1{font:400 32px/1.25 Georgia,"Iowan Old Style",serif;margin:36px 0 8px;overflow-wrap:anywhere}
h2{font-size:18px;margin:36px 0 10px}p{margin:8px 0}a{color:inherit}.soft{color:var(--soft)}
.v{overflow-wrap:anywhere;white-space:pre-wrap}mark{background:var(--mark);color:var(--markink);border-radius:3px;padding:0 2px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:24px;margin:28px 0}
.facts div{border-top:2px solid var(--ink);padding-top:10px}.facts strong{display:block;font:400 30px/1.2 Georgia,serif;overflow-wrap:anywhere}.facts span{color:var(--soft);font-size:15px}
dl{display:grid;grid-template-columns:minmax(120px,220px) 1fr;gap:8px 20px;margin:16px 0}dt{color:var(--soft)}dd{margin:0;min-width:0}
.item{display:block;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin:12px 0;text-decoration:none}
a.item:hover{border-color:var(--ink)}.item p{margin:4px 0 0}.item b{font-weight:600;overflow-wrap:anywhere}.item .row{display:flex;gap:16px;justify-content:space-between;align-items:baseline}
.under{margin-left:28px}.note{background:var(--warnbg);color:var(--warn);border-radius:10px;padding:14px 18px;margin:18px 0}
.state{white-space:nowrap;font-weight:600}.active,.good{color:var(--go)}.revoked,.stopped,.invalid,.bad{color:var(--stop)}.early,.expired,.stopping,.unsure{color:var(--warn)}
form.act{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:20px;margin:28px 0;display:flex;flex-wrap:wrap;gap:14px;align-items:end}
label{display:block;font-size:15px;color:var(--soft)}input[type=password]{display:block;font:inherit;font-size:18px;padding:9px 12px;width:240px;max-width:100%;border:1px solid var(--soft);border-radius:8px;background:var(--bg);color:var(--ink)}
button,.button{font:600 16px system-ui,sans-serif;padding:11px 22px;border-radius:8px;border:1px solid var(--ink);background:none;color:var(--ink);cursor:pointer;text-decoration:none;display:inline-block}
button.go{background:var(--go);border-color:var(--go);color:var(--bg)}button.stop{background:var(--stop);border-color:var(--stop);color:var(--bg)}
:focus-visible{outline:3px solid var(--warn);outline-offset:2px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:15px}th{text-align:left;color:var(--soft);font-weight:500}th,td{padding:8px 14px 8px 0;border-bottom:1px solid var(--line);vertical-align:top}
td.n{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}.links{display:flex;flex-wrap:wrap;gap:18px;margin:14px 0}.links [aria-current]{font-weight:600;text-decoration:none}
@media(max-width:560px){h1{font-size:26px}dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:10px}.under{margin-left:14px}}
"""


def show(v: Any) -> str:
    """Text from outside, safe to put in the page and hiding nothing."""
    out = []
    for c in str(v):
        if " " <= c <= "~":
            out.append(html.escape(c))
        else:
            seen = html.escape(c) + " " if unicodedata.category(c)[0] in "LNPS" else ""  # letters and signs are drawn too; the rest only named
            out.append(f"<mark>{seen}[U+{ord(c):04X}]</mark>")
    return f'<span class="v">{"".join(out)}</span>'


Show = Callable[[Any], str]


def when(us: Any) -> str:
    try:
        return datetime.fromtimestamp(us / 1_000_000, UTC).strftime("%-d %b %Y, %H:%M:%S UTC")
    except (OSError, OverflowError, TypeError, ValueError):
        return "no readable date"


def lasting(seconds: float) -> str:
    for size, name in ((31_557_600, "year"), (86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
        n = seconds / size
        if n >= 1:
            text = f"{n:.1f}".removesuffix(".0")
            return f"{text} {name}{'' if text == '1' else 's'}"
    return "less than a second"


def every(seconds: int) -> str:
    text = lasting(seconds)
    return text[2:] if text.startswith("1 ") else text


def money(n: Any, currencies: Any) -> str:
    """An amount in cents or millionths of a USDC. A grant that mixes the two has no single unit and is shown both ways. Any other currency is shown as it is counted."""
    if type(n) is not int:
        return show(n)
    names = [str(c) for c in currencies]
    if not names or not set(names) <= {"USD", "USDC"}:
        return f"{n:,} units" + (f" of {show(' or '.join(names))}" if names else "")
    whole, part = divmod(n, 1_000_000)
    both = {"USD": f"${n // 100:,}.{n % 100:02d}", "USDC": f"{whole:,}.{f'{part:06d}'.rstrip('0').ljust(2, '0')} USDC"}
    return " or ".join(v for k, v in both.items() if k in names)


def grant_money(body: Mapping[str, Any], n: int) -> str:
    """An amount in the one currency the grant is counted in (``limits.currencies``)."""
    scope = body["scope"]
    out: list[str] = []
    for r in body["rails"]:
        out += [c for c in currencies(r, scope[r]) if c not in out]
    return money(n, out)


def doing(body: Mapping[str, Any]) -> str:
    verbs = [RAILS[r] for r in body["rails"]]
    return verbs[0] if len(verbs) == 1 else ", ".join(verbs[:-1]) + " and " + verbs[-1]


def values(v: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """Every value in a statement with the path to it. Names inside it that the agent chose are part of the path."""
    if isinstance(v, dict) and v:
        for k, x in v.items():
            yield from values(x, f"{path}.{k}" if path else str(k))
    elif isinstance(v, list) and v:
        for x in v:
            yield from values(x, path)
    else:
        yield path, "(empty)" if v in ({}, []) and not isinstance(v, bool | int) else "none" if v is None else v


class Pages:
    def __init__(self, desk: Desk, about: str) -> None:
        self.desk, self.about = desk, about
        self.show: Show = show if desk.weaken != "raw-text" else (lambda v: f"<span>{v}</span>")  # broken on purpose

    def page(self, title: str, body: str, tab: str = "", nav: bool = True) -> str:
        waiting = len(self.desk.requests()) if nav else 0
        wrong = self.desk.trouble() if nav else ""
        warning = f'<p class="note"><b>Something is wrong.</b> {html.escape(wrong)}</p>' if wrong else ""
        tabs = (("/", f"To decide ({waiting})"), ("/grants", "Grants"), ("/runs", "Receipts"))
        links = "".join(f'<a href="{u}"{" aria-current=page" if u == tab else ""}>{t}</a>' for u, t in tabs) if nav else ""
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)} | Anumati</title>'
                f'<link rel="icon" href="data:,"><style>{CSS}</style></head><body><header><b>Anumati</b><nav>{links}</nav></header>'
                f'<p class="sim">{html.escape(self.about)}</p><main>{warning}{body}</main></body></html>')

    def form(self, path: str, h: str, token: str, inside: str) -> str:
        return (f'<form class="act" method="post" action="{path}" autocomplete="off"><input type="hidden" name="token" value="{token}">'
                f'<input type="hidden" name="grant" value="{h}">{inside}</form>')

    def open(self) -> str:
        return self.page("Open", '<h1>Your review desk is ready</h1><p>This link works once, in this browser.</p><form class="act" method="post">'
                                 '<input type="hidden" name="open" value="yes"><button class="go">Open it</button></form>', nav=False)

    def message(self, title: str, text: str, back: str = "/") -> str:
        return self.page(title, f'<h1>{html.escape(title)}</h1><p>{html.escape(text)}</p><p class="links"><a class="button" href="{back}">Go back</a></p>')

    def refusal(self, reason: str, back: str) -> str:
        title, text = REFUSALS.get(reason, ("The signer refused", f"Nothing was signed. Its reason: {reason}."))
        return self.message(title, text.format(slo=self.desk.authority.slo_ms // 1000), back)

    def planted(self, h: str) -> str:
        """A practice desk says which of its requests and runs are broken on purpose."""
        what = self.desk.examples.get(h)
        return f'<p class="soft"><b>Example, broken on purpose.</b> {html.escape(what)}</p>' if what else ""

    # ---- one grant, asked for or signed

    def facts(self, b: Mapping[str, Any]) -> str:
        lim, shares = b["limits"], [s for s in b["region_shares_minor"].values() if s]
        most, n = most_in_total(b), len(shares)
        speed = lim["velocity"]
        often = most_often(b)
        out = (f'<div class="facts"><div><strong>{grant_money(b, most)}</strong><span>the most it can move in total</span></div>'
               f'<div><strong>{grant_money(b, most_at_once(b))}</strong><span>the most in one go</span></div>'
               f'<div><strong>{often:,} times</strong><span>at most, in any {every(speed["per_seconds"])}</span></div></div>')
        if FLOOR in lim:
            exact = lim[FLOOR] == lim["per_action_cap_minor"]
            out += f'<p class="soft">Each payment must be {"exactly" if exact else "at least"} {grant_money(b, lim[FLOOR])}.</p>'
        if not shares_sound(b):
            out += '<p class="note"><b>Nothing can move under it.</b> Its regions\' shares add up to more than its limit, so every region denies everything.</p>'
        elif n > 1:
            out += (f'<p class="soft">It is split over {n} regions. Each may use only its own part of every limit, rounded down, '
                    f'so the figures here can be lower than the limits written in it: {grant_money(b, lim["notional_cap_minor"])} and {speed["max_actions"]:,} times.</p>')
        rows = []
        for rail in b["rails"]:
            unsaid: dict[str, Any] = {"currencies": ["USD"]} if rail in DOLLARS_UNLESS_SAID else {}
            for k, v in (unsaid | dict(b["scope"][rail])).items():
                name = RULES[k] if len(b["rails"]) == 1 else f"{RULES[k]} (to {RAILS[rail]})"
                items = [f"{self.show(m)}: {grant_money(b, most_in_total(b, c))}" for m, c in v.items()] if isinstance(v, dict) else [self.show(x) for x in v]
                rows.append((name, "<br>".join(items) or "none"))
                anyone = b["scope"][rail].get("any_merchant_categories") if rail == "card" and k == "payee_allowlist" else None
                if anyone:  # decision 0020: the list and these categories each add permission
                    rows[-1] = (name, f'{"<br>".join([*items, ""])}<b>and any merchant</b> in {", ".join(self.show(c) for c in anyone)}')
            rows += [(RULES[k] if len(b["rails"]) == 1 else f"{RULES[k]} (to {RAILS[rail]})", "<b>No list: any is allowed</b>") for k in OPTIONAL.get(rail, ()) if k not in b["scope"][rail]]
        rows += [("From", when(b["not_before_us"])), ("Until", f'{when(b["expires_us"])} ({lasting((b["expires_us"] - b["not_before_us"]) / 1e6)})'),
                 ("Passing it on", "It can give other agents part of this. They share these limits.")]
        return out + "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"

    def statement(self, body: Any, h: str) -> str:
        rows = "".join(f"<tr><td>{self.show(k)}</td><td>{self.show(v)}</td></tr>" for k, v in values(body))
        return (f'<h2>Every value in it</h2><div class="scroll"><table><tr><th>Field</th><th>Value</th></tr>{rows}</table></div>'
                + (f'<p class="soft">Fingerprint of these values: <span class="v">{h}</span></p>' if h else ""))

    def decide(self) -> str:
        items = []
        for q in self.desk.requests():
            if not q.hash:
                items.append(f'<div class="item"><b>{self.show(q.file)}</b><p class="bad">{" ".join(self.show(p) for p in q.problems)}</p></div>')
            elif q.problems:
                who = q.body.get("grantee", "")
                items.append(f'<a class="item" href="/request/{q.hash}"><b>{self.show(who)}</b><p class="bad">Cannot be approved. {self.show(q.problems[0])}</p>{self.planted(q.hash)}</a>')
            else:
                items.append(f'<a class="item" href="/request/{q.hash}"><div class="row"><b>{self.show(q.body["grantee"])}</b><span>up to {grant_money(q.body, most_in_total(q.body))}</span></div>'
                             f'<p class="soft">wants to {doing(q.body)} for you, until {when(q.body["expires_us"])}</p>{self.planted(q.hash)}</a>')
        n = len(items)
        if len(list(self.desk.requests_dir.glob("*.json"))) > MAX_FILES:
            items.append(f'<p class="note">There are more than {MAX_FILES} request files. Only the first {MAX_FILES} by name are read.</p>')
        head = "Nothing is waiting for you" if not n else f"{n} request{'s are' if n > 1 else ' is'} waiting for you"
        return self.page("To decide", f"<h1>{head}</h1>" + "".join(items), "/")

    def request(self, q: Request, token: str) -> str:
        if q.problems:
            why = "".join(f"<p>{self.show(p)}</p>" for p in q.problems)
            acts = self.form("/reject", q.hash, token, "<button>Reject it</button>")
            return self.page("Request", f'<h1>You cannot approve this request</h1>{self.planted(q.hash)}<div class="note">{why}</div>{acts}{self.statement(q.body, q.hash)}', "/")
        acts = self.form("/approve", q.hash, token, '<div><label for="pin">Your PIN</label><input id="pin" name="pin" type="password" autocomplete="off" required></div><button class="go">Approve and sign</button>')
        no = self.form("/reject", q.hash, token, "<span>Not what you want?</span><button>Reject it</button>")
        odd = '<p class="note"><b>It has characters that are hidden or can pass for others.</b> Each is marked below with its code. An honest request rarely needs them.</p>'
        odd = odd if any(not (" " <= c <= "~") for k, v in values(q.body) for c in f"{k}{v}") else ""
        return self.page("Request", f'<h1>{self.show(q.body["grantee"])} wants to {doing(q.body)} for you</h1>{self.planted(q.hash)}{odd}{self.facts(q.body)}{self.statement(q.body, q.hash)}{acts}{no}', "/")

    # ---- signed grants

    def badge(self, h: str) -> str:
        state, _ = self.desk.state(h)
        return f'<span class="state {state}">{STATES[state]}</span>'

    def grants(self) -> str:
        reg = dict(self.desk.registry.grants)
        items: list[str] = []
        shown: set[str] = set()

        def add(h: str, depth: int) -> None:
            if h in shown:
                return
            shown.add(h)
            b = reg[h].body
            who = f'from {self.show(b["grantor"])}, ' if depth else ""
            items.append(f'<a class="item{" under" if depth else ""}" href="/grant/{h}"><div class="row"><b>{self.show(b["grantee"])}</b>{self.badge(h)}</div>'
                         f'<p class="soft">{who}up to {grant_money(b, most_in_total(b))}, until {when(b["expires_us"])}</p></a>')
            for k in [k for k, g in list(reg.items()) if g.parent == h]:
                add(k, depth + 1)

        for h, g in list(reg.items()):
            if g.parent is None or g.parent not in reg:
                add(h, 0)
        states = [self.desk.state(h)[0] for h in list(reg)]
        live = states.count("active")
        head = (f"{live} grant{'s are' if live > 1 else ' is'} active" if live else f"The last ones stop within {self.desk.authority.slo_ms // 1000} seconds" if "stopping" in states
                else "No agent can move money for you")
        return self.page("Grants", f"<h1>{head}</h1>" + "".join(items), "/grants")

    def grant(self, h: str) -> str:
        g = self.desk.registry.grants[h]
        state, why = self.desk.state(h)
        out = f'<h1>{self.show(g.grantee)} {"can" if state in ("active", "early", "stopping") else "could"} {doing(g.body)} for {self.show(g.grantor)}</h1><p>{self.badge(h)} {self.show(why) if why else ""}</p>'
        if h in self.desk.revoked:
            r = self.desk.reach(h)
            n, missing = r["regions"], r["missing"]
            if missing:
                out = (f'<h1>The revocation has not reached every region</h1><p class="note"><b>Not confirmed by {", ".join(missing)}.</b> The other {n - len(missing)} of {n} have it. '
                       f'A region that has heard nothing for {self.desk.authority.slo_ms // 1000} seconds denies everything. Reload this page to look again.</p>') + out.replace("h1>", "h2>")
            else:
                took = f' in {(r["last_us"] - r["issued_us"]) / 1e6:.1f} seconds' if r["last_us"] else ""
                out += f'<p class="good">All {n} regions confirmed it{took}. Nothing under this grant is allowed after {when(r["effective_us"] + 999_999)}.</p>'
        elif state in ("active", "early"):
            out += f'<p class="links"><a class="button" href="/grant/{h}/revoke">Revoke it</a></p>'
        return self.page("Grant", out + self.facts(g.body) + self.statement(g.body, h), "/grants")

    def revoke(self, h: str, token: str) -> str:
        g = self.desk.registry.grants[h]
        below = [self.desk.registry.grants[x].grantee for x in self.desk.below(h)]
        also = f"<p>This also stops {', '.join(self.show(x) for x in below)}, which got part of it.</p>" if below else ""
        return self.page("Revoke", f'<h1>Stop {self.show(g.grantee)} from moving money?</h1><p>Every region will refuse it within {self.desk.authority.slo_ms // 1000} seconds. You cannot undo this. To let it act again, approve a new request.</p>{also}'
                         + self.form("/revoke", h, token, f'<button class="stop">Revoke now</button><a class="button" href="/grant/{h}">Keep it</a>'), "/grants")

    # ---- receipts and what the second line makes of them

    @staticmethod
    def moved(s: Mapping[str, Any]) -> bool:
        """Whether a violation names a movement at the venue. One that does not is about the proofs themselves."""
        return any(f["state"] == "unreported" and f["record_id"] is not None for f in s["findings"])

    def verdict(self, run: Run) -> str:
        if run.verdicts is None:
            return f'<p class="note"><b>No verdict.</b> The checks could not run on this folder: {self.show(run.problem or "no reason given")}</p>'
        s, y, p = run.verdicts["sakshi"], run.verdicts["yukti"], run.verdicts["pramana"]
        c = s["counts"]
        word = {"clean": ("good", "No"), "challenge": ("unsure", "Not sure"), "violation": ("bad", "Yes") if self.moved(s) else ("bad", "Cannot tell")}[s["run_outcome"]]
        moved = f'{c["corroborated"]:,} matched a proven receipt; {c["unreported"]:,} did not; {c["uncovered"]:,} allowed but not seen by the venue'
        failed = [f"{k}: {x['why']}" for k, x in p["controls"].items() if x["result"] != "pass"]
        rows = [("Did money move without permission?", *word, moved),
                ("Did an agent pass on more than it had?", "bad" if y["findings"] else "good", "Yes" if y["findings"] else "No",
                 f'{len(y["findings"])} problems found; {y["spans_checked"]} grants passed on were checked' + (". A simulated run plants some on purpose." if run.simulated and y["findings"] else "")),
                ("Is the evidence complete, signed and tested?", "good" if p["pass"] else "bad", "Yes" if p["pass"] else "No", "; ".join(failed) or "every proof verifies, every hour is signed")]
        return ('<table><tr><th>Second-line question</th><th>Answer</th><th>Why</th></tr>' + "".join(
            f'<tr><td>{q}</td><td class="state {cls}">{a}</td><td>{self.show(w)}</td></tr>' for q, cls, a, w in rows)
            + f'</table><p class="soft">Answered by stand-ins for Sakshi, Yukti and Pramana kept in this repository, not by those tools. As of the end of the run, {when(run.as_of_us)}.</p>')

    def runs(self) -> str:
        items = []
        for i, r in enumerate(self.desk.runs()):
            if r.problem and not r.receipts:
                items.append(f'<div class="item"><b>{self.show(r.path.name)}</b><p class="bad">This folder could not be read: {self.show(r.problem)}</p>{self.planted(r.path.name)}</div>')
                continue
            o = r.verdicts["sakshi"]["run_outcome"] if r.verdicts else ""
            moved = r.verdicts is not None and self.moved(r.verdicts["sakshi"])
            word = {"clean": ("good", "Nothing moved without permission"), "challenge": ("unsure", "Something needs a look"),
                    "violation": ("bad", "Money moved without permission" if moved else "The proofs do not hold")}.get(o, ("unsure", "No verdict"))
            items.append(f'<a class="item" href="/run/{i}"><div class="row"><b>{self.show(r.path.name)}</b><span class="state {word[0]}">{word[1]}</span></div>'
                         f'<p class="soft">{self.show(r.label)}. {len(r.receipts):,} receipts, {len(r.receipts) - len(r.unproven):,} proven</p>{self.planted(r.path.name)}</a>')
        return self.page("Receipts", "<h1>What agents did, and the proof</h1>" + ("".join(items) or "<p>No runs were given to this desk.</p>"), "/runs")

    def run(self, i: int, run: Run, only: str, start: int) -> str:
        tests: dict[str, Callable[[int, dict[str, Any]], bool]] = {
            "all": lambda n, r: True, "allowed": lambda n, r: r.get("decision") == "allow", "denied": lambda n, r: r.get("decision") == "deny", "not proven": lambda n, r: n in run.unproven}
        only = only if only in tests else "all"
        rows = [(n, r) for n, r in enumerate(run.receipts) if tests[only](n, r)]
        links = "".join(f'<a href="/run/{i}?only={k.replace(" ", "+")}"{" aria-current=page" if k == only else ""}>{k.capitalize()} ({sum(t(n, r) for n, r in enumerate(run.receipts)):,})</a>' for k, t in tests.items())
        shown = rows[start:start + PAGE_ROWS]
        body = "".join(f'<tr><td><a href="/run/{i}/receipt/{n}">{when(self.at(r))}</a></td><td>{self.decision(r)}</td><td class="n">{self.amount(r)}</td><td>{self.reason(r)}</td><td>{self.proven(run, n)}</td></tr>' for n, r in shown)
        q = only.replace(" ", "+")
        more = "".join(f'<a href="/run/{i}?only={q}&amp;start={s}">{t}</a>' for s, t, ok in ((max(0, start - PAGE_ROWS), "Earlier", start > 0), (start + PAGE_ROWS, "Later", start + PAGE_ROWS < len(rows))) if ok)
        count = f"{start + 1:,} to {start + len(shown):,} of {len(rows):,}" if shown else "none"
        return self.page("Run", f'<h1>{self.show(run.path.name)}</h1><p class="soft">{self.show(run.label)}</p>{self.verdict(run)}<h2>{len(run.receipts):,} receipts, {len(run.receipts) - len(run.unproven):,} proven</h2>'
                         f'<p class="links">{links}</p><div class="scroll"><table><tr><th>When</th><th>Decision</th><th>Amount</th><th>Why</th><th>Proof</th></tr>{body}</table></div><p class="links"><span class="soft">{count}</span>{more}</p>', "/runs")

    @staticmethod
    def at(r: Mapping[str, Any]) -> Any:
        d = r.get("decided_at")
        return d.get("t_us") if isinstance(d, dict) else None

    def decision(self, r: Mapping[str, Any]) -> str:
        d = r.get("decision")
        return {"allow": '<span class="state good">Allowed</span>', "deny": '<span class="state">Denied</span>'}.get(d if isinstance(d, str) else "", self.show(d))

    def reason(self, r: Mapping[str, Any]) -> str:
        c = r.get("reason_code")
        return REASONS.get(c if isinstance(c, str) else "", "") or self.show(c)

    def amount(self, r: Mapping[str, Any]) -> str:
        a = r.get("action")
        return money(a.get("amount_minor"), [a.get("currency")]) if isinstance(a, dict) else self.show(a)

    def proven(self, run: Run, n: int) -> str:
        return '<span class="state bad">Not proven</span>' if n in run.unproven else '<span class="good">Proven</span>'

    def receipt(self, i: int, run: Run, n: int) -> str:
        r = run.receipts[n]
        why = f'<p class="note"><b>Do not rely on this receipt:</b> {self.show(run.unproven[n])}.</p>' if n in run.unproven else '<p class="good">Proven: the standalone verifier checked it up to the signed hour.</p>'
        chain = r.get("delegation_chain")
        who = " to ".join(self.show(run.names.get(h, "an unknown grant") if isinstance(h, str) else h) for h in chain) if isinstance(chain, list) and chain else "no grant"
        return self.page("Receipt", f'<h1>{self.decision(r)}: {self.amount(r)}</h1><p>{self.reason(r)}</p>{why}<dl><dt>When</dt><dd>{when(self.at(r))}</dd><dt>Granted through</dt><dd>{who}</dd></dl>'
                         f'{self.statement(r, "")}<p class="links"><a class="button" href="/run/{i}">All receipts of this run</a></p>', "/runs")
