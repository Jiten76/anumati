# The gateway contract

The reference-stack gateway (a separate repository, built by another session) turns
MCP tool calls into Anumati actions and acts on the verdict. The shared surface is
written down in its `docs/gateway-interface.md`. This page is Anumati's executable
half of it.

`src/anumati/contract.py` runs 17 ordered cases through the real `check()` and the
durable decision log, including a restart of the region from its log. The output is
`contract/gateway-contract.json`, with its SHA-256 in `contract/gateway-contract.sha256`.
`make contract` (part of `make verify`) rebuilds it and fails on any difference.

**How drift shows.** If an Anumati change alters anything the gateway sees (a verdict,
a reason code, a receipt field, the action-id rule), `make contract` fails. Regenerating
it changes the hash. The gateway pins the hash, so a new one means both sides review
the change before either relies on it. The gateway's own repository is never edited
from here: its session wires the file into its tests.

**What it pins:**

- the action the gateway must build for each rail, field by field (`client_ts_us` in
  integer microseconds; `grant` null when absent, never omitted; `region` selects the
  decider and is not an action field);
- the deny reasons for the gateway's fields: per-action cap, null grant, uncapped or
  missing market, wrong principal account, clock skew, policy version;
- the retry rules (gateway interface section 9, proposed for money-moving calls,
  no version assigned, owner approval pending):
  - `action_id` is derived from the authenticated principal and the agent's
    idempotency key (64 lowercase hex, with vectors);
  - the same id after an allow, or after a deny, is `replayed`; since decision 0029 the answer
    also carries `earlier` if the first was a yes to exactly this payment (additive, not in the vectors);
  - a new id for the same intent is a new decision, and Anumati cannot tell the
    difference;
  - an answer lost to a restart comes back `replayed`;
  - a restarted region denies `stale_revocation_view` until its feed catches up.

**Two grants, one for each currency.** Dollars and USDC never share one limit ([decision 0025](decisions/0025-no-silent-limits.md)),
so the agent holds a dollar grant (orders and bank transfers) and a USDC grant (wallet
spend), and the gateway presents the one that covers the call. Before revision 7 one grant
held both. Every case kept its action id, decision and reason. A grant that mixes them is
refused when it is loaded.

**A malformed call has no verdict.** `check()` raises `ValueError`, before anything is decided
or recorded, when an `amount_minor` or a `quantity` is negative, above 2^53-1 or not a whole number, when a text
holds half a character (a lone surrogate, which JSON can carry), when a required field is
missing, when a text field holds anything but text, or when the call has a field that receipts do
not hold for that kind of payment. Catch it, send nothing to the venue, and report it to the caller.
In a batch, one malformed call refuses the whole batch before any of it is decided, so check each
call with `anumati.check.refuse_malformed` first if they come from different callers.

**What it cannot pin:** gateway-side blocks before `check()`, timeouts, and latency.
Those are listed in the file.

Everything is synthetic: harness keys, a fixed clock, and a fixed policy (`p1`).
