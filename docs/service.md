# Running Anumati as a service

Two processes and one check afterwards. The reference-stack repository runs them behind its gateway.

| Command | What it does |
|---|---|
| `python -m anumati.authority` | issues signed revocations and a heartbeat every half second; an operator revokes with `POST /v1/revoke` |
| `python -m anumati.decider` | decides one region's payments: `POST /v1/check` returns the receipt |
| `python -m anumati.payment_audit` | matches a venue's own list of orders to the proven receipts, the caps and the gateway's log |

The rules each one keeps are at the top of its source file. In short:

- One thread decides, in order. Two copies of one payment cannot both be allowed, and two payments cannot both spend the last of a limit.
- The receipt is on disk before the answer leaves. After a crash the decider recovers from its log.
- Any answer other than a receipt means: block. The caller retries with the same action id.
- The decider answers 503 until it has read every revocation. If the revocation service falls silent later, payments are denied after 2 seconds.

## What it does not do

- No fail-over. One decider per region, on one machine; while it is down, its region pays for nothing.
- Grants are read at start. A new grant needs a restart.
- The keys are the synthetic harness keys: anyone can derive them. They show the mechanism and protect nothing.
- Plain HTTP with a token per caller. It belongs on a private network.
- The revocation file and the decision log only grow, and a restart reads all of both.
