# Plan: building the parking lot (M7 onward)

Owner request, 2026-12-22: build and validate the parking-lot items (SPEC, "Parking lot"), as long as nothing needs the owner's real money. This is a plan for sign-off, not a record of work done. M7 is built and signed off (decision 0011); M8 is built and signed off (decision 0012); M9 is built offline and signed off (decision 0013); M10 is built offline and signed off (decision 0014); M11 is built offline and signed off (decision 0015); M12 is built offline and signed off (decisions 0016 and 0017); M13 is built offline and signed off (decisions 0018 to 0020); M14 is built and signed off (decision 0021); M15 is built with simulated regions and signed off (decision 0022).

Rules carried over:
- One milestone at a time, with a stop for sign-off after each.
- Expectations frozen before the code.
- Every harness shown to fail when one safeguard is switched off.
- Only synthetic data, simulated venues, public sandboxes and testnets.
- No mainnet and no real money, ever (addendum).
- Accounts, keys and installs are the owner's step, asked first.

## Proposed order

| # | Item | What gets built | Validated by | Needs from the owner | Size |
|---|---|---|---|---|---|
| M7 | **Faster-than-hourly signing** | The signing period becomes a parameter (hour, minute, second). Measure what it costs in signatures, storage and verify time. | Tamper sweep and proof checks at each period; the unit-economics rows recomputed | nothing | small |
| M8 | **Transparency-log witness** | A separate witness process that co-signs each root only after checking it extends the previous one (RFC 6962 consistency proofs), plus a split-view detector | A planted fork (two roots for one period) must be caught; a witness that signs without checking must be caught | Later, optional: publishing roots to `evidence-anchors` needs `ANCHOR_PUSH_OK=1` | medium |
| M9 | **Options (paper)** | Option orders on the Alpaca paper adapter: long calls and puts only at first. Max loss = premium. Short and uncovered options are denied by scope. | New frozen scenarios and canaries (wrong expiry, short option, over cap); simulated broker first | the same paper account as M3 | medium |
| M10 | **On-chain settlement monitoring** | A watcher that follows the USDC contract's logs on Base Sepolia as blocks arrive. It alerts on any transfer from the wallet with no proven allow, and handles reorganizations. | A simulated chain with injected unauthorized transfers and reorgs; then a live testnet run | the testnet wallet from M4 (test USDC, no value) | medium |
| M11 | **Crypto withdrawals with a destination allowlist** | A new rail for on-chain withdrawals on a testnet. The destination must be on the human-signed list. Address checksums and chain id are part of the scope. | Canaries for an unlisted destination, the wrong chain and checksum tricks; a simulated chain, then testnet | the testnet wallet | medium |
| M12 | **Crypto spot orders (testnet exchange)** | An adapter for a crypto exchange's public testnet. Which one is a decision with its facts checked (G10). | The same adapter plan as M2 to M5 | a testnet account and key | medium |
| M13 | **Card authorizations** | A card rail: authorization requests checked against merchant category, merchant allowlist, amount and velocity. Simulator first, then an issuing sandbox (which one is a decision). | Canaries for a blocked merchant category, a split transaction and an over-cap amount | a sandbox account and key, test cards only | large |
| M14 | **Key custody behind a hardware-style interface** | Grant and hour signing moved behind PKCS#11, with SoftHSM as the local stand-in. The checker never sees a private key. | Signing works only through the token; a key-extraction attempt fails; the bench reruns | approval to install SoftHSM and a PKCS#11 Python library | medium |
| M15 | **Human review surfaces** | A local web page (localhost only) to read grants, receipts and handoff verdicts, and to approve or revoke a grant with a signature | Browser checks of every view; revocation from the page must reach all 12 regions inside the SLO | nothing | medium |

## Two items that conflict with the addendum

The addendum says to stop and list a conflict. These two need your call before anything is built:

1. **Real rail adapters.** Beyond sandboxes this means production rails and real money, which the addendum rules out ("Mainnet or real money in any form"). The live sandbox runs already planned (Kalshi demo, Alpaca paper, x402 testnet, Increase sandbox) are as real as it can get. Proposal: leave it parked.
2. **OT** (IEC 62443 zones as code, a physical second channel for PLC writes). This is not money movement, and the addendum puts "generic agent runtime security" out of scope. Proposal: build it as its own example outside Anumati, for instance as a Yukti domain, if you want it at all.

## What stays true throughout

- Receipt schema v1 is frozen. A new rail (card, withdrawal) adds a value to `rail` and new action fields, and that is schema v2. M11 and M13 would each need a v2 decision, or one combined v2 at M11.
- Every new number carries its seed or hardware label, and the number gate covers it.
- Each milestone ends with `make verify` green, results stamped, a commit, and a stop for your sign-off.
