# 0011: Signing faster than once an hour

Status: **DECIDED 2026-12-22: confirmed by the owner as built in M7, known limits accepted.** Written and committed, with `expectations/signing-periods.json`, before any M7 code. No file under `frozen/` changes, and neither do the receipt schema, the hourly statement, the hourly proof or the gateway contract.

## Why

A receipt is committed to its region's tree within a second, but someone outside can only hold us to it once a signature covers it. With hourly signing that takes up to an hour. The signing period becomes a parameter: 3,600, 60 or 1 second.

## Decision

1. **Hourly stays the default and does not change by one byte.** `anumati.hour/0` and `anumati.proof/0` were frozen with receipt v1.
2. **Faster periods use their own types:** statement `anumati.period/0`, proof `anumati.proof/1`, signing context `anumati.period/0` plus a zero byte, and a separate pinned harness key, `keys/period-signer.json`. A signature made for one type can never pass as the other.
3. **Every period is signed, idle ones included, and each statement carries `prev`,** the leaf hash of the statement before it (64 zeros for the first). This is needed because of a cost the plan did not mention: the hour tree always has 3,600 leaves, so a missing second shows. Sign every second and that protection is gone, because each tree holds one leaf and a dropped second is just a statement nobody sees. The link and the contiguous start times restore it.
4. **The verifier is told which period to expect** and refuses any other. The default is hourly. Otherwise an operator who promised one-second signing could hand over hourly proofs and nobody would notice.
5. **An hourly statement must cover exactly 3,600 seconds.** Until now the verifier accepted whatever length the signed statement claimed. This closes that.

## Statement

`{"schema":"anumati.period/0","start_s","seconds","regions","root","receipts","prev","signer"}`. `seconds` is 60 or 1 and `start_s` is a multiple of it. The period tree has one leaf per second, the same second-root leaf the hour tree uses. In a proof, the layer is named `period` instead of `hour`.

## What must be shown

`expectations/signing-periods.json` fixes the exact counts and the planted failures, each with the reason the verifier must give. Cost (signing time, statement storage, chain verify time) is measured and published with no target.

## Known limits, for the owner

- **Whoever holds the signing key can still rewrite the chain from some point to its end,** and the result verifies on its own. Only someone who kept an earlier statement can tell. That is M8, the witness (built: decision 0012). The expectations include this case as one that must NOT be caught yet, so the limit is tested and not only stated.
- Hourly statements have no `prev`, so a whole missing hour is not visible from hourly statements alone. That was already true and is unchanged.
- The handoff files to the second line stay hourly.
- The harness signs after the fact. It does not show a live signer keeping up with a clock, or what happens when one falls behind.
