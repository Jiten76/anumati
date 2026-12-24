# Receipt encoding: how to recompute every hash yourself

This is the whole rule. If your implementation follows it, you get our hashes byte for byte. Code: `src/anumati/canonical.py`, `src/anumati/receipt.py`.

## Canonical bytes

1. JSON with object keys sorted (by code point), no whitespace: separators are `,` and `:`.
2. ASCII only. Any non-ASCII character is written as a `\uXXXX` escape (as Python's `json.dumps(..., ensure_ascii=True)` does).
3. Allowed values: objects with string keys, arrays, strings, integers, `true`, `false`, `null`.
4. **No floats.** Money is an integer in minor units (cents, or the asset's smallest unit). Times are integer **microseconds** since the Unix epoch.
5. Every integer must lie within plus or minus 2^53 - 1, so any JSON decoder reads it exactly. (Nanosecond timestamps break this rule, which is why we use microseconds.)

## Hashes

| What | Rule |
|---|---|
| Leaf hash | SHA-256 of the byte `0x00` followed by the canonical bytes of the receipt **body** |
| Interior node | SHA-256 of the byte `0x01`, then the left child's 32 raw bytes, then the right child's 32 raw bytes |
| `receipt_id` | Equal to the leaf hash |
| `principal_ref` | SHA-256 of salt, then `0x00`, then the principal id as UTF-8. Recomputing a leaf never needs the salt |

The `0x00` and `0x01` prefixes stop a leaf from ever posing as an interior node (the domain separation used by RFC 6962).

## Receipt body

The body is every field below. `receipt_id`, `leaf_hash` and `root_ref` are derived and are **not** hashed. `root_ref` is filled when the one-second window closes.

| Field | Type |
|---|---|
| `schema` | `"anumati.receipt/1"`, frozen at M6 (2026-12-22); pinned by `schema/receipt-v1.json` |
| `principal_ref` | 64 lowercase hex |
| `delegation_chain` | array of grant hashes, root (human) first |
| `scope_evaluated` | array of objects, one effective scope per hop, same order as the chain |
| `action` | object: `action_id` (64 lowercase hex, derived: see `src/anumati/ids.py`), `rail` (`order`, `wallet_spend`, `ach`), `venue`, `amount_minor`, `currency`; optionally `instrument_class`, `market`, `payee`, `payee_class`, `side`, `quantity`, `direction` |
| `decision` | `allow` or `deny` |
| `reason_code` | one of the closed enum in `src/anumati/codes.py`; `ok` if and only if `allow` |
| `policy_ref` | 64 lowercase hex: hash of the policy file in force |
| `control_refs` | array of Pramana control ids, e.g. `PRA.PM.CN02` |
| `decided_at` | object: `t_us`, `clock_source`, `skew_tolerance_ms` |
| `region` | `r01` to `r12` |
| `revocation_watermark_us` | the region's revocation watermark at decision time (decision 0002) |
| `check_version` | version of the checker that decided |

### Card receipts: schema v2

Card receipts, and only card receipts, use `"anumati.receipt/2"` (`schema/receipt-v2.json`, decision 0018). The encoding and hashes are the same. The body differs in two places:

- `action` holds exactly `action_id`, `rail` (`card`), `venue`, `amount_minor`, `currency`, `payee` (the merchant id), `merchant_category` (four digits), `merchant_country` (two capital letters), `authorization_kind` (`initial` or `increment`), and, for an increment only, `original_action_id`.
- `reason_code` may also be `merchant_category_not_allowed`.

A verifier must refuse a card receipt under v1 and any other rail under v2. The body in `tests/test_schema_v2.py` encodes to 1,037 bytes and gives `8362560810a1fd3354b0bee6476e417c8ad6c13c06764916d2f24a787ef16cd9`. Frozen at the M13 sign-off (2026-12-23); any change is v3.

## Known-answer test vector

The body in `tests/vectors.py` encodes to 1,015 bytes and must give:

```
leaf hash         f505db62180861a54debcd605ffd8066a7f0a219c272a2ff7a38e7fb39e8d3a9
node(a*64, b*64)  2f65cc0c7abfdb0c535cb7f942d65ae1fb04c9a3ad3ea5a62057aa8ac934a93a
```

Both were cross-checked outside Python with `shasum -a 256` over the raw bytes. `tests/test_canonical.py` fails if either changes.

## Evidence: trees, the signed hour and the proof

Code: `src/anumati/merkle.py`, `src/anumati/evidence.py`. Verifier: `src/anumati/verify.py`, which is self-contained (it imports nothing else from Anumati) so you can read it on its own.

All trees have the RFC 6962 shape: split at the largest power of two below n. An empty tree's root is SHA-256 of the empty string. Inclusion is checked with the RFC 9162 section 2.1.3.2 algorithm. `tests/test_merkle.py` checks the tree against the published RFC 6962 reference roots for 1 to 8 leaves.

| Layer | One per | Leaves, in order | Leaf |
|---|---|---|---|
| Region tree | region, second | that region's receipts in decision order | the `receipt_id` itself |
| Cross-region tree | second | `r01` to `r12` | leaf hash of `{"schema":"anumati.region-root/0","region","second","root","count"}` |
| Hour tree | hour | all 3,600 seconds, idle ones included | leaf hash of `{"schema":"anumati.second-root/0","second","root"}` |

`second` is `decided_at.t_us` divided by 1,000,000, rounded down. `root` is lowercase hex. `count` is the region tree's size.

**Why sizes are bound.** An inclusion path alone does not fix the tree size (leaf 0 of a 3-leaf tree also verifies as leaf 0 of a claimed 4-leaf tree). So every size is committed somewhere signed: the region count inside the region-root leaf, the region list and the 3,600 seconds inside the hour statement.

**Signed hour statement.** `{"schema":"anumati.hour/0","hour_start_s","seconds":3600,"regions":["r01",...,"r12"],"root","receipts","signer"}`, where `signer` is SHA-256 of the raw 32-byte public key. The signature is Ed25519 over the bytes `anumati.hour/0`, a `0x00` byte, then the statement's canonical bytes, written as exactly 128 lowercase hex characters. Every hash and the signature have one spelling only: uppercase hex is rejected even though it decodes to the same bytes (the tamper sweep found the signature accepted both). The pinned public key is `keys/hour-signer.json`.

**Faster signing (decision 0011).** Signing every 60 seconds or every second uses its own types; the hourly ones above do not change. The third tree covers just that period's seconds, with the same leaves (at one second it is a single leaf, so its root is that leaf and its path is empty). The statement is `{"schema":"anumati.period/0","start_s","seconds","regions","root","receipts","prev","signer"}`: `start_s` is a multiple of `seconds`, and `prev` is the leaf hash of the previous statement, or 64 zeros for the first. Idle periods are signed too. The signature is Ed25519 over the bytes `anumati.period/0`, a `0x00` byte, then the statement's canonical bytes; the key is `keys/period-signer.json`. A proof has schema `anumati.proof/1` and calls its last layer `period`. Path hashes at 50,000 receipts a second: 32 hourly, 26 by the minute, 20 by the second. Tell the verifier which period you were promised (`--period 60` or `--period 1`); it refuses any other. `--chain` checks that the statements are unbroken over a stretch of time.

**The key is a harness key.** Its private half is derived from the public seed in `src/anumati/grants.py`. A valid signature therefore proves the evidence matches the published key, not who produced it. A production signer would keep its key in an HSM (parking lot).

**A proof** is one JSON object: the receipt with `root_ref` filled (`region`, `second`, `index`, `size`, `root`, `path`), then `cross` (`index`, `size`, `root`, `path`), `hour` (`index`, `size`, `path`), the `statement` and the `signature`. Hash count: up to 16 for a region tree of 50,000 receipts, up to 4 across regions, 12 for the hour, so about 32 hashes or 1 KB of raw hashes. As hex JSON with the receipt included, one frozen-run proof is about 3.5 KB.

```
make evidence    # build the trees, sign the hour, verify every proof with python -I
```
