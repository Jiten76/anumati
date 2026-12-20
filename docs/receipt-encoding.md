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
| `schema` | `"anumati.receipt/0"` (becomes `/1` when M6 freezes the schema) |
| `principal_ref` | 64 lowercase hex |
| `delegation_chain` | array of grant hashes, root (human) first |
| `scope_evaluated` | array of objects, one effective scope per hop, same order as the chain |
| `action` | object: `action_id`, `rail` (`order`, `wallet_spend`, `ach`), `venue`, `amount_minor`, `currency`; optionally `instrument_class`, `market`, `payee`, `payee_class`, `side`, `quantity`, `direction` |
| `decision` | `allow` or `deny` |
| `reason_code` | one of the closed enum in `src/anumati/codes.py`; `ok` if and only if `allow` |
| `policy_ref` | 64 lowercase hex: hash of the policy file in force |
| `control_refs` | array of Pramana control ids, e.g. `PRA.PM.CN02` |
| `decided_at` | object: `t_us`, `clock_source`, `skew_tolerance_ms` |
| `region` | `r01` to `r12` |
| `revocation_watermark_us` | the region's revocation watermark at decision time (decision 0002) |
| `check_version` | version of the checker that decided |

## Known-answer test vector

The body in `tests/vectors.py` encodes to 953 bytes and must give:

```
leaf hash         4e5584edcb1ea213f0591606fdcd62259af236cf691b3df8ed715710b20b5e05
node(a*64, b*64)  2f65cc0c7abfdb0c535cb7f942d65ae1fb04c9a3ad3ea5a62057aa8ac934a93a
```

Both were cross-checked outside Python with `shasum -a 256` over the raw bytes. `tests/test_canonical.py` fails if either changes.
