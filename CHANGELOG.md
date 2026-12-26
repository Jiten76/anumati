# Changelog

Every release is a signed tag `vX.Y.Z` that matches `pyproject.toml`, `anumati.__version__` and the newest released entry below (`tools/check_release.py`, SPEC Part G, G7). The owner signs release tags; `tools/tag-release.sh` only prints the command.

Nothing has been released or published yet.

## [Unreleased]

- The GitHub check runs the steps of `make verify` side by side, all at full size. One after another they took 58 minutes and 24 seconds, close to the 60-minute limit. A test fails if a step is left out or runs twice. The README now states that time in place of "not yet run on a runner".
- Frozen scenarios revision 7 (decision 0025): a signed limit is enforced or refused, never ignored. Signing and loading refuse a grant with a limit nobody enforces and name it; `check()` keeps the same test as a backstop. Orders and bank transfers now have a currency, bank transfers can name who is paid, orders can name what is traded, and a malformed call (a negative or fractional amount, a missing or unknown field, a wrong type) is refused before any decision (`make silent-limits`). An independent review found more to fix; decision 0025 lists it. A card payee list that narrows nothing, because every granted category is open to any merchant, is refused too (decision 0026). The gateway contract's grant is split by currency, so its hash changed.
- A second outsider reproduced every offline step from `docs/reperform.md`. Fixed from its notes: broken revocation runs and the unit tests no longer replace the good run's log files, each `make verify` step prints its name, `numbers --fresh` lists what it compared, and the page explains the figures that look alarming but are expected.
- An outsider's rerun from `docs/reperform.md` alone found the errors fixed here: the page now describes every step, its commands paste into zsh, its time is the measured one, and `constraints.txt` fixes the versions installed. Three README rows say what their counts mean. Tests keep the page matched to the Makefile.
- `RemoteKey` works with `cryptography` 51, which made `__deepcopy__` abstract; before this, `make review` and so `make verify` failed on a fresh install. The broken runs in section 4 of `docs/reperform.md` write their own reports, so they no longer spoil the comparison in section 5.
- Every proof the SPEC names now exists: twelve claims of Parts A and B got tests under the SPEC's own names (`tests/test_spec_claims.py`), three point to the test or make step that already proved them, and a test fails if the SPEC names one that is missing.
- Frozen scenarios revision 6 (decisions 0023 and 0024): a grant's limits must hold across all regions together. A region's part of every limit follows its share of the money, rounded down, and a grant whose shares add up to more than its limit is denied (`make region-limits`). Grants held by one region behave as before; no schema or contract changes.
- M15: a page on this laptop where a person reads a request, approves it with a PIN and revokes it, with receipts and second-line answers checked as they are shown (decision 0022, `make review`, `make review-page`). The signer can now want the PIN with every request (`--ask-pin`).
- M14: key custody, on a software token: grants, hours, periods and revocations signed by separate processes that hold their keys in PKCS#11 (decision 0021, `make custody`). Harness keys stay the default; no schema, verifier or existing result changes.
- M13: card authorizations on the Increase sandbox, offline: categories, merchants and countries signed for, split purchases and increases held to the cap, overcharges and forced charges reported (decisions 0018 to 0020, `make cards`). Card receipts use schema v2, frozen 2026-12-23; v1 and every other rail are unchanged.
- M12: crypto spot orders on the Gemini sandbox, offline: fees inside the cap, pairs granted by name, no second send (decisions 0016 and 0017, `make crypto`). The second-line export resolves short order ids and flags a second order for one receipt.
- M11: on-chain withdrawals, offline: destinations signed for by address and chain, checksums required, 60-second signatures (decision 0015, `make withdraw`).
- Adapters, ids and receipts refuse a value followed by a newline. Python's `$` had accepted it; no wrong payment was possible.
- M10: settlement watcher, offline: alerts on USDC that leaves the wallet without a proven allow, through reorganizations and incomplete answers (decision 0014, `make watch`).
- M9: options on Alpaca paper, offline: buy to open only, contract rules held by the gateway, and positions and exercises reconciled (decision 0013, `make options`).
- M8: an append-only log of signed statements, witness processes that co-sign only what extends the last state they signed, a split-view detector, and `--witnessed` in the verifier (decision 0012, `make witness`).
- M7: the signing period is a parameter: hour (default, unchanged byte for byte), minute or second, with linked statements, a chain check and `make periods` (decision 0011). The verifier now refuses an hourly statement that does not cover 3,600 seconds.
- M6: receipt schema v1 frozen (`schema/receipt-v1.json`); `action_id` must be 64 lowercase hex; second-line handoff files and stand-ins for Sakshi, Yukti and Pramana (`docs/handoff.md`); Apache-2.0 LICENSE; release consistency check (G7); third-party facts check (G10); ruff and `mypy --strict` (G12).
- M5: Increase ACH sandbox adapter, offline (decision 0010).
- M4: x402 adapter on Base Sepolia, offline (decision 0009).
- M3: Alpaca paper adapter, offline (decision 0008).
- M2: Kalshi demo adapter, offline (decision 0007).
- M1: delegation, inline check, receipts, Merkle evidence, canaries, 12-region revocation harness, durable decision log, offline verifier.
