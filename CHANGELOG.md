# Changelog

Every release is a signed tag `vX.Y.Z` that matches `pyproject.toml`, `anumati.__version__` and the newest released entry below (`tools/check_release.py`, SPEC Part G, G7). The owner signs release tags; `tools/tag-release.sh` only prints the command.

Nothing has been released or published yet.

## [Unreleased]

- M6: receipt schema v1 frozen (`schema/receipt-v1.json`); `action_id` must be 64 lowercase hex; second-line handoff files and stand-ins for Sakshi, Yukti and Pramana (`docs/handoff.md`); Apache-2.0 LICENSE; release consistency check (G7); third-party facts check (G10); ruff and `mypy --strict` (G12).
- M5: Increase ACH sandbox adapter, offline (decision 0010).
- M4: x402 adapter on Base Sepolia, offline (decision 0009).
- M3: Alpaca paper adapter, offline (decision 0008).
- M2: Kalshi demo adapter, offline (decision 0007).
- M1: delegation, inline check, receipts, Merkle evidence, canaries, 12-region revocation harness, durable decision log, offline verifier.
