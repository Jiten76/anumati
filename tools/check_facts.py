"""Third-party facts are checked or absent (SPEC Part G, G10).

Every external fact the adapters rely on, as written in docs/environments.md, is
listed below with the primary source that states it. Two checks:

* ``--offline`` (part of ``make verify``, through tests/test_facts.py): each fact's
  exact sentence fragment still appears in its doc. Editing a fact in the doc
  without updating this list fails, and so does deleting it from the doc.
* default (networked; the weekly ``facts`` workflow and ``make facts``): each
  source still says it. A failure means the doc needs re-reading against the
  source, not that the check should be loosened.

Run from the repository root:

    python3 tools/check_facts.py            # needs network
    python3 tools/check_facts.py --offline  # no network

The requests carry a generic user agent and no credentials. Only public pages and a
public testnet RPC are read; nothing is sent but the read itself.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
UA = "anumati-facts-check/1"
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
RPC = "https://sepolia.base.org"

# id, doc, exact text in the doc, kind, source, expected
FACTS: list[dict[str, Any]] = [
    {"id": "kalshi-demo-base", "doc": "docs/environments.md", "text": "https://external-api.demo.kalshi.co/trade-api/v2",
     "kind": "page", "source": "https://docs.kalshi.com/getting_started/demo_env", "expect": "https://external-api.demo.kalshi.co/trade-api/v2"},
    {"id": "kalshi-demo-legacy-base", "doc": "docs/environments.md", "text": "https://demo-api.kalshi.co/trade-api/v2",
     "kind": "page", "source": "https://docs.kalshi.com/getting_started/demo_env", "expect": "https://demo-api.kalshi.co/trade-api/v2"},
    {"id": "alpaca-paper-host", "doc": "docs/environments.md", "text": "https://paper-api.alpaca.markets",
     "kind": "page", "source": "https://docs.alpaca.markets/docs/paper-trading", "expect": "paper-api.alpaca.markets"},
    {"id": "alpaca-options-auto-exercise", "doc": "docs/environments.md", "text": "exercised automatically if it is in the money by at least $0.01",
     "kind": "page", "source": "https://docs.alpaca.markets/docs/options-trading", "expect": "will exercise the contract as long as it is ITM by at least $0.01"},
    {"id": "alpaca-options-paper-default", "doc": "docs/environments.md", "text": "enabled by default on paper",
     "kind": "page", "source": "https://docs.alpaca.markets/docs/options-trading", "expect": "In the Paper environment, options trading capability will be enabled by default"},
    {"id": "alpaca-options-asset-class", "doc": "docs/environments.md", "text": "`us_option`",
     "kind": "page", "source": "https://docs.alpaca.markets/docs/options-trading-overview", "expect": "us_option"},
    {"id": "base-public-rpc-limits", "doc": "docs/environments.md", "text": "not suitable for production apps",
     "kind": "page", "source": "https://docs.base.org/get-started/connect-to-base.md", "expect": "not suitable for production apps"},
    {"id": "base-block-time", "doc": "docs/environments.md", "text": "canonical block every 200ms",
     "kind": "page", "source": "https://docs.base.org/base-chain/network-information/block-building", "expect": "canonical block every 200ms"},
    {"id": "eip55-example", "doc": "docs/environments.md", "text": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
     "kind": "page", "source": "https://eips.ethereum.org/EIPS/eip-55", "expect": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"},
    {"id": "usdc-transfer-with-authorization", "doc": "docs/environments.md", "text": "`transferWithAuthorization` with `v`, `r`, `s`",
     "kind": "page", "source": "https://raw.githubusercontent.com/circlefin/stablecoin-evm/master/contracts/v2/FiatTokenV2.sol", "expect": "function transferWithAuthorization("},
    {"id": "x402-facilitator-v2-exact-base-sepolia", "doc": "docs/environments.md", "text": "listing x402 version 2 `exact` on `eip155:84532`",
     "kind": "x402_supported", "source": "https://x402.org/facilitator/supported", "expect": [2, "exact", "eip155:84532"]},
    {"id": "usdc-base-sepolia-address", "doc": "docs/environments.md", "text": USDC,
     "kind": "page", "source": "https://developers.circle.com/stablecoins/usdc-contract-addresses", "expect": USDC},
    {"id": "base-sepolia-chain-id", "doc": "docs/environments.md", "text": "chain id 84532, public RPC `https://sepolia.base.org`",
     "kind": "rpc_chain_id", "source": RPC, "expect": 84532},
    {"id": "usdc-eip712-name", "doc": "docs/environments.md", "text": "name and version from `extra` (`USDC`, `2`)",
     "kind": "rpc_string", "source": RPC, "call": {"to": USDC, "data": "0x06fdde03"}, "expect": "USDC"},
    {"id": "usdc-eip712-version", "doc": "docs/environments.md", "text": "name and version from `extra` (`USDC`, `2`)",
     "kind": "rpc_string", "source": RPC, "call": {"to": USDC, "data": "0x54fd4d50"}, "expect": "2"},
    {"id": "gemini-sandbox-host", "doc": "docs/environments.md", "text": "`https://api.sandbox.gemini.com`",
     "kind": "page", "source": "https://developer.gemini.com/get-started/sandbox.md", "expect": "https://api.sandbox.gemini.com"},
    {"id": "gemini-client-order-id", "doc": "docs/environments.md", "text": "`[:\\-_\\.#a-zA-Z0-9]{1,36}`",
     "kind": "page", "source": "https://developer.gemini.com/client-order-id.md", "expect": "[:\\-_\\.#a-zA-Z0-9]{1,36}"},
    {"id": "gemini-top-fee", "doc": "docs/environments.md", "text": "`0.600% 1.200%`",
     "kind": "page", "source": "https://www.gemini.com/fees/api-fee-schedule", "expect": "1.200%"},
    {"id": "increase-sandbox-host", "doc": "docs/environments.md", "text": "`https://sandbox.increase.com`",
     "kind": "page", "source": "https://increase.com/documentation/sandbox", "expect": "sandbox.increase.com"},
    {"id": "increase-card-answer-time", "doc": "docs/environments.md", "text": "`card_authorization_requested`: 4 seconds",
     "kind": "page", "source": "https://increase.com/documentation/real-time-decisions", "expect": "4 seconds"},
    {"id": "increase-card-poll", "doc": "docs/environments.md", "text": "Instead of creating webhook Event Subscriptions, poll `GET /events`",
     "kind": "page", "source": "https://increase.com/auth.md", "expect": "Instead of creating webhook Event Subscriptions, poll `GET /events`"},
    {"id": "increase-card-settlement", "doc": "docs/environments.md", "text": "Settlement does not run authorization controls or send an authorization decision webhook",
     "kind": "page", "source": "https://increase.com/documentation/card-authorization-controls", "expect": "Settlement does not run authorization controls or send an authorization decision webhook"},
    {"id": "increase-terms-date", "doc": "docs/environments.md", "text": "Last updated: July 22, 2026",
     "kind": "page", "source": "https://increase.com/increase-terms", "expect": "Last updated: July 22, 2026"},
]


def offline_problems() -> list[str]:
    out = []
    for f in FACTS:
        if f["text"] not in (ROOT / f["doc"]).read_text(encoding="utf-8"):
            out.append(f"{f['id']}: {f['doc']} no longer contains {f['text']!r}")
    return out


def _get(url: str, body: dict[str, Any] | None = None) -> bytes:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (fixed https URLs above)
        return bytes(r.read())


def _rpc(method: str, params: list[Any]) -> Any:
    return json.loads(_get(RPC, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))["result"]


def online_problem(f: dict[str, Any]) -> str | None:
    kind = f["kind"]
    if kind == "page":
        ok = f["expect"].lower() in _get(f["source"]).decode("utf-8", "replace").lower()
        return None if ok else f"source no longer contains {f['expect']!r}"
    if kind == "x402_supported":
        kinds = json.loads(_get(f["source"])).get("kinds", [])
        want = f["expect"]
        ok = any([k.get("x402Version"), k.get("scheme"), k.get("network")] == want for k in kinds)
        return None if ok else f"facilitator no longer lists {want}"
    if kind == "rpc_chain_id":
        got = int(_rpc("eth_chainId", []), 16)
        return None if got == f["expect"] else f"chain id is {got}"
    if kind == "rpc_string":
        raw = bytes.fromhex(_rpc("eth_call", [f["call"], "latest"])[2:])
        n = int.from_bytes(raw[32:64], "big")
        got = raw[64:64 + n].decode()
        return None if got == f["expect"] else f"contract returns {got!r}"
    return f"unknown kind {kind}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--offline", action="store_true", help="only check the docs still state each listed fact")
    a = ap.parse_args(argv)
    bad = offline_problems()
    if not a.offline:
        for f in FACTS:
            try:
                p = online_problem(f)
            except Exception as e:  # a source that cannot be read is a failed check, never a pass
                p = f"could not read the source: {type(e).__name__}: {e}"
            if p:
                bad.append(f"{f['id']} ({f['source']}): {p}")
            else:
                print(f"ok    {f['id']}")
    for b in bad:
        print(f"FAIL  {b}")
    print(f"{len(FACTS) - len(bad)}/{len(FACTS)} facts hold" + (" in the docs (offline)" if a.offline else " against their sources"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
