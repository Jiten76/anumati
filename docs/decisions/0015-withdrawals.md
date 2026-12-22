# 0015: Withdrawals on chain, to a destination a human signed for on that chain

Status: **PROPOSED 2026-12-22, for the owner to confirm at the end of M11.** Written and committed, with `expectations/withdraw.json`, before any M11 code. No frozen file, receipt schema, checker or gateway contract changes.

## Decision

1. **No new rail.** The plan said "a new rail", but receipt schema v1 lists three rails and is frozen. A withdrawal is a `wallet_spend`, which already carries the rule that matters: the destination must be on a list a human signed (SPEC A5). It gets a venue of its own, `withdraw-eip155-84532`, so a grant for x402 payments does not allow withdrawals.
2. **The destination names its chain.** The receipt's `payee` and the human's list hold a full account id (CAIP-10), such as `eip155:84532:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed`. So:
   - an address listed for one chain is not listed for another;
   - in a grant that covers both x402 and withdrawals, a merchant (a plain address) is not a withdrawal destination, and a withdrawal destination is not a merchant.
3. **The checksum must be right.** Ethereum addresses carry a checksum in their upper and lower case (EIP-55). Ordinary software accepts an address with none. Here an address not written exactly in its checksummed form is refused before a decision, both in a request and when the human's list is built. A mistyped destination cannot be undone.
4. **The whole address is compared.** An address with the same first and last characters as a listed one (address poisoning) is denied `payee_not_allowed`.
5. **Some destinations are refused even if listed:** the zero address, the token contract itself, and the wallet itself.
6. **Another chain is denied with a receipt.** A request for chain N maps to venue `withdraw-eip155-N`, which no grant lists: `scope_not_granted`. Below that, the signing code has the testnet's chain id fixed and signs for no other chain, whatever the decision. Mainnet is out of scope.
7. **A signed withdrawal expires.** An ordinary token transfer, once signed, stays valid until its transaction number is used, which could be days later and after a revocation. So the withdrawal is an EIP-3009 authorization, valid for at most 60 seconds, with the receipt's `action_id` as its nonce, sent in the gateway's own transaction. It can settle only once, it names its receipt on chain, and the M10 watcher can follow it.
8. **Two keys.** The wallet key signs the authorization and its address needs no ETH. A second key, holding only a little test ETH and no USDC, pays for the transaction. The agent has neither.
9. **The network fee is bounded.** At most 2 gwei per unit of gas and 120,000 units. Above that nothing is signed.
10. **The watcher learns the second venue.** `watch.py` judges a withdrawal by this decision's rule and an x402 payment by decision 0009's.

## Known limits, for the owner

- **USDC only, on Base Sepolia only.** ETH and other tokens are denied. ETH has no way to carry the receipt's id.
- **The network fee is not in the receipt's amount.** Base also charges for data on Ethereum, on top of the bounded part.
- **A listed address can still be the wrong one.** The checksum catches typing mistakes, not a human who lists an attacker's address. No waiting period is enforced for a newly listed destination; the grant's `not_before` can provide one.
- **Whether the destination can use the money is not checked.** It may be a contract that cannot send USDC on.
- **An allow may end in no withdrawal,** if the token is paused, the destination is blocked by the issuer or the fee is too high. It then counts against the cap although nothing moved.
