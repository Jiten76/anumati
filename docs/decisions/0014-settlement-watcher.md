# 0014: A watcher that follows the chain, and does not trust the endpoint to say what it left out

Status: **PROPOSED 2026-12-22, for the owner to confirm at the end of M10.** Written and committed, with `expectations/watch.json`, before any M10 code. No frozen file, receipt schema, checker or gateway contract changes. The watcher only reads.

## The problem

The M4 run reads the chain once, after it has finished. A stolen key does not wait for that. M10 follows the paying wallet as blocks arrive and raises an alert on any USDC that leaves it without a proven allow. Three things make this harder than reading a list:

1. **Recent blocks can be replaced.** On an OP Stack chain such as Base, blocks behind the `latest` tag can be reorganized until their data is on Ethereum. A log query over HTTP returns what is on the chain now. It does not say that something it returned a minute ago is gone.
2. **An endpoint can leave things out.** The public RPC is "best effort". A node that is behind, or drops a log, returns a normal answer with less in it. A watcher that trusts that answer goes blind without an error.
3. **Proof comes after payment.** A receipt can be proven only when its signing period closes. A payment a second old is neither proven nor unauthorized yet.

## Decision

1. **The watcher holds no key and no grant.** It has the wallet's address, the pinned public signing key and a feed of proofs, and it verifies each proof itself with the standalone verifier. The gateway's own log is not evidence: a proof is.
2. **Every read ends with the block hash of the newest block read.** The next read first asks for that block again. The same hash means nothing below it changed, because each block's hash covers its parent. A different hash means a reorganization: the watcher steps back through its earlier marks to the newest one that still holds, drops everything above it and reads again from there.
3. **Every read must add up.** The wallet's balance at the last mark, plus USDC in, minus USDC out, must equal the balance the contract reports at the new block. If it does not, records are missing: the mark does not move, the read is repeated, and after 3 failed reads it is an alert, `records_incomplete`. This is what catches an endpoint that leaves out a transfer.
4. **What needs no waiting is alerted at once:**
   - a transfer out with no authorization, since no receipt could ever cover it: `transfer_without_authorization`;
   - a payment whose proven receipt is a deny: `denied_receipt`;
   - a payment to another payee or of another amount than its receipt: `differs_from_receipt`;
   - a payment more than 65 seconds after its receipt's decision, when the gateway's signature had expired: `outside_validity`. Someone else with the key signed it;
   - permission given to another address to spend the wallet's USDC: `approval_outside_gateway`. No money has moved yet, which makes this the earliest warning there is;
   - an authorization cancelled with the wallet's key: `cancellation_outside_gateway`. The gateway never does this.
5. **What needs a proof gets a deadline.** A payment that names a receipt nobody has proven waits one signing period plus 30 seconds, counted from its block's time, and then becomes `no_proven_allow`. Hourly signing would leave a forged payment unflagged for an hour, so the watcher is meant to run beside one-minute signing (decision 0011): 90 seconds and one read.
6. **An alert is never withdrawn.** If the transfer is reorganized away, the alert stays, marked `reorged_out`: the key was still misused. If a late proof arrives, it is marked `proven_late`.
7. **A payment counts as settled only when its block is finalized.** Before that it is `seen`. If it is reorganized away it returns to not settled, and says so.
8. **A watcher that cannot see says so.** No new block read for 60 seconds is an alert, `stalled`. A finalized mark that changes is an alert, `finality_violated`, and the watcher stops.
9. **State is one file, replaced atomically, and saved after each read.** A restart continues from the last mark and reads everything since. With the state missing or damaged the watcher refuses to start, rather than starting at the newest block and skipping the gap.

## Added while building (the frozen expectations did not change)

The random schedules found three ways the first version was wrong, all while the endpoint was leaving logs out:

- **Nothing is concluded from a missing log until the read adds up.** Seeing half of a payment, the watcher had called it a mismatch. It had also called one payment, seen before and after a reorganization, a double payment.
- **A mark that is off the chain is dropped even when the read fails.** Otherwise the watcher misjudged which logs were still in doubt.
- **Every block is read a second time once it is final.** The balance check cannot notice a left-out log that moves no money, such as an approval. If the second read finds the authorization behind an earlier `transfer_without_authorization`, that alert is marked `explained`.

## Known limits, for the owner

- **One endpoint is trusted not to lie consistently.** An endpoint that hides a transfer *and* reports a matching false balance is not caught. The harness plants this case and shows it passing. The fix is a second, independent endpoint, or checking Merkle proofs against block headers; neither is built.
- **A log that moves no money can still be missed,** if the endpoint leaves it out both when the block is new and when it is final.
- **It detects, it does not stop.** Money that left is gone. The alert tells a person to revoke the grant and move what is left. The watcher does neither.
- **USDC only, one wallet.** Other tokens and native ETH leaving the wallet are not watched. They were never in a grant either.
- **The alert goes to a file and the screen.** No paging or messaging is connected.
