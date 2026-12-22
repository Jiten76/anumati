# 0012: A witness that co-signs only what extends what it saw

Status: **DECIDED 2026-12-22: confirmed by the owner as built in M8, known limits accepted.** Written and committed, with `expectations/witness.json`, before any M8 code. Nothing under `frozen/` changes, and neither do the receipt schema, the hourly and faster statements and proofs, or the gateway contract.

## Why

Two limits were left by decision 0011. Whoever holds the signing key can rewrite the signed statements from some point to the end, and the result verifies on its own. And hourly statements are not linked, so a whole missing hour does not show. Both need someone outside who remembers.

## Decision

1. **A log.** Signed statements of one period become the leaves of one append-only Merkle tree, in time order (leaf = the statement's leaf hash). The operator signs a checkpoint: `{"schema":"anumati.checkpoint/0","log","first_s","period","size","root","signer"}`.
2. **Place equals time.** Statement `n` must start at `first_s + n x period`. A missing hour shifts every later one, and the verifier refuses the shift.
3. **A witness** is a separate process with its own key and its own state file. It gets a checkpoint and a consistency proof (RFC 9162 section 2.1.4) from the last size it signed. It checks the operator's signature, the log's identity and the proof, writes the new size and root to disk, flushes, and only then signs. It shares no code with the checker: it imports only the standalone verifier.
4. **No memory, no signature.** A witness whose state is missing or unreadable refuses to start. Starting fresh takes an explicit `--init`, because a witness that forgets can be shown a second history.
5. **Two of three.** The verifier needs co-signatures from at least two different pinned witnesses out of three. Two histories would each need two, so at least one witness would have to sign both.
6. **A split-view detector** compares checkpoints collected from different holders. Two checkpoints of one log must be the same or be joined by a consistency proof. Otherwise it reports the conflict and names every witness that signed both sides. Those two signatures are proof of the fault that anyone can check.

## What must be shown

`expectations/witness.json` lists each planted attack with who must catch it and the reason. Every one must be caught, and a witness that signs without checking, or forgets its state, must be caught too. Cost is measured and published with no target.

## Known limits, for the owner

- **The witnesses here are three processes on one laptop, with harness keys derived from a public seed.** This shows the protocol works. It does not show independence, which begins only when someone else runs a witness.
- If enough witnesses are careless or collude, and nobody compares checkpoints, a fork verifies. The expectations list this as a case that must NOT be caught by the verifier alone.
- A witness proves history was not changed after it was seen. It cannot tell whether a receipt was left out, or false, before its statement was logged.
- Publishing checkpoints anywhere (for instance `evidence-anchors`) is the owner's step and is not done here.
