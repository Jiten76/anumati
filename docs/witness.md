# The witnessed log

A signature proves who said something, not that they said the same thing to everyone, or that they did not change it later. The log and its witnesses cover that.

## How it works

1. Every signed statement (hourly, by the minute or by the second) becomes a leaf of an append-only Merkle tree, one tree per signing period. The leaf is the statement's leaf hash.
2. The operator signs a **checkpoint**: `{"schema":"anumati.checkpoint/0","log","first_s","period","size","root","signer"}`, Ed25519 over the bytes `anumati.checkpoint/0`, a `0x00` byte, then the canonical bytes.
3. It sends the checkpoint to each **witness** with a consistency proof (RFC 9162 section 2.1.4) from the size that witness last signed.
4. The witness checks the operator's signature, the log's name, first second and period, and the proof. It writes the new state to disk, flushes, then signs the same checkpoint bytes after the context `anumati.cosignature/0` and a `0x00` byte.
5. A receipt holder keeps the receipt's proof plus a **witnessed statement**: `{"schema":"anumati.witnessed/0","statement_hash","index","path","checkpoint","signature","cosignatures"}`.

The verifier then requires that the statement is in the checkpoint's tree, that its place matches its time (statement `n` starts at `first_s + n x period`, so a missing hour shows), and that at least two different pinned witnesses signed that exact checkpoint. An invalid or unknown co-signature counts for nothing; it does not spoil the valid ones.

Code: `src/anumati/log.py` (operator), `src/anumati/witness.py` (witness and detector, importing only the verifier), `src/anumati/verify.py`. Keys: `keys/witness-pins.json`.

## Who catches what

| Attack | Caught by |
|---|---|
| Rewrite history and re-sign it | every honest witness: the new log does not extend the old |
| Roll the log back | every honest witness |
| Kill a witness, then show it a fork | the witness: its state was on disk before it signed |
| Lose or damage a witness's state | the witness refuses to start |
| Drop an hour | the verifier: every later statement is out of place |
| Too few, repeated, unknown or moved co-signatures | the verifier |
| Show two holders different histories | the detector, when the holders compare checkpoints |
| A witness that signs without checking | the detector: two roots at one size, both with its signature |

Two different roots at the same size are conclusive, so the detector names the witnesses that signed both. At two different sizes, a proof that fails means two histories or a wrong proof; the detector reports it and names no witness.

## What it does not show

- **Independence.** All three witnesses run on one machine with harness keys. The protocol is real; the independence starts when someone else runs one.
- **Collusion.** If two of three are careless or collude and nobody compares checkpoints, a fork verifies. The harness keeps that case and shows it passing.
- **Omission before signing.** A receipt left out before its period was signed is not something a witness can see. Reconciling against the venue's own records covers that side.
- **First contact.** A witness takes its first checkpoint on trust.
- **A rolled-back state file.** If whoever runs a witness restores an old copy of its state, it looks valid. Only comparing checkpoints would show the result.
- Nothing is published anywhere. Doing that is the owner's step.
