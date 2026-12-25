# Key custody

Every other run in this repository signs with a harness key, whose private half anyone can derive. This one signs with keys made inside a PKCS#11 token, held by separate signer processes ([decision 0021](decisions/0021-key-custody.md), expected results in `expectations/custody.json`).

**The token is SoftHSM, which is software.** The run shows the code working through the standard interface. It does not show that a key is safe.

## How it works

| Process | Holds | Can do |
|---|---|---|
| Human signer | the human's key and its PIN | sign grants |
| Evidence signer | the evidence key and its PIN | sign hours and periods |
| Revocation signer | the revocation key and its PIN | sign revocation records |
| Checker | public keys and the evidence signer's address | decide, keep receipts, ask for an hour or period to be signed |

1. Each key has a token and a PIN of its own. The key pair is made in the token, marked sensitive, not extractable and not modifiable. The token is named after the job. A signer refuses to start on a key that can be read or extracted, or whose public half does not match.
2. A signer takes its PIN on standard input, never as an argument or in its environment.
3. A request is one JSON line, `{"statement": {...}}`. The signer works out the kind of statement, checks its shape and builds the bytes itself.
4. For an hour or a period it first writes the statement's hash to its journal and flushes it to the drive. Only then does the token sign. A different statement for the same time is refused, after a restart too.
5. The caller checks the signature against the public key it was given. If the signer is down or refuses, the caller gets an error and nothing is signed.

`RemoteKey` in `src/anumati/custody.py` stands where the harness key stood, so the grant, evidence and revocation code is unchanged. So is the verifier, every schema and every existing result.

## Run it

`make custody` needs two things beyond a normal install:

1. `pip install -c constraints.txt -e '.[custody]'`, for `python-pkcs11`.
2. SoftHSM 2.7.0, built from source:
   - Source: `https://github.com/softhsm/SoftHSMv2/archive/refs/tags/2.7.0.tar.gz`
   - SHA-256, as Homebrew pins it: `be14a5820ec457eac5154462ffae51ba5d8a643f6760514d4b4b83a77be91573`. Check it before unpacking.
   - Configure with `--prefix` set to `build/softhsm/prefix` in this repository, `--with-crypto-backend=openssl`, `--with-openssl` set to an OpenSSL 3 folder, and `--disable-gost`.
   - Add `--disable-p11-kit`. The reference build did not, and its install step also put one file in Homebrew's `etc/pkcs11/modules`; the file was moved out by hand. The option is in SoftHSM's own help; a build with it has not been tried here.

Then `make custody`. Another PKCS#11 library can be named with `ANUMATI_PKCS11_MODULE`; only SoftHSM has been tried. `make custody` is not part of `make verify`, because it needs that library. The signer's rules are, through `tests/test_custody.py` and an in-memory key.

Each run makes new tokens and keys under `build/custody/` and pins them for that run only.

## What the signer refuses

| Reason | When |
|---|---|
| `wrong_kind` | a real statement that this key does not sign |
| `unknown_statement` | raw bytes, or no known kind of statement |
| `bad_request` | malformed, too large, off its time boundary, or naming another signer |
| `not_ended` | an hour or period that is not over by the signer's own clock |
| `already_signed` | a different statement for an hour or period already signed |
| `busy` | 32 callers are already connected; each has 10 seconds to send its request |
| `token_error`, `journal_failed` | something broke: nothing is signed, and the signer stops until someone restarts it |

## The journal

One line for each hour or period, linked to the line before and signed by the same key under a context no request can reach. The signer does not start if the journal is missing, edited, ends mid-line, belongs to another job, or is open in another signer. The token remembers that a journal was begun, so nobody can start a second one by naming a new file.

A crash in the middle of a write leaves a line cut short, and the signer then refuses to start. That is deliberate: a cut line looks the same as an attempt to make it forget. Someone has to look at it before signing goes on.

## What it does not show

- **Safety of the key.** SoftHSM keeps keys in encrypted files on this laptop. Someone with the files and the PIN can recover them.
- **Separation between users.** Everything runs as one user. Another program run by that user could reach the token files or any signer's address. Real use needs a hardware token, and a separate machine or user for each signer.
- **A person approving.** A test program asks for the human's signature. Nobody is shown the grant.
- **A copied or rolled-back journal.** An older whole copy, one with its last lines removed cleanly, or a second copy used by a second signer looks valid. Comparing signed statements, as the witnesses do ([witness.md](witness.md)), is what exposes it.
- **What is inside a statement.** The signer checks its kind, shape and time. It does not recompute the root or follow the link between periods, so an hour and the minutes inside it could disagree, and it does not stop two revocation records with one sequence number.
- **Every moment.** The run looks inside the checker from outside twice, not continuously. SoftHSM also opens its files only briefly, so the open-file check alone would miss a process using a token. The library check, and the check that the checker is not told where the tokens are, are the ones that count.
- **Recovery.** There is no backup. A lost token means pinning a new public key.
- Agents' own keys, witness keys, wallet keys and vendor API keys stay as they were.
