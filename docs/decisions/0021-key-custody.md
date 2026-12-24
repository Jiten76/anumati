# 0021: Key custody: signing keys behind PKCS#11, in a separate signer process

Status: **DECIDED 2026-12-24 by the owner.** Expected results are in `expectations/custody.json`, committed before any M14 code. `python-pkcs11` 0.10.1 and `asn1crypto` 1.5.1 are installed in `.venv`. SoftHSM is not installed yet: the Homebrew route would also upgrade shared tools, so how to install it is an open question for the owner.

## Why

Every Anumati key today is a harness key: its private half comes from a published seed. A valid signature shows that the evidence matches the published key. It cannot show who signed. M14 moves signing to keys that nobody can derive and that the token will not hand out.

## Decision

1. **A separate signer process.** It alone opens the token. The checker, the gateway and the evidence code send it a statement over a local socket and get a signature back. A PKCS#11 library runs inside whatever process loads it, so without a separate process the checker would hold the PIN.
2. **Keys are made inside the token** (Ed25519), marked sensitive and not extractable. They are never imported and there is no backup copy. Losing a token means pinning a new public key.
3. **One key, one job.** Separate keys, each with its own PIN, for the human's grants, hour and period signing, and revocations.
4. **The signer reads what it signs.** It takes a statement, not raw bytes, and refuses one of the wrong kind for the key. For an hour or a period it refuses a second, different statement, and remembers that across a restart.
5. **If the signer or token is down, nothing is signed.** There is no fallback to a harness key. Receipts stay on disk and the hour is signed later.
6. **Existing results do not change.** Harness keys stay the default for the reproducible runs. The custody run has its own keys and pins them for that run only. No receipt schema, frozen file or gateway contract changes.

## What M14 must show

- A receipt proof signed through the token verifies with the existing verifier, unchanged.
- Reading the private key, wrapping it for export and clearing the "not extractable" mark are each refused by the token.
- A wrong PIN, a missing token, a stopped signer, the wrong kind of statement and a second statement for one hour are each refused.
- The checker process never loads the PKCS#11 library, and its environment, arguments and open files hold no PIN and no token file.
- Broken setups are caught: an extractable key, a harness-key fallback, and a signer that forgets what it signed.
- Signing speed is measured again and published, with no target.

## Tools to install

| Tool | Version read 2026-12-23 | Licence | Notes |
|---|---|---|---|
| SoftHSM, through Homebrew | 2.7.0 (released 2026-01-20) | BSD-2-Clause | Homebrew lists no prebuilt copy, so it compiles from source. It also brings in `openssl@4`, beside the existing `openssl@3` |
| `python-pkcs11`, in this repo's `.venv` | 0.10.1 | MIT | A ready-made Mac build for Python 3.13. Brings in `asn1crypto` if it is missing |

**Not chosen:** PyKCS11 1.5.21, which is GPL-2.0-or-later. This repo is Apache-2.0.

`python-pkcs11` would be an optional extra. Checking a proof still needs only `cryptography`.

## What it will not prove

- **SoftHSM is software, not hardware.** It keeps keys in encrypted files on this laptop. Someone with the files and the PIN can recover them. It shows that the code works through the standard interface, not that the keys are safe.
- **Same laptop, same user.** Another program run by the same user could reach the token files or the socket. A real deployment would use a separate machine or user and a hardware token.
- **The human's key is still used by a test program.** Asking a person to approve each grant on a device is not part of M14.
- Wallet keys and vendor API keys stay as they are.
