# 0022: A page where a person reads, approves and revokes

Status: **DECIDED 2026-12-24.** Confirmed by the owner with the M15 sign-off. Expected results are in `expectations/review.json`, committed before any M15 code.

**Scope.** SPEC's "Out" list and the addendum both exclude portals and dashboards. The owner's request of 2026-12-22 to build the parking lot, which names human review surfaces, and the instruction to start M15 override that for this one page. It runs on one laptop, for one person.

## Why

After M14 a grant is signed by a key nobody can copy, but a test program still asks for the signature. No person has read what is being signed. M15 puts a person there.

## Decision

1. **The page signs what it showed.** The approve button carries the hash of the grant on screen, and only that grant can be signed. If the request file changes after it was shown, nothing is signed.
2. **Approving needs the PIN, each time.** The human signer gets a mode in which every request must carry the PIN. The signer checks it, not the page. Five wrong PINs in a row stop the signer until a person restarts it.
3. **Revoking does not need the PIN.** Stopping an agent must be quick, and a wrong revocation costs a new grant, not money. It takes a confirming second click.
4. **The page says "revoked" only when it is so.** It waits for the regions and names any that has not confirmed. If no revocation could be signed, it says the grant is still active.
5. **The page can sign only for its own person.** It offers approval for a grant that starts a chain, from the person it was started for. An agent's onward grant, a malformed one, an expired one or a reused nonce gets no button, and asking anyway is refused.
6. **Every value is shown.** The page puts the limits in plain words first and lists every field of the grant below. Text from the agent is shown as text, with invisible and direction-changing characters spelled out.
7. **Evidence is checked, not repeated.** A receipt is marked proven only if the standalone verifier accepts its proof. A second-line verdict comes from running the stand-in on the export. If there is none, the page says so.
8. **No scripts, and only this machine.** The page is plain HTML with scripts forbidden by its headers. It listens on 127.0.0.1, opens with a link that works once, and refuses requests from other sites or under another host name.

No receipt schema, frozen file, gateway contract or existing result changes. The signer's new mode is off unless asked for.

## Settled while building

- **The page adds the regions up.** Each region counts a grant's limits by itself, so the page shows the sum of what they could allow. The checker did not refuse a split that adds up to more than the limit; since [decision 0024](0024-limits-across-regions.md) it does.
- **A request is not offered if it holds a rule the checker would ignore,** such as a list of payees on a bank transfer.
- **Twenty wrong PINs in all also stop the signer.** An independent review found that a program could guess four between each two approvals.
- **Approving and revoking do not wait for each other,** and a request file cannot make the page wait. The same review showed that either could hold up a revocation.
- **"Stopping" is shown until a revocation takes effect.** The first version said "No agent can move money" up to 2 seconds early.
- **A desk whose clock has drifted stops.** After a laptop's sleep, a grant would have outlived its last hour.

## What it will not prove

- **That the person read it.** The page can show a grant plainly. It cannot make anyone think.
- **That a hostile program on the same account is kept out.** Such a program could read the PIN as it is typed or replace the page. The PIN passes through the browser and the page to reach the signer. A device with its own screen and button is the real answer.
- **That regions far apart behave this way.** The twelve regions are processes on this laptop with simulated delays, as in M1.
- **Who the person is.** Whoever has the link and the PIN is treated as the person. There are no accounts, and no rule that two people must approve.
