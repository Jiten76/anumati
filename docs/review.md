# The review page

A page on this laptop where a person reads what an agent is asking for, approves it with a PIN, and stops it with a click ([decision 0022](decisions/0022-review-page.md), expected results in `expectations/review.json`).

**It is a practice desk.** The twelve regions are simulated, the agents are made up and the keys are thrown away. No real money is involved.

## Try it

```bash
make review-page
```

It prints a link that opens the desk once, and a PIN. Five requests are waiting:

| Request from | What to look for |
|---|---|
| `agent:share-buyer` | A plain request. Approve it, then revoke it and watch the regions confirm |
| `agent:data-buyer` | It is split over twelve regions. Its limit is 20 USDC and 50 payments an hour, and after rounding down it can make 48 |
| `agent:p?yroll` | Its name holds a lookalike letter and an invisible character |
| `agent:order-router` | It asks for its whole limit in each of twelve regions. The checker would deny everything under it, so it cannot be approved |
| `agent:bill-payer` | It names who can be paid, which is enforced, and a limit for each payee, which nobody enforces. So it cannot be approved, and the page names the limit |

The last three are marked "Example, broken on purpose".

Ctrl-C stops it. Each start is a new, empty desk.

## What it shows that the grant does not say

**The real total.** Each region may use only its own part of every limit, rounded down, so a split grant can allow less than the limits written in it. The page adds up what the regions would really allow. If the regions' shares add up to more than the limit, the checker denies everything, and the page does not offer the request ([decision 0024](decisions/0024-limits-across-regions.md)). `tests/test_review.py` spends such grants to the last unit through the real checker and compares.

**Rules nobody enforces.** A grant can hold a limit that `check()` never reads. A person would see it and rely on it. The page does not offer such a request, and says which limit it is. Signing and loading refuse the same grants, by the same test, so nothing depends on the page being used ([decision 0025](decisions/0025-no-silent-limits.md)). The same goes for limits on single markets in a grant without event contracts, and for two currencies under one limit.

**A card's payee list may not be the whole answer.** A category in `any_merchant_categories` allows every merchant in it, listed or not ([decision 0020](decisions/0020-card-authorizations.md)). The page then says "and any merchant" next to the list. If that is so for every category, the list has no effect and the grant is refused ([decision 0026](decisions/0026-card-payee-list.md)).

## How it works

| Part | Does | Holds |
|---|---|---|
| Page (`review_web.py`, `review_html.py`) | serves one browser, on 127.0.0.1 | the session |
| Desk (`review.py`) | reads request files, applies the rules, keeps signed grants | public keys and the signers' addresses |
| Human signer (`signer.py --ask-pin`) | signs a grant when the request carries the right PIN | the person's key and PIN |
| Authority and regions (`fleet.py`) | sends signed revocations and heartbeats; each region reports what it has applied | the revocation signer's address |

1. An agent asks by writing a grant body to a file. The page shows it with the hash the signed grant would have.
2. Approving sends that hash and the PIN. The files are read again, and only one with that hash is signed.
3. The signed grant is flushed to disk, then sent to every region.
4. Revoking signs a record and sends it out. The page waits up to 2 seconds for all twelve regions and names any that has not confirmed.
5. Receipts come from the folder of an adapter run. Each proof is checked when the folder is opened, and again if a file in it changes. The second-line answers come from the stand-ins in `second_line.py`, not from Sakshi, Yukti or Pramana.

## Check it

`make review` drives the page over HTTP and is part of `make verify`. It runs every frozen case and six setups that are broken on purpose. `make review REVIEW_ARGS=--token` does the same with both keys in SoftHSM tokens, after the installs in [custody.md](custody.md).

The run uses its own small HTTP client, not a browser. The page was also opened by hand in a real one on 2026-12-24: a wrong PIN, an approval, a revocation, each kind of page, light and dark, and phone width.

## Limits

- **It cannot make anyone read.** It can only be plain.
- **A hostile program on the same account wins.** It could read the PIN as it is typed, or show a page of its own. The PIN passes through the browser and the page to the signer. A device with its own screen and button is the real answer.
- **Five wrong PINs in a row, or twenty in all, stop the signer.** That also lets a program that can reach the signer's socket stop approvals. It cannot approve anything that way.
- **Cookies are shared between ports.** Another web server on this laptop that you visit receives the session cookie. It still lacks the form's token and the PIN.
- **A revoked grant can still be used for up to 2 seconds.** The page calls it "Stopping" until then (decision 0002).
- **Only US dollars and USDC are written as money.** Any other currency is shown as the grant counts it, such as "50,000 units of EUR".
- **If the laptop sleeps, the desk stops being usable.** Its clock no longer matches, so every region denies and the page asks for a restart.
- Only the first 200 request files by name are read.
- **A desk does not survive a restart.** It starts empty each time. Taking up an earlier desk, with its grants and revocations, is not built.
- **Grants that agents pass on are only shown.** The page has no way to receive them: the run hands them over directly.
- Whoever has the link and the PIN is taken to be the person. Nothing asks two people to agree.
