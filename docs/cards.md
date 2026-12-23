# M13: card authorizations on the Increase sandbox

A merchant asks for money, the card issuer asks Anumati "approve or decline?", and Anumati answers within 4 seconds. The money and the merchants are simulated by Increase. The code is `src/anumati/adapters/cards.py`. The receipt format is decision 0018, the sandbox is decision 0019, the card rules are decision 0020, and the expectations were frozen first in `expectations/cards.json`.

## What is checked

| Mistake or attack | What happens |
|---|---|
| A category the human did not sign for, such as gambling | denied `merchant_category_not_allowed`, even at a named merchant |
| A merchant the human did not name, or a lookalike id | denied `payee_not_allowed`, unless the human opened that category to any merchant |
| A country not on the list | denied `scope_not_granted` |
| A purchase split into smaller ones at one merchant | denied `over_notional` once the total passes the per-purchase cap |
| An approved amount raised past the cap | denied `over_notional`, however much later |
| An increase of something never approved | denied `scope_not_granted` |
| Cash, cash-like purchases, fuel pumps, refunds, other currencies | declined before a decision |
| The same question twice | decided once and answered once |
| The reply to an approval is lost | the question is looked up, never answered again |
| A question about another card, or asked in another agent's name | left alone; the issuer declines when it times out |
| Too little time left, or the gateway is down | no answer, which the issuer treats as a decline by default |
| **The merchant charges more than was approved, or with no approval** | **not stopped: the issuer does not ask. Reported afterwards from its records** |

The receipt's `action_id` is derived from the agent and the issuer's own question id. So the issuer's payment record leads to the receipt, and anyone can recompute the link.

## Offline, on every `make verify`

`make cards` runs against a **simulated issuer**, not Increase: four approvals (one of them an increase), 20 canary classes of 100, an exact replay, and seven broken setups that must be caught. Five are specific to cards: a charge with no approval, a charge one cent over the approved total, a gateway that treats every shop as a bookshop, one that forgets earlier purchases at a merchant, and one that treats an increase as a new purchase.

Seven of the 2,000 denied attempts go through the simulated issuer end to end. The rest are decided locally, so that a live run does not load the shared sandbox.

## The first live run (owner steps)

Not done yet. Simulated money only.

**It answers an open question.** Increase tells agents to poll for events, but its pages do not say that a card question can be found that way in time. If it cannot, the run stops with "the issuer asked no question that polling could find" and nothing is approved. Decision 0019 lists what to do then.

1. Do steps 1 to 5 of [docs/increase.md](increase.md) if you have not yet. They give you the sandbox key, the account id and simulated money.
2. In the same terminal, create a sandbox card and copy the `id` it prints:

```bash
curl -s https://sandbox.increase.com/cards -H "Authorization: Bearer $INCREASE_SANDBOX_API_KEY" -H "Content-Type: application/json" -d "{\"account_id\": \"$INCREASE_SANDBOX_ACCOUNT_ID\", \"description\": \"anumati-harness\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])'
```

3. Set `INCREASE_SANDBOX_CARD_ID` to that id, then run:

```bash
cd ~/code/anumati && ANUMATI_CARDS_LIVE=1 PYTHONPATH=src python3 -m anumati.adapters.cards_run --live --out "recordings/increase-sandbox-cards/$(date -u +%Y%m%dT%H%M%SZ)"
```

It simulates 11 merchant requests, two settlements and one reversal. Card numbers, the last four digits and addresses are never recorded, and neither is the key.

## What it does not claim

- Nothing about a real card network, real merchants or real timing.
- The merchant id and category come from the merchant's side. Anumati checks them against the grant; it cannot check that they are true.
- After a restart, an increase of an earlier approval is denied, because the link from the issuer's authorization to its receipt is kept in memory. The spending limits themselves survive a restart.
- A hold the merchant released and then charged in full is not reported: the charge still fits what was approved.
- One card for one agent. A live program would need a card-to-grant table that the human signs for.
