# 0019: Which card-issuing sandbox

Status: **PROPOSED 2026-12-23, for the owner to decide before any M13 code.** This covers the venue only. The receipt format is decision 0018.

## Decision proposed

Use the **Increase sandbox** (`sandbox.increase.com`), the bank sandbox chosen for ACH in M5. Lithic is the fallback.

## How a card differs from the other rails

The merchant starts it, not the agent. The issuer asks "approve or decline?" and waits a few seconds. So the gateway answers a question instead of sending an order, and the main practical issue is how that question reaches a laptop that accepts no incoming connections.

## What was compared

Facts were read from each vendor's own pages on 2026-12-23. "Not stated" means the pages read do not say.

| | Increase | Lithic | Stripe Issuing |
|---|---|---|---|
| How the question arrives | A webhook, then a fetch by id. Its page for agents says to poll `GET /events` instead of creating webhooks | A webhook to "a publicly reachable URL" | A webhook. Its command-line tool can forward events to this machine |
| Time to answer | 4 seconds | 6 seconds; 3 recommended | 2 seconds |
| No answer in time | Declined by default | Declined | Approved or declined, by account setting |
| Merchant id, category and country in the test purchase | All three can be set | All three can be set | All three can be set |
| Test increase, reversal and settlement | Yes, and a settlement with no authorization | Void, clearing and return; increase not checked | Capture; the others not checked |
| Decision named in the issuer's own record | Yes, `real_time_decision_id` on the authorization and the increase | Not checked | Not checked |
| Sandbox access | A key from one request, no sign-up; the key can never reach production | Free account | A Stripe account; whether Issuing needs activation first is not stated |

Marqeta was read in part: its public sandbox is open to anyone, but its docs describe testing real-time decisions in a private sandbox for customers.

## Why Increase

- **It may need no opening into the laptop.** Lithic does need one. Stripe needs its tool installed.
- **Its records name the decision.** The receipt's `action_id` can be derived from the issuer's decision id, so anyone can go from the issuer's record to the receipt.
- **It can simulate the awkward cases:** an increase, a partial reversal, a settlement larger than the hold, and a settlement nobody authorized.
- **No answer means declined,** so a gateway that is down fails closed.
- M5 already has an Increase client and an owner setup guide.

## Open: can the question be polled?

Increase says to poll for events, but its pages do not say that a card decision is created when no webhook is subscribed, or that polling is fast enough for a 4-second limit. If it is not:

1. Set the same limits on the card itself (Increase supports amount, category, merchant and country) and compare its answers with Anumati's. This shows agreement, not Anumati deciding.
2. Or open a temporary public address to this laptop. That needs separate approval and is not recommended.

The first live run settles this. The simulator and all M13 tests need neither.

## What no first-line check can stop

These belong to the second line and will be reported, not prevented:

- **A settlement larger than the approved hold.** Increase's docs say settlement does not run authorization controls.
- **A settlement with no authorization at all** (a "force push").

Reconciliation must flag both, and the simulator must produce both.

## What it costs

$0 as far as the pages read show. If any step asks for a card or a deposit, stop.

## Owner steps, only for a live run

A sandbox key (the M5 one may do), test cards only, and approval before the run. The terms were reviewed for M5 (last updated July 22, 2026); they are the owner's to accept.

## Sources

- Increase: increase.com `/documentation/real-time-decisions`, `/card-authorization-controls`, `/card-payment-lifecycle`, `/webhooks`, `/sandbox`, `/api/card-payments`, `/api/events`, `/api/event-subscriptions`, `/api/real-time-decisions`, and `/auth.md`
- Lithic: docs.lithic.com `/docs/auth-stream-access-asa`, `/docs/simulating-transactions`, `/docs/get-api-key`, `/reference/postsimulateauthorize`
- Stripe: docs.stripe.com `/issuing/controls/real-time-authorizations`, `/issuing/controls/spending-controls`, `/issuing/testing`
- Marqeta: www.marqeta.com/docs `/developer-guides/about-jit-funding`, `/developer-guides/core-api-quick-start`
