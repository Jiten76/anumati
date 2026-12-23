# 0016: Which exchange's test environment for crypto spot orders

Status: **PROPOSED 2026-12-22, for the owner to choose.** This covers the venue only. The order rules and `expectations/` for M12 are written after the choice and before any code.

## Proposal

Use the **Gemini sandbox** (`api.sandbox.gemini.com`). Alpaca crypto paper is the fallback.

## What was compared

Facts were read from each vendor's own pages on 2026-12-22. "Not stated" means the pages read do not say.

| | Gemini sandbox | Exchange B sandbox | Alpaca crypto paper |
|---|---|---|---|
| What fills an order | An order book with automated bots | A subset of the production order books; how it fills is not stated | A simulation against live quotes; nothing goes to an exchange |
| Account | Sign up on the sandbox site; test balances are credited | Sign up on the sandbox site; add fake funds | Email only; the M3 paper account may do |
| Identity check, US individuals | Not stated for the sandbox | Not stated | Anyone, for paper |
| Our id on the order | Up to 36 characters | A lowercase UUIDv4 only; any other form is accepted but not processed | Up to 128 characters |
| Our id on the fill | A documented field, missing from the page's example | Not in the fill record | Not checked |
| Fee on the fill | Amount and currency | Amount; currency not stated | Posted at end of day, in the asset received |
| Market orders | The guide says the API does not support them; use a limit price | Supported | Supported |

Exchange B is a US exchange whose name this repo's publish gate blocks. The version with names stays outside git.

Ruled out:

- **Exchange B's other sandbox:** its responses are fixed in advance, so nothing trades.
- **Exchange C's spot testnet:** it answered HTTP 451 (unavailable for legal reasons) from this machine. No way around that will be tried.
- **Exchange D:** no spot test environment was found in the pages read.
- **Three more** (exchange C's US arm, OKX, Bitstamp) were not fully checked. No test environment was found in the part read of the first, OKX demo trading does not state US eligibility, and Bitstamp's docs did not load.

## Why Gemini

- It is an exchange with an order book, which is what the plan asked for. Alpaca would mostly repeat M3.
- Each fill states its fee and the fee's currency, so the second line can add up what a trade cost.
- Every order carries a limit price, so its size is bounded before it is sent.

## What it costs

- **The receipt's id does not fit.** An `action_id` is 64 characters and Gemini allows 36. The order would carry the first 32, and reconciliation would refuse to match if two receipts ever shared them.
- **Gemini recommends unique ids but does not say it enforces them.** The gateway must stop a second send by itself, and a timeout must be looked up, never resent.
- **The fee comes on top of the order's price.** Whether the cap covers it has to be settled in the expectations.

## Open, for the owner

- Whether sign-up asks for identity documents is unknown until someone opens the form.
- The API agreement (dated October 12, 2025) and the user agreement are the owner's to read and accept. The API agreement does not mention the sandbox.
- The sandbox key must come from the sandbox site. The API agreement links to the production key page.

No account is needed to build and test M12 offline.

## Sources

- Gemini: developer.gemini.com pages `/get-started/sandbox`, `/client-order-id`, `/rate-limit`, `/authentication/api-key`, `/trading/rest-api/orders/create-new-order`, `/trading/rest-api/orders/list-past-trades`; gemini.com `/legal/api-agreement`
- Exchanges B, C and D: their own documentation sites, listed in the version with names
- Alpaca: docs.alpaca.markets pages `/docs/crypto-trading`, `/docs/crypto-orders`, `/docs/crypto-fees`, `/docs/paper-trading`, `/reference/postorder`
- OKX: www.okx.com/docs-v5
