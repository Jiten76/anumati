# Public test environments

The addendum asks for the terms, version or check date, and rate limits of every live environment. Each fact below names where it came from. A fact that could not be checked says so.

## Kalshi demo (M2)

Checked 2026-12-21 from docs.kalshi.com. These pages were read: `getting_started/demo_env`, `getting_started/api_environments`, `getting_started/api_keys`, `getting_started/rate_limits`, `getting_started/fixed_point_migration` (marked last updated November 25, 2026), `getting_started/order_errors`, `api-reference/orders/create-order-v2`, `cancel-order-v2`, `get-orders`, `portfolio/get-fills`, `portfolio/get-balance`, `market/get-markets` and `exchange/get-exchange-status`.

| Fact | As read | Used in |
|---|---|---|
| Demo REST base URLs | `https://external-api.demo.kalshi.co/trade-api/v2` (recommended) and `https://demo-api.kalshi.co/trade-api/v2` (still supported) | `DEMO_BASE_URLS`, the only hosts `LiveTransport` accepts |
| Demo account | Separate signup at demo.kalshi.co, mock funds; demo and production credentials are not shared | owner step 1 in `docs/kalshi.md` |
| Signing | Headers `KALSHI-ACCESS-KEY`, `KALSHI-ACCESS-TIMESTAMP` (ms), `KALSHI-ACCESS-SIGNATURE` (base64) over timestamp + method + path from `/trade-api/v2`, query excluded. Ed25519 (recommended) or RSA-PSS SHA-256 with salt equal to the digest length | `auth_headers`, `load_signer` |
| Clock | Timestamp must be within 30 s of Kalshi's clock | the run uses the system clock |
| Create order | `POST /portfolio/events/orders`. Required: `ticker`, `side` (`bid`/`ask`, YES leg), `count` (fixed-point string), `price` (dollar string, on the market's grid), `time_in_force`, `self_trade_prevention_type`. The legacy `/portfolio/orders` write endpoints return 410 | `to_action`, decision 0007 |
| `client_order_id` | Optional, up to 64 characters of letters, digits and `_ - : + = /` | set to the receipt's `action_id` |
| Cancel | `DELETE /portfolio/events/orders/{order_id}` with `market_ticker` | the run cancels its resting orders |
| Read records | `GET /portfolio/orders` and `GET /portfolio/fills`, with `min_ts` and cursor paging | `reconcile` |
| Rate limits, Basic tier | Token buckets: 200 read tokens/s, 100 write tokens/s, 10 tokens per request by default (2 for cancel). Balance once per second | `LiveTransport` waits 250 ms between requests. One run makes 4 creates, 4 cancels and about 6 reads |
| Retry after timeout | On 408, 5xx or a dropped connection the outcome is unknown; read orders before resubmitting | `OutcomeUnknown`: the run stops and never resubmits |
| Demo behaviour | Demo prices and behaviour may not reflect real markets; open-order limits can differ from production | the claims rule below |

**Terms of use: NOT CHECKED.** The API docs pages listed above link no developer agreement or demo terms with a date or version. Before the first live run the owner should find Kalshi's current terms for demo and API use, read them, and record the URL and date here. The run does not start on the assumption that this is fine.

**What a recorded run claims:** that Anumati allowed, denied, receipted, proved and revoked correctly against the real demo interface, and that the exchange's own records show nothing executed without a proven allow. It claims nothing about fills, prices, settlement or execution quality. Those are simulated by the provider.

**Load:** never. Scale and latency numbers come only from the local harness. Denied canaries stop at Anumati's boundary and send nothing.
