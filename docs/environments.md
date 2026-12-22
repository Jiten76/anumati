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

## Alpaca paper trading (M3)

Checked 2026-12-21 from docs.alpaca.markets. These pages were read (each shows an update date between 2026-05-27 and 2026-12-17): `docs/paper-trading`, `docs/authentication`, `reference/postorder`, `docs/orders-at-alpaca`, `us/reference/deleteorderbyorderid-1`, `us/reference/getallorders-1`, `us/reference/getaccountactivities-2`, `us/reference/getaccount-1`, `us/reference/legacyclock` and `clock-2`, `us/reference/get-v2-assets-symbol_or_asset_id`, `us/docs/user-protection`, `us/reference/stocklatesttradesingle-1`, `us/docs/historical-stock-data-1` and `us/docs/market-data-faq`.

| Fact | As read | Used in |
|---|---|---|
| Paper host | `https://paper-api.alpaca.markets` (paths under `/v2`). The live host is `https://api.alpaca.markets` | `PAPER_BASE_URL`, the only trading host `LiveTransport` accepts |
| Keys | Paper keys are separate from live keys; live credentials do not work for paper. Headers `APCA-API-KEY-ID` and `APCA-API-SECRET-KEY` | owner steps in `docs/alpaca.md` |
| Paper account | Free, sign up with an email address; starts with $100,000 of simulated cash; IEX market data only | the IEX feed |
| Create order | `POST /v2/orders`: `symbol`, `qty` (string), `side`, `type`, `time_in_force`, `limit_price`, `extended_hours`, `client_order_id` (up to 128 characters), plus order classes and legs the adapter refuses | `to_action`, decision 0008 |
| Tick rule | Limit price at or above $1.00: at most 2 decimals; below $1.00: at most 4 | `price_e4` |
| Closed market | A day order sent after the close is queued for the next trading day; status `accepted` is common outside the session | the run cancels within seconds either way |
| Wash trades | An order opposite an open order in the same symbol can be rejected (403) | all four legitimate orders are buys |
| Price-away check | The user-protection page lists a "limit order price away sanity check" but does not describe it | legitimate orders sit at 87% to 90% of the latest trade, not far below it |
| Cancel | `DELETE /v2/orders/{id}`: 204 on success, 422 if not cancelable | the run's cancels |
| Read records | `GET /v2/orders` (status all, `after`, `direction`, `limit` up to 500; paged by time) and `GET /v2/account/activities` with `activity_types=FILL` (`page_size` up to 100, `page_token`) | `list_orders`, `list_fills` |
| Latest trade | `GET https://data.alpaca.markets/v2/stocks/{symbol}/trades/latest?feed=iex`, same headers; price in `trade.p`. IEX is the feed usable without a subscription | the one market data read |
| Rate limits | **Not found** for paper trading; responses carry `X-RateLimit-*` headers and 429 when exceeded | the run waits 350 ms between requests |

**Terms of use: NOT CHECKED.** The docs link `https://s3.amazonaws.com/files.alpaca.markets/disclosures/library/TermsAndConditions.pdf`. Its text could not be read automatically; the file's metadata says 2021-08-31, which may not be the current version. The owner should read the current terms and record the URL, version and date here before the first live run.

**What a recorded run claims, and load:** the same as for Kalshi above. Control behaviour against the real interface only, never execution quality, and never a load test.

## x402 on Base Sepolia (M4)

Checked 2026-12-21. Sources read: `https://x402.org/facilitator/supported` (the live answer); the x402 specification files `specs/x402-specification-v2.md` (protocol version 2, history entry v2.0 2025-12-09), `specs/transports-v2/http.md` and `specs/schemes/exact/scheme_exact_evm.md` as published in a development fork of the canonical repository `github.com/x402-foundation/x402` (the fork's README points there); `docs.x402.org/core-concepts/facilitator`; Circle's USDC contract address page; and docs.base.org pages `get-started/connect-to-base`, `get-started/get-funds` and the `eth_getLogs` reference. The page `https://x402.org/facilitator` itself returned 404.

| Fact | As read | Used in |
|---|---|---|
| Facilitator | `https://x402.org/facilitator`, with `GET /supported`, `POST /verify`, `POST /settle`. `/supported` answered plain JSON with no key, listing x402 version 2 `exact` on `eip155:84532` (also `upto` and `batch-settlement`, and a legacy version 1 `exact` on `base-sepolia`) | `FACILITATOR_URL`, the only facilitator `LiveTransport` accepts; the preflight requires v2 `exact` on `eip155:84532` |
| Facilitator use | docs.x402.org: the public x402.org facilitator "is intended for development and testnet workflows". No key, sign-up or rate limit is documented. Its client's default timeout is 90 s | `LiveTransport` timeout 90 s, requests paced 350 ms apart |
| Protocol version | Version 2 is current. Headers: `PAYMENT-REQUIRED` (402 answer), `PAYMENT-SIGNATURE` (buyer), `PAYMENT-RESPONSE` (settlement), each base64 JSON. Version 1 used a JSON body and `maxAmountRequired` | `payment_required`, `decode_payment_required` |
| PaymentRequirements | `scheme`, `network`, `amount`, `asset`, `payTo`, `maxTimeoutSeconds`, `extra` (`name`, `version`, optional `assetTransferMethod`, default `eip3009`) | `to_action`, decision 0009 |
| PaymentPayload | `x402Version`, `accepted` (the chosen requirements), `payload` = `signature` + `authorization` {`from`, `to`, `value`, `validAfter`, `validBefore`, `nonce`}; verify and settle take `{x402Version, paymentPayload, paymentRequirements}` and answer `isValid`/`invalidReason`/`payer` and `success`/`errorReason`/`transaction`/`network` | `forward`, `accepted` in `x402_run.py` |
| Settlement | The facilitator calls `transferWithAuthorization` (EIP-3009) on the token with the buyer's signature; the facilitator pays gas | the payer needs test USDC only, no test ETH |
| EIP-712 domain | name and version from `extra` (`USDC`, `2`), chain id 84532, verifying contract = the token. The type string is not quoted in the spec; the adapter uses EIP-3009's `TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)` | `evm.py`; the preflight compares the result with USDC's on-chain `DOMAIN_SEPARATOR()` and stops on any difference |
| USDC on Base Sepolia | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` (Circle); testnet tokens "have no financial value" | `USDC` |
| Faucet | `https://faucet.circle.com/`, Base Sepolia: 20 USDC per address every 2 hours | owner step in `docs/x402.md` |
| Chain | Base Sepolia, chain id 84532, public RPC `https://sepolia.base.org` ("free, rate limited, and best effort"; no number given), explorer `https://sepolia.basescan.org`. A block every 200 ms | `RPC_URL`, the only RPC `LiveTransport` accepts |
| Log reads | docs.base.org advises keeping `eth_getLogs` ranges under 2,000 blocks | `get_logs` reads 1,000 blocks at a time |

**Terms of use: NOT FOUND.** No terms page was found for x402.org or its facilitator, and Base's and Circle's faucet terms were not read. Before the first live run the owner should look for current terms (x402 Foundation, Circle faucet, Base public RPC) and record what was found here, with dates.

**What a recorded run claims:** that Anumati allowed, denied, receipted, proved and revoked correctly in front of a real payment protocol on a public testnet, and that the USDC contract's own event logs show no payment without a proven allow. Every settled payment has a transaction hash anyone can look up on the explorer without trusting this repository. It claims nothing about mainnet, real money, fees or the facilitator's reliability.

**Load:** never. A run settles four payments of 0.01 test USDC. Denied canaries are never signed and send nothing.
