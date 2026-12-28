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
| Retry after timeout | On 408, 5xx or a dropped connection the outcome is unknown; read orders before resubmitting | `OutcomeUnknown`: the run never resubmits; it looks for the order in the exchange's list, cancels what it opened, and stops |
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

### Alpaca options (M9)

Checked 2026-12-22 from docs.alpaca.markets: `docs/options-trading`, `docs/options-trading-overview`, `docs/options-orders`, `docs/non-trade-activities-for-option-events`, `reference/get-options-contracts`, `reference/get-option-contract-symbol_or_id`, `reference/postorder`.

| Fact | As read | Used in |
|---|---|---|
| Orders | The same Orders API as equities, with the OCC symbol, such as `AAPL250620C00100000`. Whole contracts, `day` or `gtc`, no dollar amounts, no extended hours | `to_action`, decision 0013 |
| Order types | Market, limit, stop and stop limit for one leg. One list on the overview page says market and limit only; the adapter sends limit only, so the conflict does not matter | `to_action` |
| `position_intent` | `buy_to_open`, `buy_to_close`, `sell_to_open`, `sell_to_close`; an error exists for one that does not match what the broker infers | required by the adapter, forwarded |
| Contracts | `GET /v2/options/contracts`. `multiplier` (100 for a standard contract) prices the premium; `size` is the shares delivered, and is not a multiplier. Both are strings | the catalog, `_standard` |
| Levels | Buying calls and puts needs level 2. Options are enabled by default on paper. **Not found:** the default paper level | preflight |
| Expiry | A long contract is exercised automatically if it is in the money by at least $0.01. Without the money or shares for it, Alpaca may sell the position in the hour before expiry. Orders that open positions stop at 3:30 pm Eastern on the last day | the 7-day rule, reconciliation |
| Records | Exercise `OPEXC`, assignment `OPASN`, expiry `OPEXP`, each beside `OPTRD` for the shares. On paper these appear the next day, while positions change at once. Asset class `us_option` | `reconcile` |
| Fees on paper | **Not found** | not in the amount |

**Terms of use: NOT CHECKED.** The docs link `https://s3.amazonaws.com/files.alpaca.markets/disclosures/library/TermsAndConditions.pdf`. Its text could not be read automatically; the file's metadata says 2021-08-31, which may not be the current version. The owner should read the current terms and record the URL, version and date here. The first live run (2026-12-28) happened before this was recorded.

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

### Following the chain (M10)

Checked 2026-12-22. Sources: `docs.base.org/base-chain/network-information/block-building`, `docs.base.org/get-started/connect-to-base.md`, `docs.optimism.io/stack/transactions/transaction-finality`, `ethereum.org/en/developers/docs/apis/json-rpc/`, `eips.ethereum.org/EIPS/eip-3009`, and Circle's `stablecoin-evm` source (`FiatTokenV1`, `V2_1`, `V2_2`).

| Fact | As read | Used in |
|---|---|---|
| Blocks | "Base builds a complete canonical block every 200ms" | the simulator |
| Finality | On the OP Stack, blocks behind `latest` can be reorganized until their data is on Ethereum; `finalized` ones cannot without breaking Ethereum's own finality. OP Mainnet's docs give 15 to 30 minutes. **Not found:** Base's own times, or how often it reorganizes | settled means finalized; the simulator's 120 s is invented |
| Removed logs | The `removed` flag is documented for filters and subscriptions. The watcher does not rely on it | block hash marks |
| Public endpoint | "free, rate limited, and best effort", and "not suitable for production apps". **Not found:** the limits as numbers | `LiveTransport` pacing, the balance check |
| Ways USDC leaves a wallet | `transfer`, `transferFrom`, the two authorization functions, and `burn` by a minter. `burn` also emits `Transfer`. **Not read:** `FiatTokenV2`, `Rescuable` and the other parents | every `Transfer` out is judged, and the balance check covers paths not read |
| Events | `AuthorizationUsed` and `AuthorizationCanceled` (EIP-3009), `Approval` and `Transfer` (ERC-20) | the topics |

### Withdrawals (M11)

Checked 2026-12-22. Sources: EIP-55, EIP-1559 and EIP-2718 on `eips.ethereum.org`; the RLP page on `ethereum.org`; CAIP-10 for `eip155` on `namespaces.chainagnostic.org`; `docs.base.org/specifications/transactions/network-fees`; Circle's `FiatTokenV2.sol` and `FiatTokenV1.sol`; one signed-transaction vector from the `eth-account` tests.

| Fact | As read | Used in |
|---|---|---|
| Address checksum | EIP-55; example `0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed`. An address without it is accepted by most software | `destination` refuses it |
| Account id | CAIP-10: `eip155:<chain>:<address>`, checksummed form recommended; the page is a draft | the receipt's `payee` |
| Transaction | EIP-1559, type 2. The EIP does not define the parity bit in words; the vector confirms the reading used here | `evm.signed_tx` |
| Token call | `transferWithAuthorization` with `v`, `r`, `s` in `FiatTokenV2`. A plain transfer to the zero address reverts. **Found no check** against sending to the token contract itself | refused by the adapter |
| Fees | L2 gas plus an L1 data fee, from the sender's ETH. Minimum base fee 0.005 gwei | the bound covers the L2 part |

**Terms of use: NOT FOUND.** No terms page was found for x402.org or its facilitator, and Base's and Circle's faucet terms were not read. Before the first live run the owner should look for current terms (x402 Foundation, Circle faucet, Base public RPC) and record what was found here, with dates.

**What a recorded run claims:** that Anumati allowed, denied, receipted, proved and revoked correctly in front of a real payment protocol on a public testnet, and that the USDC contract's own event logs show no payment without a proven allow. Every settled payment has a transaction hash anyone can look up on the explorer without trusting this repository. It claims nothing about mainnet, real money, fees or the facilitator's reliability.

**Load:** never. A run settles four payments of 0.01 test USDC. Denied canaries are never signed and send nothing.

## Increase sandbox (M5)

Checked 2026-12-21 from increase.com/documentation. These pages were read: `api/overview`, `sandbox`, `sending-ach-transfers`, `api/ach-transfers`, `api/accounts`, `api/account-numbers`, `api/external-accounts`, `api/inbound-wire-transfers`, `api/transactions` (the endpoint section partly through a summary), `idempotency-keys` and `rate-limits`. Plaid Transfer was read the same day as the alternative (decision 0010 says why Increase was chosen).

| Fact | As read | Used in |
|---|---|---|
| Sandbox host | `https://sandbox.increase.com`; production is `https://api.increase.com`. Sandbox keys never work in production | `SANDBOX_BASE_URL`, the only host `LiveTransport` accepts |
| Keys | `Authorization: Bearer <key>`. A sandbox key comes from a dashboard signup, or from an unauthenticated `POST /groups` that returns `sandbox_api_key` once. No approval step is described | owner step 1 in `docs/increase.md` |
| Create ACH transfer | `POST /ach_transfers`: required `account_id`, `amount` (integer cents; positive = credit, money leaves the account; negative = debit), `company_name` (1-16), `individual_name` (1-22); optional `external_account_id` (then no `account_number`, `routing_number` or `funding`), `standard_entry_class_code`, `company_entry_description`, `require_approval`, `preferred_effective_date`, `addenda` and more. No metadata field | `mapper`, decision 0010 |
| Idempotency | `Idempotency-Key` header, ASCII, up to 200 characters. Same key and body: the original object, HTTP 200, `Idempotent-Replayed: true`. Same key, different body: 409 `idempotency_key_already_used_error`. The transfer echoes `idempotency_key`; `GET /ach_transfers` filters on it. Retention period not stated | the key is the receipt's `action_id` |
| Statuses | `pending_approval`, `pending_transfer_session_confirmation`, `canceled`, `pending_submission`, `pending_reviewing`, `requires_attention`, `rejected`, `submitted`, `returned`. No settled status: settlement shows in `settlement.settled_at`. The starting status of a new transfer is not stated | the simulator assumes `pending_submission` |
| Simulations | `POST /simulations/ach_transfers/{id}/submit`, `/settle` (also submits a pending transfer), `/acknowledge`, `/return` (body `reason`, default `no_account`; needs status `submitted`; posts an offsetting transaction). Return reasons are an enum of about 90 values with the raw R code alongside | `after_legit` |
| Lists | `GET /ach_transfers` and `GET /transactions`: `account_id`, `created_at.on_or_after` and others, `limit` at most 100, `{data, next_cursor}`; filters repeated on every page | `list_all`, `bank_records` |
| Transactions | `source.category` names the cause: `ach_transfer_intention` and `ach_transfer_return` carry `transfer_id`. A pending transaction holds the amount at creation; a posted one appears at settlement | reconciliation |
| Setup objects | `POST /accounts` (`name`), `POST /account_numbers` (`account_id`, `name`; returns `account_number`, `routing_number`), `POST /external_accounts` (`routing_number`, `account_number`, `description`, `account_holder`, `funding`), `POST /simulations/inbound_wire_transfers` (`account_number_id`, `amount`). A new sandbox is empty | `increase_setup.py` |
| Rate limits | Per group: sandbox 20 requests a second, production 100; 429 with `retry_after` | `LiveTransport` waits 250 ms between requests |

**Terms of use:** the Increase Technology Service Terms at `https://increase.com/increase-terms` say "Last updated: July 22, 2026". They allow using the API "to develop, test, and operate an Application" and forbid sending "an unreasonably large number of requests in quick succession". No sandbox-specific terms were found. The owner should read the terms and confirm they cover this use before the first live run.

**Not stated in the docs, so open until the first live run:** whether an ACH transfer to an External Account that points at another account in the same sandbox completes like an external one, the starting status of a new transfer, and which transaction category the settlement leg posts under. The simulator's choices are labelled as its own; the first recording settles them.

**What a recorded run claims, and load:** control behaviour in front of a real bank API's sandbox, with simulated money, including a return arriving on an allowed transfer. Nothing about real ACH timing, return rates or production banking. A run creates four transfers and a dozen simulation calls; never a load test.

## Gemini sandbox, crypto spot (M12)

Checked 2026-12-23 from developer.gemini.com: `/get-started/sandbox`, `/authentication/api-key`, `/client-order-id`, `/rate-limit`, `/roles`, `/error-codes`, and under `/trading/rest-api/orders` the pages for creating, cancelling and reading an order, active orders, past orders, past trades and notional volume. Also `gemini.com/fees/api-fee-schedule` and `gemini.com/legal/api-agreement`. The developer pages show no date.

| Fact | As read | Used in |
|---|---|---|
| Sandbox host | `https://api.sandbox.gemini.com`; bots simulate the market; new accounts are credited with test balances | `BASE_URL`, the only host `LiveTransport` accepts |
| Signing | The JSON payload goes in a header, base64, signed with HMAC-SHA384; the HTTP body is empty. A key uses either a time-based nonce (seconds, within 30) or a rising one | `LiveTransport.headers`: seconds that always rise, which suits both |
| Roles | Trader places and cancels orders and reads trades. Withdrawing needs Fund Manager | owner steps in `docs/crypto.md` |
| Order types | Limit and stop-limit. The guide says the API does not support market orders, while the field table lists `exchange market`; the adapter refuses it either way | `to_action` |
| Our id | Must match `[:\-_\.#a-zA-Z0-9]{1,36}`. "Should be unique"; **not found:** whether a repeat is rejected | 32 characters, decision 0017 |
| Lookup | Order status accepts our id instead of theirs. **Not found:** what comes back when two orders share it | `lookup` accepts one, and stops on more |
| Fees | Charged in the pair's second currency. Highest published spot rate: `0.600% 1.200%` (maker, taker), schedule dated September 1, 2026. **Not found:** whether the sandbox charges the same | `FEE_BOUND_BPS`; the preflight reads the account's own rates |
| Pair rules | Read from the sandbox itself on 2026-12-23: BTC/USD tick 0.00000001, minimum 0.00001; ETH/USD tick 0.000001, minimum 0.001; prices in cents | `PAIRS`; the preflight checks BTC/USD again |
| Records | Open orders, closed orders and trades are separate calls, newest first, at most 500 each | `list_orders`, `list_fills` |
| Rate limits | 600 private requests a minute, 5 a second recommended | the run waits 1.1 s between requests |

**Terms of use: PARTLY READ.** The API Agreement is dated October 12, 2025, puts the User Agreement above it and does not mention the sandbox. The User Agreement was not read. The owner reads and accepts both before the first live run.

**What a recorded run claims:** that Anumati allowed, denied, receipted, proved and revoked correctly in front of Gemini's sandbox, and that the sandbox's own records show no order without a proven allow. It claims nothing about prices, fills or fees.

## Increase sandbox, card authorizations (M13)

Checked 2026-12-23 from increase.com: `/documentation/real-time-decisions`, `/card-authorization-controls`, `/card-payment-lifecycle`, `/webhooks`, `/sandbox`, `/auth.md`, and the published OpenAPI file at `/openapi.json`, which gives the exact field names. The host, keys, rate limits and terms are in the M5 section above.

| Fact | As read | Used in |
|---|---|---|
| Time to answer | `card_authorization_requested`: 4 seconds; each question carries `timeout_at`, "the authoritative deadline" | `check_deadline` |
| No answer | Declined by default. Approving on a timeout can be arranged through Increase's support | decision 0020, rule 8 |
| The question | `GET /real_time_decisions/{id}`: `settlement_amount`, `merchant_acceptor_id`, `merchant_category_code`, `merchant_country`, `processing_category`, `request_details` | `mapper` |
| The answer | `POST /real_time_decisions/{id}/action` with `decision` `approve` or `decline`, and a decline `reason` from a fixed list | `approve`, `decline` |
| An increase | `incremental_authorization` with `original_card_authorization_id`; the amount is the added amount | `first_action` |
| Finding questions | The page for agents says: "Instead of creating webhook Event Subscriptions, poll `GET /events`". **Not found:** whether a card question is created with no subscription, and how soon its event is listed | `next_question` |
| Simulated merchant | `POST /simulations/card_authorizations`, `card_increments`, `card_reversals`, `card_settlements`. A settlement with no `pending_transaction_id` is posted with no authorization. **Not found:** whether the first two wait for the answer before replying | the run sends them from a second connection |
| Settlement | "Settlement does not run authorization controls or send an authorization decision webhook" | `reconcile` adds up charges |
| Records | `GET /card_payments`: each payment lists its authorization, increases, reversals and settlements; the first two carry `real_time_decision_id` | `issuer_records` |

**What a recorded run claims:** that Anumati approved, declined, receipted, proved and revoked correctly in front of Increase's sandbox, and that the sandbox's own payment records show nothing without a proven allow. It claims nothing about real card networks, merchants or timing.
