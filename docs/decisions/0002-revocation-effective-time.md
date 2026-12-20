# 0002: When a revocation takes effect

Status: **DECIDED 2026-12-20. Confirmed by the owner; SPEC B6 to B8 and the F6 rows updated.** Found while writing the frozen scenarios (M1).

## The contradiction

- The addendum requires: "Receipts with decision allow issued after a revocation's effective time: exactly 0."
- SPEC B7 and B8 said a region denies only once its revocation view is older than T, and that an allow is a violation only if it comes **more than T after** the revocation.
- Old scenario F6 expected a deny at revoke + T/2 in a lagging region. Under B7 that region would allow, because its view is not yet older than T.

If "effective time" means the moment a revocation is issued, then zero allows after it is impossible in a system where news takes time to travel between regions. Some region always hears late.

## The rule

1. A revocation carries `issued_at`. Its **effective time is `issued_at + T`** (T = 2 s, the revocation SLO).
2. Each region keeps a **revocation watermark** W: it has received every revocation issued at or before W.
3. For an action at time t, any revocation that could already be in effect was issued at or before t - T. So:
   - if W >= t - T, the region's view is complete for t: deny `revoked` if a known revocation is in effect, otherwise continue;
   - if W < t - T, the region cannot rule out a revocation it has not heard about: deny `stale_revocation_view`.

## Why this works

Every region, at every moment, either knows about every revocation that is in effect or refuses to decide. So **an allow after the effective time cannot happen by construction**, which is what the addendum asks for. A region that falls behind loses availability, not correctness, which is the trade SPEC B7 already chose.

The 2 s p99 revocation measure becomes: the time from `issued_at` until every region's watermark has passed `issued_at`. Missing it costs availability (stale-view denies), never correctness.

## Scenarios this sets (frozen)

- **F6:** revocation issued 00:10.000 and not yet seen; region watermark 00:09.000; action at 00:12.500. Deny `stale_revocation_view`.
- **F6b:** same, region has the revocation (watermark 00:12.400). Deny `revoked`.
- **F6c:** same revocation, action at 00:11.000, before the effective time 00:12.000. **Allow**: inside the SLO window, correct by definition.

## SPEC changes on acceptance

B7 and B8 get reworded to this rule; F6 becomes F6, F6b and F6c as above. The frozen scenarios already use this rule, so if the owner rejects it, the scenarios must be changed before the freeze tag is signed.
