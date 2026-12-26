# 0026: A card payee list that narrows nothing is refused

Status: **DECIDED 2026-12-25.** Confirmed by the owner with the sign-off of 0025. The expected results are in `expectations/card-payee-list.json`, committed before any code.

## What is wrong

Under [decision 0020](0020-card-authorizations.md) a card payment passes when its merchant is in `payee_allowlist` **or** its category is in `any_merchant_categories`. When every category in `merchant_categories` is also in `any_merchant_categories`, any merchant passes and the payee list has no effect. A person can sign "pay only these three shops" and the checker pays any shop in the category. [Decision 0025](0025-no-silent-limits.md) says a signed limit is enforced or refused, never ignored. The independent review of 0025 found this case.

## The rule

A grant whose card rules have a payee list with names in it, at least one merchant category, and every one of those categories also open to any merchant, is refused once, at signing and on loading. The message names `payee_allowlist` and says what to do: take the list out, or take a category out of `any_merchant_categories`. As in 0025, `check()` keeps the same test as a backstop, and it stops only card payments.

## What stays allowed

- A payee list beside only some open categories. It still decides who is paid in the others. "Any bookshop, but only these two stationers" is a sensible grant.
- Open categories with no payee list, or an empty one.
- A payee list and no open categories.
- An agent that passes on only the open categories leaves the payee list out. An empty or missing list grants nothing, so this is not a widening.

No receipt, reason code, frozen scenario or gateway contract case changes.

## As built

- The test is `list_narrows_nothing` in `src/anumati/limits.py`, so signing, loading, the approval page and `check()` share it.
- `tests/test_card_payee_list.py` holds the cases, all 512 small grants judged by asking the checker, and both broken rules.
- Frozen card case C17 (a subagent opens another category to any merchant) kept its parent's payee list, which signing now refuses. The test's subagent leaves the list out. The frozen outcome is unchanged.

## Known, and not changed

A category in `any_merchant_categories` that is not in `merchant_categories` does nothing, because the category itself is not granted. It is a permission that has no effect, not a limit that is ignored, and every such payment is denied.
