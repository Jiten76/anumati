# Independent run, review and validation kit

Anumati was written with heavy AI assistance. This kit asks three other AI models (Grok, ChatGPT, Gemini) to check it independently. They are AI reviewers, not human ones, and are described that way wherever their results are cited. Their findings are triaged against the code before anything changes: reviewers are sometimes confidently wrong.

## The owner's steps

1. On a clean, committed tree, build the bundle. The publish gate runs first, and nothing is written if any denylist term, secret pattern or home-directory path is found:
   ```bash
   python3 -I tools/review_bundle.py --denylist .publish-denylist
   ```
   This writes `build/review/<stamp>/`, containing `bundle.md` (one text file to paste or upload), `anumati-review.tar.gz` (the committed tree, for models that run code) and `MANIFEST.txt` (commit and hashes).
2. Uploading the bundle to a third-party model sends it off this laptop. Only the owner does it, and only with the gate passed.
3. Paste the matching prompt below into a fresh conversation, then attach the files listed for that model.
4. Save each reply as `reviews/<model>-<date>.md` (gitignored working copy). Then ask Claude to triage. Each finding becomes APPLIED (real, fixed), ACCEPTED (real, documented as a known limit) or REJECTED (its premise is wrong, logged with the counter-evidence).

## What each model is asked to do

| Part | Question | Grok | ChatGPT | Gemini |
|---|---|---|---|---|
| A. Run | Do the commands produce the numbers the README claims? | reads the committed `results/` only | runs a subset in its sandbox | runs a subset in its sandbox |
| B. Review | Does every headline claim trace to code and a test that is actually present? | yes | yes | yes |
| C. Validate | Does an implementation written only from the spec agree with ours? | writes it; the owner runs it locally | writes and runs it | writes and runs it |

Part C is the strongest check. Each model writes its own code for these, without reading ours: canonical JSON, the leaf and node hashes, `action_id` derivation, the receipt schema v1 rules, and proof verification. Its code must reproduce:
- the known-answer leaf hash `f505db62180861a54debcd605ffd8066a7f0a219c272a2ff7a38e7fb39e8d3a9` (1,015 bytes);
- the node vector `2f65cc0c7abfdb0c535cb7f942d65ae1fb04c9a3ad3ea5a62057aa8ac934a93a`;
- the four `action_id` vectors in `contract/gateway-contract.json`;
- a verdict on proofs from a run, including deliberately damaged ones.

## Prompt: shared part (paste first, for every model)

> You are an independent reviewer of **Anumati**, a reference build of a control that decides, inline, whether an AI agent may move money, and writes a verifiable receipt for every decision. It runs only on synthetic data, simulated venues and public sandboxes. It was written with heavy AI assistance. Treat that as a reason to check harder, not to be generous. You are an AI reviewer, and your report will be described as AI review, not human review.
>
> Your job is to find anything that would make a skeptical staff engineer, a payments risk lead, or an auditor stop trusting it. Rules:
> - Every claim you confirm must cite the file and line, or the test, that backs it. If you cannot verify something from what you were given, say "unverified" and name the evidence you would need. Never guess.
> - Flag overclaims: "enforces", "proves" or "guarantees" where the code only detects or illustrates; production language for a reference build; numbers without a seed or a hardware label.
> - Flag half-built surfaces presented as finished: stubs, dead paths, code that is wired but never exercised.
> - Check that the stated limits are honest. They should be neither under- nor over-claimed.
> - The design question that matters most: can any path move money without an allow receipt whose proof verifies, and would that path be caught afterwards from the rail's own records?
>
> Output format: findings, most severe first. Each finding has `{part (A/B/C), file or claim, what is wrong, evidence, suggested fix, severity (blocker / major / minor)}`. Then a table of the Part C vector results (match or mismatch, with your computed values). End with one line: go, fix-first, or no-go, and why. Plain English. Do not use em dashes.

## Prompt: Grok (reading only)

Attach `bundle.md`. Paste the shared part, then:

> You may not be able to run code. Do Part B in full from the files in the bundle. For Part A, compare the README results table with the committed raw outputs it links, and with the code that produces them: does each number's method match its label? For Part C, write a single self-contained Python 3.11 file, standard library plus `cryptography` only, that implements the receipt encoding, both hashes, `action_id`, the schema v1 rules and proof verification from `docs/receipt-encoding.md` and `schema/receipt-v1.json`. Do not read or copy `src/anumati/verify.py` or `src/anumati/canonical.py`. It must print each vector result. The owner will run it locally and send you the output. Mark every Part C value you could not compute as "not computed". Do not invent hashes.

## Prompt: ChatGPT (code execution)

Attach `bundle.md` and `anumati-review.tar.gz`. Paste the shared part, then:

> You can run Python. Unpack `anumati-review.tar.gz` (it contains one tar file of the repository). Your sandbox may have no network and short time limits, so do not run `make verify` (about ten minutes on a laptop). Run:
> 1. `PYTHONPATH=src python -m pytest -q tests/test_schema_v1.py tests/test_canonical.py tests/test_receipt.py tests/test_check_rules.py tests/test_checker_frozen.py tests/test_handoff.py tests/test_contract.py`
> 2. `PYTHONPATH=src python -m anumati.contract --check`
> 3. A simulated adapter run with one attempt per canary class, then the offline verifier on its proofs:
>    `PYTHONPATH=src python -c "from pathlib import Path; from anumati.adapters import runner; from anumati.adapters.alpaca_run import AlpacaVenue; print(runner.run(AlpacaVenue(), 'sim', Path('/tmp/a1'), attempts=1, log_dir=Path('/tmp/a1l'))['pass'])"`
>    then `gunzip -c /tmp/a1/proofs.jsonl.gz > /tmp/p.jsonl && PYTHONPATH=src python -m anumati.verify /tmp/p.jsonl --key keys/hour-signer.json`
>
> Report exact output, and any step that could not run and why. Then do Part B. Then Part C: write your own implementation, without reading `src/anumati/verify.py` or `canonical.py`, and run it against the vectors and `/tmp/p.jsonl`. Also run it on a copy where you change one byte in one receipt, one byte in one proof path, and one byte in one signature: every damaged proof must fail. Report any disagreement between your verifier and ours as a finding.

## Prompt: Gemini (code execution)

Attach `bundle.md` and `anumati-review.tar.gz`. Paste the shared part, then:

> If you can run Python, do the same steps as below. If you cannot, say so and do the Grok variant (write the Part C file for the owner to run).
> 1. Unpack the tarball. Run `PYTHONPATH=src python -m pytest -q tests/test_schema_v1.py tests/test_handoff.py tests/test_checker_frozen.py`, and report the exact output.
> 2. Part C, adversarial: implement the schema v1 rules yourself from `schema/receipt-v1.json`. Then search for a receipt body that one validator accepts and the other rejects, ours being `anumati.receipt.validate_body`. Search for a proof that our `anumati.verify.verify_proof` accepts after any change to the signed content. Report every disagreement with the input that shows it.
> 3. Part B, focused on the second-line handoff (`docs/handoff.md`, `src/anumati/second_line.py`). Can a rail record escape the Sakshi stand-in's `unreported` state? Can an unanchored hour pass the Pramana stand-in? Is each stated gap (field-level contradiction, cap escalation in Yukti) stated accurately?

## Claims to check (from the README and SPEC)

1. Allow only with a signed chain to a human root, where each hop narrows its parent. Evidence: `src/anumati/check.py`, `src/anumati/scope.py`, `tests/test_attenuation.py`, `make attenuation` (100,000 chains).
2. Every decision gives a receipt. A one-bit change to a receipt, root or proof is detected. Evidence: `src/anumati/receipt.py`, `src/anumati/verify.py`, `make tamper`.
3. Revocation is visible in all 12 regions within 2 s at p99, and a region that cannot prove freshness denies. Evidence: `docs/revocation.md`, `make revocation`. The delays are simulated.
4. No answer is released before its receipt is on disk, and kill -9 at random points loses nothing and allows nothing twice. Evidence: `docs/durability.md`, `make crash`.
5. Adapters forward only allows. Reconciliation from the venue's own records catches a gateway that forwards denies, and orders placed around the gateway. Evidence: `src/anumati/adapters/`, `make kalshi alpaca x402 increase`. These run against simulated venues. One live run has happened, on Alpaca paper trading on 2026-12-28; its recording is in `recordings/alpaca-paper/` and `make alpaca` replays it.
6. Receipt schema v1 is frozen, and `action_id` is 64 lowercase hex and derived. Evidence: `schema/receipt-v1.json`, `tests/test_schema_v1.py`.
7. The second-line handoff files let Sakshi, Yukti and Pramana reach their own verdicts. Evidence: `docs/handoff.md`, `tests/test_handoff.py`. The consumers are stand-ins inside Anumati, not the real tools.
8. Latency targets (B3) were **not met** on the owner's laptop under load. The README says so, and a GitHub-runner bench is set up but not yet run.
