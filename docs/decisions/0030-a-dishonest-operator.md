# 0030: the person who runs Anumati can be caught

Status: approved by the owner, 28 December 2026.

## The hole

Whoever runs the servers can edit every file on them. Two things were meant to stop that, a signed
hour root and witnesses (decisions 0011 and 0012). Both exist only in the test harness. The running
decider signs nothing and tells nobody outside what it decided. The payment audit makes its own
proofs from the log file it is given, so they prove only that the file agrees with itself.

The running revocation service signs with a test key that anyone can derive from the public code.

## What must hold, written before anything was built

The operator can read, change, remove and add anything on the machines that run Anumati, and knows
every key and token there. They do not hold the person's key, the notaries' keys or the bank's records.

| Rule | |
|---|---|
| O1 | A decision that was removed, changed, moved or added after it was seen outside is found. |
| O2 | A decision that is written later and dated back is found. |
| O3 | A yes that the person's signed permissions do not give is found, whoever wrote it and whenever. |
| O4 | A withdrawal that was hidden, removed or ignored is found. |
| O5 | Decisions that were not shown outside in time are named. Silence is no pass. |
| O6 | One notary out of three that lies or is run by the operator hides nothing. |
| O7 | A key that anyone can derive is named. A service can be started with a key of its own. |
| O8 | An honest history passes, with crashes, a change of decider and a notary that was away for a while. |

## What cannot be found this way

- A payment that the operator invents inside the person's permissions, in the agent's name. The
  agent does not sign its requests.
- Two of three notaries that work with the operator.
- Anything after the person's own key was stolen.

These are found, not stopped. The operator can still pay out money at the bank with the bank's own
credentials. The audit then shows an order without a yes.

## What was built

- **Notaries** (`python -m anumati.notary`). Each has its own key and is meant to be run by somebody
  other than the operator. The decider and the revocation service send the hash of each record within
  about a second of it being secured. The notary works out the log's mark itself and signs the
  length, the mark and its own time. It never sees a payment. No payment waits for a notary.
- **A second judgement** (`python -m anumati.outside_audit`). It asks the notaries directly, compares
  the files with what they saw, and judges every yes again in order, with the person's grants, the
  signed withdrawals and what had been spent.
- **Keys of their own** (`python -m anumati.keys FILE`). `--key` for the revocation service, the desk
  and the notaries, `--authority-key` for the decider. Without them the services still start with the
  lab keys, say so on standard error, and the audit names them.

## Results

The real decider makes a history on a simulated clock, and the operator changes it in one of twelve
ways and repairs every hash (`make dishonest-operator`).

| | The payment audit alone | With notaries and the second judgement |
|---|---|---|
| Twelve ways to change or go around the history | none found | all found, 100 histories each |
| 100 honest histories | no alarm | no alarm |

Where a payment was removed, the bank's list handed over does not hold it either, as if it had been
paid from another account. With it in the list, the payment audit alone finds an order without a yes.

Real servers with a killed notary, a killed decider, a change of decider and a restarted revocation
service pass. A log with one payment taken out is named by all three notaries. Twenty-four parts of this
were removed one at a time, and each was noticed.

## Corrected on 29 December 2026

The audit read the files first and asked the notaries after. On a running region they had seen newer
records by then, and the audit accused an honest operator. The tests had not shown it, because their
logs were short. It now asks first. When the files are copied from another machine the auditor keeps
that order with `--ask-first` and `--answers`.

A notary also made itself look dishonest. It read its list of statements and then, separately, signed
which one was the latest. When a record came in between, the audit said that the notary had left
statements out. A fresh copy of the reference stack showed it on 29 December 2026. Asked 464 times
while records came in without a pause, an honest notary was accused 305 times. Both answers are now of
one moment.

Records younger than five minutes may still be on their way to the notaries, so the audit excuses
them. It did not say so: when an operator told the notaries nothing, an audit in the first five
minutes passed without a word, and only a later one failed. `not_seen_yet` in the report now gives
the number of excused records. An auditor who sees more than a few runs it again five minutes later.

## What stays open

- **Independence.** All three notaries ran on one Mac. They prove something about an operator only
  when other people run them and hold their keys.
- **The person has to keep** the record they get when they withdraw a permission. It is the only
  proof if the revocation service drops it before anyone outside sees it.
- A no that should have been a yes is not judged again. It holds money back and pays nothing out.
- The gateway's own log and the desk's list of bills are not shown to the notaries.
- After a change of decider, the last records of the old one that never got an answer are shown only
  once the new one has secured them.
- The reference stack starts three notaries, and each service that signs has a key of its own (since
  29 December 2026). All of it runs on one computer, so its notaries are not independent either.
- The keys are files on a disk. Keys in a token exist for the harness ([custody](../custody.md)), not
  for these services.
