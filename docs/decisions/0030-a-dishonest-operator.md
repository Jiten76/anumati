# 0030: the person who runs Anumati can be caught

Status: proposed, 28 December 2026. Waiting for the owner's sign-off.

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
