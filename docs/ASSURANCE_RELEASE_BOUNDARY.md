# Assurance: the release boundary

Scope: `zts.release`, `zts.tower`, Enforcer 0.1.2, CNS 5.0.0, the replay stores and the ledger as they act on a release.
An auditor who had not written the code ran 143 probes against 13.3.0 with the real tower, Enforcer and CNS (EXECUTED).
The issuer, verifier keys and status source were the repository's test fixtures. Labels are defined in
[ASSURANCE_BASELINE.md](ASSURANCE_BASELINE.md).

## Result

- No forged, altered, replayed, expired, revoked or wrongly bound grant released anything.
- One grant never delivered twice, across 20 threads and across 6 processes.
- One serious defect was found and fixed: an interrupt could make ZTS report "denied, grant unspent" and deliver afterwards.

## States, kept apart

| State | Means |
|---|---|
| AUTHORIZED | Enforcer allowed it. Nothing has been sent |
| RELEASING | The ledger entry before delivery is on disk; the sink is about to be called or is running |
| DELIVERED | The sink returned and, when a confirmer is configured, the receiving side confirmed |
| DELIVERY_UNCONFIRMED | The sink started and its outcome is not known. Never reported as a success; the output is withheld |
| DENIED | Refused before delivery |
| FAILED | Authorized, then stopped before delivery (`failed_before_delivery`) |

A denial reports the grant as `spent`, `unspent` or, since 13.5.0, `unknown` when ZTS cannot tell.

## The 24 scenarios

"Code" says whether ZTS's own code enforces the result. "Depends on" names what a deployment must supply. All EXECUTED.

| # | Scenario | Expected | Observed at 13.3.0 | Code | Regression test | Depends on | Defect |
|---|---|---|---|---|---|---|---|
| 1 | Forged grant | deny | `PROOF_INVALID` | yes | yes | trust root | no |
| 2 | Modified grant | deny | every third byte flipped, all `PROOF_INVALID` | yes | yes | trust root | no |
| 3 | Replayed grant | deny | 1 delivery, the rest refused | yes | yes | durable store | no |
| 4 | Expired grant | deny | `GRANT_EXPIRED`; one that expires during the store call is delivered | partly | yes, except mid-call | gate timeout | limit 13 |
| 5 | Revoked grant | deny | `GRANT_REVOKED` | yes | yes | status source | documented window |
| 6 | Wrong subject | deny | `SCOPE_MISMATCH` | yes | yes | | no |
| 7 | Wrong operation | deny | `SCOPE_MISMATCH` | yes | yes | | no |
| 8 | Wrong scope | deny | `SCOPE_MISMATCH`; the sink is never told the scope | grant side only | yes | one sink per scope | design gap, limit 12 |
| 9 | Wrong policy version | deny | `SCOPE_MISMATCH` | yes | yes | | no |
| 10 | Wrong release ID | deny | `SCOPE_MISMATCH` | yes | yes | | no |
| 11 | Missing identity | deny | `CNS_IDENTITY_UNTRUSTED` | yes | yes | identity issuer | no |
| 12 | Identity changes midway | stop | `CNS_VERIFICATION_FAILED`, not delivered; code inside the process can swap identity and text together | partly | yes | process isolation | limit 6 |
| 13 | Concurrent attempts | one delivery | one; but processes forked after opening the ledger corrupted it | yes | yes, fork added | shared store | fixed |
| 14 | Cancel during authorization | nothing delivered | correct in `run()`; an interrupt in `enforce()` led to a late delivery | yes | added | | fixed, HIGH |
| 15 | Cancel during delivery | finish and record | so; a second cancel returns early | yes | yes | | limit 14 |
| 16 | Timeout during external checks | nothing delivered | 0 of 150 timed races delivered after a denial | yes | yes | | label fixed |
| 17 | Callback fails | unknown, recorded | so for ordinary errors; `CancelledError` and `SystemExit` left no outcome | yes | added | | fixed |
| 18 | Killed during release | chain verifies | so at all nine stages; killed between spending and the next entry, only `ATTEMPT` remains | yes | yes | fsync | limit 15 |
| 19 | Ledger fails before delivery | no release | `LEDGER_UNAVAILABLE`, nothing spent | yes | yes | | no |
| 20 | Ledger fails after authorization | not delivered | `failed_before_delivery` | yes | yes | | reporting fixed |
| 21 | Confirmation fails | unknown | `delivery_unknown`, output withheld | yes | yes | independent confirmer | no |
| 22 | Duplicate attempts | one delivery | `GRANT_REPLAYED`, also from inside the sink | yes | yes | | no |
| 23 | Callback called directly | outside ZTS | delivers, no ledger entry | no | structure only | process isolation | limit 6 |
| 24 | Sealed controls changed | refused | 17 tower attributes refuse; some gate attributes did not | partly | yes | process isolation | gate sealed |

"Limit n" is the numbered item under "Known unresolved risks" in [RELEASE_BOUNDARY.md](RELEASE_BOUNDARY.md).

## Defects fixed in 13.5.0

| Severity | What went wrong | Now | Tests |
|---|---|---|---|
| HIGH | An exception raised in the waiting thread (a job runner's time limit, Ctrl-C, or a gate timeout too large to wait for) ended the wait but not the work, which then delivered. A retry gave two deliveries | The abandoned call may not start delivery. Such timeouts are refused | `test_release_interrupted.py` |
| MEDIUM | A sink, confirmer or provider raising `CancelledError` or `SystemExit` left no outcome in the ledger, metrics or events | Recorded, then passed on | same |
| MEDIUM | Readiness passed, and `production=True` started, with a stand-in for the gate or for Enforcer | Both refuse anything but ZTS's gate around Enforcer's own class | same |
| MEDIUM | A ledger opened before a fork was corrupted by its children | Each process reopens it | `test_store_faults.py` |
| LOW | A failed final write was hidden; a dashboard error hid a finished delivery; gate attributes could be reassigned; the last entry took its scope from the caller's object | Counted; contained; sealed; taken from what was authorized | `test_release_interrupted.py` |

## What this does not show

- Code in the same process is not contained. Isolation of the delivery path is the control, and it is the deployment's.
- Whether any issuer, status service or confirmer is trustworthy. UNKNOWN.
- Several hosts, real power loss, and real Celery or gunicorn: not run. Signals and `fork` stood in for them.
