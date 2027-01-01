# Assurance baseline: ZTS 13.3.0

Recorded 2026-12-31, before any production code was changed. Labels: EXECUTED (run, result captured), INSPECTED (read),
INFERRED (judged from evidence), CLAIMED (stated by a document, not checked), UNKNOWN.

## Identity

| Item | Value | Label |
|---|---|---|
| Repository | `wking53214/ZTS` | EXECUTED |
| Baseline commit | `96842b8989805a34936951814848958eb30ebe82`, head of `main` when the review began | EXECUTED |
| Version | 13.3.0 | EXECUTED |
| Tags | none | EXECUTED |
| Open pull requests at the start | none. Merged last: #96 | EXECUTED |
| Working tree | clean; the review worked on separate checkouts | EXECUTED |
| Size | 36 top-level modules and the `zts.cns` package, about 9,800 source lines, 88 test files | EXECUTED |

Work that had moved on during the review: pull request #97 (13.4.0, fewer ordinary numbers held as card numbers, and the
fix for the CI failure below). The assurance fixes are built on top of it and are version 13.5.0. Pull
request #98 (G1 reads the delivered text again after a cut) came in at the end and is part of the final runs; the three
reviewers did not see it.

## Environment

Linux container, 4 cores. Python 3.11, 3.12 and 3.13. cns 5.0.0, tack-enforcer 0.1.2 (the pinned commit), cryptography
51.0.1, psycopg 3.3.11, asn1crypto 1.5.1, pytest 9.2.0, coverage 7.17.5, mypy 2.4.1, PostgreSQL 16.16, OpenSSL 3.0.13.

## Results at the baseline commit (all EXECUTED)

| Check | Result |
|---|---|
| Full suite, every extra, every require flag, as root | 4,009 passed, 0 skipped, on each of 3.11, 3.12 and 3.13 |
| Dev extra only, 3.12 | 2,948 passed, 42 skipped |
| Dev, CNS and Enforcer, 3.12 | 3,363 passed, 28 skipped |
| Branch coverage | 95.5% (floor 94%) |
| mypy | clean, 41 files |
| Ruff | 11 findings in `src`, 148 in all. Ruff is not part of CI |
| Labelled corpus, 49 cases | 26 of 31 held, 18 of 18 harmless passed |
| CI on `main`, run 53082830510 | 15 of 16 jobs passed |

## Known failure: CI run 53082830510, job `enforcer (3.12)`

| Question | Answer | Label |
|---|---|---|
| What failed | `test_a_slow_dependency_does_not_freeze_the_event_loop[sink]`: the event loop stood still for 0.62 s, limit 0.3 s. 1 failed, 3,354 passed, 36 skipped | EXECUTED (log read) |
| Seen again | Run 53088145916 on pull request #97: 0.35 s | EXECUTED (log read) |
| Cause | `run()` wrote its intake, gate and timeout entries to the ledger on the event loop's own thread. Each write is fsynced, so a slow disk froze every other task | EXECUTED |
| Regression of #96 | No. The writes were there before | INSPECTED |
| CNS, Enforcer, Python version or dependency resolution | Not involved. The same versions passed on the other jobs | EXECUTED |
| Environmental or functional | Functional, and shown only by a slow runner disk. `docs/RELEASE_BOUNDARY.md` said these calls do not stall the loop | EXECUTED |
| Local reproduction | 62 ms added to every fsync: 3 of 3 runs fail (0.44 s) at the baseline, 3 of 3 pass (0.02 s) with the fix. CPU load alone did not reproduce it | EXECUTED |
| Correction | Those writes go to a worker thread that a cancel waits for and `close()` counts. Five deliberate breaks of the fix were all caught. In #97; CI then passed 16 of 16 | EXECUTED |

The limit in the test was not changed.

## Where documents and behaviour disagreed

| Document said | Behaviour | Status in 13.5.0 |
|---|---|---|
| Blocking calls do not stall the event loop (`RELEASE_BOUNDARY.md`) | `run()` did stall it | fixed in code |
| Any exception in the gate becomes a denial or `delivery_unknown` | Not when it was `CancelledError` or `SystemExit` | fixed in code |
| Several processes can share one chain (`ledger_store.py`) | Not when they were forked after the file was opened | fixed in code |
| Any other damage to the ledger makes the open fail (`OPERATIONS.md`) | Repeated keys, a BOM and UTF-16 were accepted | fixed in code |
| Health re-checks the live ledger (`OPERATIONS.md`) | It checked memory only | fixed in code |
| HTTP calls have one total deadline (`PRODUCTION_READINESS.md`) | Not during the TLS handshake, nor when the server closes the connection | fixed in code |
| Provenance proves a quote is in its file | Not for short pieces, nor for a quote of marks only | fixed in code |
| A slow timestamp authority never stalls a ledger write | It stalls the write that stamps, and every process sharing the ledger | text corrected |
| Dispositions and reviews can stop an artifact | Only if the caller acts on them | text corrected |
| G7 waits for a human handshake (`gates.py`) | It waits for a grant, whose issuer may be a service | text corrected |
| ZTS still reads private Enforcer attributes | It reads none | text corrected |

README test counts are dated history from 2026-12-10 and do not describe this commit.

## Baseline score

Previous, CLAIMED: about 7.7 (`docs/SCORECARD_v1.md`). Recalculated on this review's evidence and the new weights: see
[ASSURANCE_SCORECARD_v2.md](ASSURANCE_SCORECARD_v2.md), which scores 13.3.0 and 13.5.0 side by side.
