# ZTS assurance scorecard, v2

Version 13.5.0 against the baseline 13.3.0 (`96842b8`). Labels: see [ASSURANCE_BASELINE.md](ASSURANCE_BASELINE.md). Every
score is a judgment (INFERRED) on evidence that was EXECUTED or INSPECTED. None is a measurement.

**Result: 13.3.0 scores 6.7 on these weights, 13.5.0 scores 7.8. Neither is 9.5, and local work cannot get there.**

The earlier "about 7.7" ([SCORECARD_v1.md](SCORECARD_v1.md)) was too high for 13.3.0: it did not know of the late delivery,
the grant spent twice or the slow inputs found here.

## Scores

"Before" is the claim in v1, where it had the same dimension.

| Dimension | Weight | Before | 13.3.0 | 13.5.0 | Confidence |
|---|---|---|---|---|---|
| Architecture and separation of authority | 10% | 8.5 | 8.5 | 9.0 | high |
| Deterministic filtration | 10% | 8.0 | 6.5 | 7.5 | medium |
| Leakage detection | 10% | 7.0 | 4.5 | 6.0 | medium |
| Semantic inspection and evidence quality | 10% | 6.0 and 6.5 | 5.5 | 6.0 | medium |
| Security engineering | 10% | 8.5 | 6.5 | 7.5 | medium |
| Authorization and release integrity | 15% | 8.5 | 7.5 | 9.0 | high |
| CNS and Enforcer integration | 10% | 8.5 and 8.0 | 8.5 | 9.0 | high |
| Ledger, trust and replay integrity | 10% | 8.5 | 6.0 | 8.0 | medium |
| Adversarial testing | 5% | 7.5 | 7.5 | 8.5 | medium |
| Deployment readiness | 5% | 6.0 | 4.5 | 6.0 | low |
| Documentation and maintainability | 5% | 8.5 and 7.5 | 6.5 | 8.0 | medium |
| **Weighted total** | 100% | about 7.7 | **6.7** | **7.8** | |

## Why each score, and what holds it back

| Dimension | Evidence and improvement | What remains |
|---|---|---|
| Architecture | ZTS cannot authorize: 143 release probes, and readiness now accepts only its own gate around the real Enforcer | Two very large classes (the tower, about 800 lines) |
| Filtration | Rewrites only what it says it does; slow inputs fixed in G5, G6 and the leakage check | Lexical and English first. No limit on input size |
| Leakage | Claimed kinds held: 93.5% to 98.5%. Harmless held: 22.7% to 6.1% ([ASSURANCE_LEAKAGE.md](ASSURANCE_LEAKAGE.md)) | The reviewer still found common forms the corpus lacked. Nobody has measured real traffic |
| Semantic and evidence | Every piece of a quote is checked; an inspector's answer is read once, in time | No inspector exists. Uncited words added to a cited sentence pass `strict`. The tower does not act on dispositions |
| Security engineering | Fails closed under 6,361 injected interrupts; one deadline per HTTP call | This review's own fixes brought a slow input, several leaks and a hang, caught only by the independent passes |
| Authorization | No unauthorized, repeated or swapped release in any attempt. Fixed: "denied" followed by a delivery | The delivery callback is as safe as the process that holds it. A lost confirmation needs a person |
| CNS and Enforcer | Real pinned packages on three Python versions. No private attribute is read | Enforcer is 0.1.x. CNS is pinned by tag |
| Ledger, trust, replay | Fork, torn write, full disk, replaced file and lost stamp faults fixed | No tool compares off-box receipts with the ledger. Without them a rewrite on the host is not evident |
| Adversarial testing | 10,720 made-up cases, real PostgreSQL, TSA, TLS, forks and signals; each fix was undone to see a test fail | All of it is synthetic |
| Deployment | The guide's assembly runs as written against local stand-ins; restart, alerts, rotation and upgrade now covered | No real deployment observed. No lock file. No soak test, failover or public TSA |
| Documentation | Eleven false statements corrected; runbook gaps closed | README is very long |

## The three passes

Three reviewers worked separately on the same frozen code (`b950e66`, an unpublished state of 13.5.0), each told to leave
the others' subjects alone. Their scores are for that code, before the fixes below.

### A. Security

Nothing released that should not have been: 6,361 interrupted releases, 16 threads racing for one grant, 8,332 altered
grants, 30,240 card cases.

| Severity | Finding | Now |
|---|---|---|
| MEDIUM | New: `token:` repeated takes time that grows with its square | fixed |
| MEDIUM | G6 has the same fault ("I/" repeated), already in 13.3.0 | fixed |
| MEDIUM | Markdown labels and several code notations are not held | fixed for 20 forms, the rest listed in the README |
| MEDIUM | An IBAN followed by a currency or "BIC" is missed | fixed |
| MEDIUM | New: a literal secret beside a lookup is released | fixed |
| LOW | New: a quoted secret that starts like a remark is released | fixed |
| LOW | SSN labels with marks are missed | fixed |
| LOW | `grant_state` can say `unspent` for a spent grant, outside production mode | fixed: `spent` or `unknown` |
| LOW | `strict` passes uncited words in a cited sentence | open, stated in [ASSURANCE_SEMANTIC_INSPECTION.md](ASSURANCE_SEMANTIC_INSPECTION.md) |
| LOW | A reader thread drops the anchor file's lock | fixed |

Scores: security engineering 7, authorization 9, leakage 5. Residual risk: a pattern check passes any form it does not know.

### B. Software engineering

Nothing public was removed. Ledger, receipts, serial mark and database tables work in both directions with 13.3.0. Of 83
single changes undone, 76 were caught by the new tests.

| Severity | Finding | Now |
|---|---|---|
| MEDIUM | The `token:` fault, found independently | fixed, and the timing test reads four times as much text |
| MEDIUM | New: each `health()` call blocks every writer while it parses the ledger (1.5 s at 50,000 entries) | fixed: 21 ms |
| LOW | A gate subclass without `on_stop` crashes the release | fixed |
| LOW | New reason codes and a changed field not in the changelog | fixed |
| LOW | Links to documents not written yet | fixed |
| LOW | The handshake deadline had no test that fails without it | fixed |
| LOW | No `py.typed`; the source archive cannot run its tests | fixed |

Scores: architecture 9, filtration 7, integration 9, test quality 9, documentation and maintainability 7. Residual risk: the
leakage patterns are the hardest part to change safely.

### C. Production and operations

Verdict: conditional. Every dependency failure failed closed, but alerts were missing, wrong or cleared themselves.

| Severity | Finding | Now |
|---|---|---|
| HIGH | The example service drops a delivery in progress on SIGTERM | fixed |
| HIGH | With the ledger disk full, the documented alert never fires | fixed |
| HIGH | `health()` grows with the ledger and holds releases up; no rotation steps | holding up fixed, steps written and tested; growth remains |
| HIGH | A database outage over 30 s is reported as a forged identity | fixed with an identity check; without one it still reads `PROOF_INVALID`, which an existing test requires |
| MEDIUM | Processes sharing a ledger raise false anchor alarms | fixed |
| MEDIUM | Health stays degraded after a full disk clears | runbook only |
| MEDIUM | `receipt_export_live` clears itself while receipts are missing | `receipt_export_gap` added |
| MEDIUM | The example service exposes no health | fixed |
| MEDIUM | The crash helper never clears a reconciled release | fixed |
| MEDIUM | The schema advice fails when followed | fixed |
| LOW | No upgrade notes; an empty key file after a full disk; an install from `@main` | fixed |
| LOW | No lock file or hashes | open |

Scores: ledger, trust and replay 8, deployment 5, evidence as an operator meets it 6. Residual risk: everything that needs
real hosts, below.

### Aggregate

Agreement: the release boundary is the strongest part and the leakage check the weakest. Two passes found the same new slow
input. No pass found a way to release without a valid grant.

### The fixes were attacked too

The security reviewer came back twice, each time for the newest fixes.

| Round | Found | Result |
|---|---|---|
| 2 | 11 problems, 7 of them made by the fixes. The worst: an unsigned line in the receipts file lifted the hold on releases | all corrected |
| 3 | The eleven corrected, one only in part; 5 more, none above MEDIUM: password labels, next-line fallbacks, a hang in a signal handler, an early hold, a short secret between underscores | all corrected |

Its last scores: security engineering 8, authorization 9, leakage 6 (7 with the last corrections). Nothing was released
without a valid grant in any round. **Nobody independent has seen the corrections to round 3.** Each round of leakage fixes
brought new mistakes, so expect more there.

## Final verification

All EXECUTED on one machine, on the final code and tests, pull request #98 included, except the mutation, random
comparison and package rows, which ran just before #98 came in. Only this section was written afterwards. The full suite was run
as `python -m pytest` over four groups of test files that together hold all of them, with the flags that turn a missing
CNS, Enforcer, PostgreSQL or OpenSSL into a failure (`ZTS_REQUIRE_...=1`).

| Check | Command or setup | Result |
|---|---|---|
| Full suite, every extra | Python 3.11, 3.12 and 3.13 | 4,589 passed, none skipped or failed, on each |
| CNS 3.0.0 in place of 5.0.0 | 3.12, `ZTS_REQUIRE_CNS_3=1` | 4,588 passed, 1 skipped (it is for CNS 4) |
| Dev extra only | 3.12 | 3,446 passed, 58 skipped for packages left out |
| CNS and Enforcer, no service extras | 3.12 | 3,921 passed, 50 skipped for packages left out |
| Separate operating-system accounts | as root, `ZTS_REQUIRE_ACCOUNTS=1` | 109 passed |
| Branch coverage | 3.13, `--cov=zts` | 95.5%, as at 13.3.0 (floor 94%, unchanged). Lowest important file: `ledger_store.py`, 87.5% |
| Types | `mypy` | clean, 41 files |
| Static analysis | `ruff check src`, then `ruff check .` | 9 findings in `src` (11 at 13.3.0), 160 in all (148) |
| Mutation: each changed block undone alone | four runs, as the fixes were made | 252 of 299 caught at first. Six of the rest got tests; the others looked at are tidying, wording or speed |
| Adversarial corpus | `scripts/leakage_eval.py run` | claimed kinds 98.5%, all sensitive 74.4%, harmless held 6.1%, precision 94.7% |
| Random old against new, 60,000 texts | made-up assignments | 15,065 more held, 312 fewer; the 22 looked at start like code or a remark |
| Package | wheel and source archive built, installed fresh | works; the archive's tests collect, and 115 of them passed when run from it |

Not run: this code in GitHub's CI (it was not pushed when this was written), mutation of unchanged code, and anything that
needs real hosts.

## What stands between this and 9.5

1. **A real deployment.** A real issuer, status service, receiver, public timestamp authority and replicated database, seen
   working and failing. UNKNOWN today. Local tests cannot replace it.
2. **Real traffic.** False and missed holds measured on real answers, labelled by someone who did not write the rules.
3. **A tool that compares off-box receipts with the ledger.** The evidence exists; nothing reads it. (Added in 13.6.0:
   `zts compare-receipts`. The scores here are for 13.5.0 and were not recalculated.)
4. **A semantic inspector**, outside ZTS as the owner's rule requires.
5. **Reproducible installs:** hashes for production dependencies, commits instead of tags for CNS and the CI actions.
6. **Enforcer** leaving 0.1.x.
