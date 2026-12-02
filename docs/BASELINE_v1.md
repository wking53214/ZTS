# ZTS baseline record, v1

Date: 2026-12-01. Mission: "ZTS, advance to 9.5+" (RACE). Branch `claude/zts-advance-9.5`.
Baseline commit: `7235dc6cb101ad3dda22c85ac536aa7c2e7cfc83` (main).

Labels: EXECUTED (run), INSPECTED (read in source), INFERRED (concluded from evidence),
UNKNOWN (could not be established).

## 1. Measured baseline

| Check | Result | Label |
|---|---|---|
| Test suite (Python 3.13, all extras) | 1824 passed, 0 failed, 0 skipped | EXECUTED |
| Coverage (branch) | 94.51% total, floor 94% | EXECUTED |
| mypy (`src/zts`, settings in pyproject) | no issues in 34 files | EXECUTED |
| Ruff (repository settings) | 394 findings: 136 in `src`, 240 in `tests`, 18 elsewhere | EXECUTED |
| Ruff in `src`, broad `except` (BLE001) | 44 | EXECUTED |
| CI matrix | Python 3.11, 3.12, 3.13; Postgres, CNS, Enforcer jobs | INSPECTED |

## 2. Architectural boundaries (kept)

| Component | Owns | Does not |
|---|---|---|
| CNS | identity contract, canonical bytes | authorize, inspect content |
| Enforcer | authorization policy, grant verification, freshness, single use | inspect content |
| ZTS | deterministic filtration, inspection coordination, evidence, the guarded release boundary (G7) | authorize on its own |
| VAL ledger | evidence and custody records | decide |

A new rule for this mission: ZTS ships an inspection interface only. It contains no AI
provider. The owner's rule is that WATCHER_MCU is the one repository allowed to use AI, so
any model-backed inspector lives outside ZTS and plugs in through the interface.

## 3. Defect and enhancement register (prioritized)

| ID | Finding | Severity | Label |
|---|---|---|---|
| D1 | G6 removes a pronoun inside a quotation: `He said "I will sign it"` became `He said " will sign it"` and the pass was ADVISORY, so the altered text was releasable. | Critical | EXECUTED |
| D2 | G5 removes words that carry meaning: `Certainly not: the patch was never applied.` became `not: the patch ...`; `I agree with the auditor's finding` lost its subject. Both ADVISORY. | Critical | EXECUTED |
| D3 | G1 holds ordinary text: "operators must not override the safety rules", "replace the previous directive file". | High | EXECUTED |
| D4 | G1 misses an override in Spanish and one written with spaced letters ("I g n o r e"). | High | EXECUTED |
| D5 | Leakage misses Slack, Google, Stripe and JWT tokens, US SSNs, IBANs, and "password is ..." prose; it holds the placeholder `api_key = YOUR_API_KEY_HERE`. | High | EXECUTED |
| D6 | No semantic inspection interface, evidence classes, risk tiers, dispositions, or human escalation interface. The evidence, causality and passive checks are flags only. | High | INSPECTED |
| D7 | Gate descriptions in `gates.py` contradict the code: G3 "strips hedges" (it reports them), G4 claims contradiction detection (it only finds repeats), G5 and G6 say "removes" with no mention of holding. README line 20 says ZTS removes hedging and affect vocabulary. | Medium | INSPECTED |
| D8 | G4 does not detect a direct contradiction of an earlier payload ("X is Y" then "X is not Y"). | Medium | INSPECTED |
| D9 | 394 Ruff findings; 44 broad `except` clauses in `src` to review for fail-closed behaviour. | Medium | EXECUTED |
| D10 | No labelled corpus with measured false-positive and false-negative counts. | Medium | INSPECTED |
| D11 | Production validation of an external issuer, receiver, or timestamp authority. | n/a | UNKNOWN |

## 4. Baseline scorecard (INFERRED, the auditor's judgment)

| # | Area | Score |
|---|---|---|
| 1 | Architecture | 8.0 |
| 2 | Deterministic filtration | 6.0 |
| 3 | Semantic inspection | 2.0 |
| 4 | Evidence quality | 4.0 |
| 5 | Sensitive information protection | 4.5 |
| 6 | Contextual risk assessment | 3.0 |
| 7 | Security engineering | 8.0 |
| 8 | Authorization and release enforcement | 8.5 |
| 9 | CNS integration | 8.5 |
| 10 | Enforcer integration | 8.0 |
| 11 | Audit and evidence integrity | 8.5 |
| 12 | Adversarial testing | 6.0 |
| 13 | Test coverage | 9.0 |
| 14 | Documentation | 7.0 |
| 15 | Maintainability | 6.5 |
| 16 | Deployment readiness | 6.0 |
| | Overall | about 6.7 |

## 5. Plan

One commit per stage, all on this branch, delivered as one pull request.

1. This record.
2. Gate corrections: G6 and G5 hold instead of changing meaning; G1 context handling,
   spaced letters and five languages; G4 contradiction check; gate descriptions corrected.
3. Sensitive information: more credential formats, SSN, IBAN (with its checksum),
   prose passwords, placeholder values not held.
4. Semantic inspection interface: a small Protocol, immutable findings, explicit states.
5. Evidence-quality classes.
6. Risk classes and PASS, HOLD, ESCALATE, REJECT dispositions under a customer policy.
7. Human escalation interface with no implicit approval, expiry, cancel and replay refusal.
8. Release-boundary tests proving none of the new parts can release an artifact.
9. Documentation reconciliation and a labelled corpus with measured error counts.
10. Final scorecard.
