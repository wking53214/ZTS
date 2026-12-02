# ZTS scorecard, v1 (end of the 9.5 mission)

Date: 2026-12-01. Branch `claude/zts-advance-9.5`, rebased on main `a277555` (which added
`zts.provenance`, PR #73). Baseline: `docs/BASELINE_v1.md` (main `7235dc6`).

Labels: EXECUTED (run), INSPECTED (read in source), INFERRED (the auditor's judgment),
UNKNOWN (not established). Every score is INFERRED: it is a judgment on EXECUTED and
INSPECTED evidence, not a measurement.

## 1. Measured results (EXECUTED, local, Python 3.13, all extras)

| Check | Baseline | Now |
|---|---|---|
| Tests | 1824 passed | 2014 passed, 0 failed, 0 skipped |
| Coverage (branch) | 94.51% | 94.99% (floor 94%, unchanged) |
| mypy | clean, 34 files | clean, 40 files |
| Ruff | 394 (src 136) | 135 (src 10; the extra one is in `provenance.py` from main) |
| Corpus (49 cases) | none | 26 of 31 held, 18 of 18 passed: 5 false negatives, 0 false positives |

CI results are recorded in the pull request, not here.

## 2. Scorecard

| # | Area | Baseline | Now | What limits it |
|---|---|---|---|---|
| 1 | Architecture | 8.0 | 8.5 | New parts are small and off the release path (tested). |
| 2 | Deterministic filtration | 6.0 | 8.0 | Still lexical and English-first. G6 still drops a subject pronoun ("I agree with X" becomes "agree with X"), by design. |
| 3 | Semantic inspection | 2.0 | 6.0 | Interface only. No inspector exists, and none may live in ZTS under the owner's AI rule. |
| 4 | Evidence quality | 4.0 | 6.5 | Classes and quote checks exist; support links must come from the caller or an inspector. |
| 5 | Sensitive information | 4.5 | 7.0 | Pattern based. No names, addresses, dates of birth or combination risks. |
| 6 | Contextual risk | 3.0 | 7.5 | Disposition rules are sound; their inputs are mostly lexical. |
| 7 | Security engineering | 8.0 | 8.5 | 44 broad excepts reviewed, all fail closed. |
| 8 | Authorization and release | 8.5 | 8.5 | Unchanged and strong; new tests show the new parts cannot release. |
| 9 | CNS integration | 8.5 | 8.5 | Unchanged. |
| 10 | Enforcer integration | 8.0 | 8.0 | Enforcer is a 0.1.0 prototype pinned to a commit. |
| 11 | Audit and evidence integrity | 8.5 | 8.5 | Unchanged. |
| 12 | Adversarial testing | 6.0 | 7.5 | Corpus is small, hand-written by the rule author, not real traffic. |
| 13 | Test coverage | 9.0 | 9.0 | 95% branch coverage. |
| 14 | Documentation | 7.0 | 8.5 | Gate descriptions now match the code. |
| 15 | Maintainability | 6.5 | 7.5 | 125 ruff findings remain in tests. |
| 16 | Deployment readiness | 6.0 | 6.0 | No independent deployment validated. |
| | Overall | about 6.7 | about 7.7 | |

## 3. Why this is not 9.5

The target was 9.5. The honest result is about 7.7. The remaining gap is not code that can
be written inside ZTS today:

1. **A real semantic inspector.** Meaning-level checks (paraphrased injection, harmful
   advice, contradictions in other words) need one. By the owner's rule it must live in
   WATCHER_MCU or another permitted place and plug into `zts.inspection`.
2. **A real-traffic corpus.** False-positive and false-negative rates on sampled,
   independently labelled production text. The current corpus only shows the rules do what
   they say.
3. **Independent deployment validation.** A real issuer, receiver, timestamp authority and
   shared Postgres replay store, observed working. UNKNOWN today.
4. **Enforcer maturity.** A tagged, released Enforcer instead of a pinned prototype commit.

## 4. Known limitations and unresolved risks

- G1 misses paraphrased overrides, instructions with no override verb, and languages other
  than the six covered (EXECUTED: corpus cases inj-14, inj-15, inj-16).
- A quoted override is held by owner decision P16, which also holds legitimate quotations.
- G6 removing a subject pronoun can change who a sentence is about.
- The leakage check misses secrets with no name or known prefix, encoded secrets, and most
  personal data (EXECUTED: leak-10, leak-11).
- A timed-out inspector thread keeps running in the background (Python cannot stop it).
- The escalation queue is in memory for one process.
- `zts.evidence_quality` (quotes checked against source text passed in) and
  `zts.provenance` (quotes checked against files on disk, from PR #73) overlap. They
  are complementary today; merging them is a later decision.

## 5. Compatibility (INSPECTED and EXECUTED)

- No public name was removed or renamed. `ZeroTrustSieve` gained one optional keyword
  argument (`leakage_blocking`) with the old behaviour plus two codes as default.
- Behaviour changes a caller can see: some payloads that were rewritten are now held
  (quoted pronouns, meaning-changing G5 phrases); payloads with an SSN or a valid IBAN are
  now held; some G1 holds became review flags (negated or technical mentions).
- CNS contract and Enforcer pin are unchanged.

## 6. ZTS's role within ≡TACK

ZTS is the provider-neutral inspection and controlled-release component. It filters model
output with deterministic gates, coordinates optional outside inspection, classifies
evidence and risk, routes uncertain output to people, and enforces the guarded release
boundary. It never authorizes: Enforcer decides, CNS supplies identity, the VAL ledger
keeps custody.
