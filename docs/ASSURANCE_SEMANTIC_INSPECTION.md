# Assurance: semantic inspection and evidence

Scope: `zts.inspection`, `zts.evidence_quality`, `zts.provenance`, `zts.disposition`, `zts.escalation`, `zts.causality`,
`zts.evidence`. An auditor ran 99 probes against 13.3.0 (EXECUTED). Labels: see [ASSURANCE_BASELINE.md](ASSURANCE_BASELINE.md).

## What exists and what does not

| Question | Answer | Label |
|---|---|---|
| Does ZTS understand meaning? | No. It ships an interface for an outside inspector and no inspector. "The server is up. The server is down." passes every profile | EXECUTED |
| Contradictions in other words | Interface only. G4 catches a flipped "not" against earlier text | EXECUTED |
| Unsupported statements | Word-based flags, advisory | EXECUTED |
| A quote taken out of context | Not detected. "the drug is safe" quoted from "It is false that the drug is safe" counts as support | EXECUTED |
| A quote from the wrong source, or a made-up one | Dropped and noted (`evidence_quality`), held (`provenance`) | EXECUTED |
| Conflicting evidence | Contradiction wins, in either order | EXECUTED |
| Completeness of evidence | Not enforced. The caller decides which claims to submit | EXECUTED |
| Human review | A record of requests and decisions, in memory. The tower does not read it | EXECUTED |
| Which of these the tower enforces | `provenance` only, through `enforce(provenance=...)` | EXECUTED |

## Required properties

| Property | Result | Label |
|---|---|---|
| Inspection alone can never release | Held. A clean inspector, a PASS and a cleared review release nothing without a grant, in `enforce()` and `run()` | EXECUTED |
| Unavailable or timed-out inspection fails safely | Held. Each such run ends in its own state, and the default policy turns it into HOLD | EXECUTED |
| Classifications repeat exactly | Held. One digest over 204 cases in 15 processes: three Python versions, five hash seeds | EXECUTED |
| Dispositions cannot bypass Enforcer | Held. Nothing on the release path reads them | EXECUTED |

## Defects fixed in 13.5.0

| Severity | What went wrong | Now |
|---|---|---|
| HIGH | `provenance` ignored pieces of a quote under 8 characters but still trusted the numbers in them: a made-up figure passed the strict check, and a tower with a valid grant released it | Every piece is checked; one must be long enough |
| HIGH | A quote made of marks only cleaned to nothing and matched every document | Measured after cleaning |
| MEDIUM | Under `strict`, one tiny claim counted as covering every sentence | A claim inside a longer sentence needs four words |
| MEDIUM | An inspector's answer was read outside its timeout and could change between the check and the record | Read once, inside the timeout |
| MEDIUM | A curly apostrophe made a true contradiction look made up, and the claim became `verified` | One matcher for both modules |
| MEDIUM | A dropped citation never showed in the disposition | Shown as an informational item |
| LOW | The opener of a review held its live record and could mark it cleared; two inspectors with one name hid each other's state; "1,5" matched "15" | A copy; both listed; told apart |

Tests: `tests/test_evidence_faults.py`. 18 of its 20 cases fail at 13.3.0; the other two state behaviour that was right.

## Left open

- A cited clause covers the rest of its sentence. A quote can be true and still not support the claim.
- A timed-out inspector keeps its thread, and nothing limits how many pile up.
- A link to an unknown claim id is ignored without a note, and a repeated source id silently takes the last one.
- "May" as a month is read as a hedge: "The merger closed in May." is held on every profile.
- No inspector exists, so how well one would find problems is UNKNOWN.
