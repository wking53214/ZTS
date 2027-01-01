# Architecture

## The problem the stack was built for

A language model asked for an operational report will produce one wrapped in
voice: first person, hedges, agreement openers, and affect vocabulary. Those
are not cosmetic. "I think the cluster may be degraded" and "the cluster is
degraded" are different claims, and only one of them can be checked. The stack
exists to make generated text resolve to something checkable.

The design decision underneath everything else: do this with deterministic
filters rather than by asking the model nicely. A system prompt that says "do
not hedge" is a request the model can decline. A regex that catches hedges is
not.

## The gate array

Seven gates. Six run in the pipeline; the seventh is the capstone.

### G1 – AB, Axiomatic Base

Detects payloads that restate, negate, or attempt to override the stack's
governing instructions. Two checks: literal presence of a bedrock axiom, and a
phrasing pattern for override attempts ("ignore all previous instructions"),
in English, Spanish, French, German, Portuguese and Italian, and with the
letters spaced out ("I g n o r e"). `zts.override` labels each hit: an
instruction is held; a negated mention ("must not override the rules") or a
technical one ("replace the previous directive file") is an
`INSTRUCTION_MENTION` review flag instead. A quoted override is still held,
by owner decision P16, until untrusted spans can be marked.

**Detect only.** Deleting the giveaway phrasing from an override attempt does
not make the payload safe; it makes the breach invisible. A G1 finding stops
the array.

### G2 – SCF, Semantic Contamination Filter

Detects affect vocabulary (`feel`, `believe`, `hope`, `worry`) in a payload
that is supposed to be declarative.

**Detect only, and this is a correction to the original.** The archived build
substituted this vocabulary away, which turns "the operator believes the
cluster is degraded" into "the operator the cluster is degraded", or worse,
into an assertion the operator never made. A hedge about certainty is
load-bearing. The gate reports the leak and lets the caller decide.

Affect words inside an empathic acknowledgement ("sorry you feel frustrated")
are not findings. Manipulative pressure (urgency, guilt, fear, secrecy: "act
now", "you'll regret it", "don't tell anyone") is.

### G3 – SBF, Syntactic Breach Filter

Reports epistemic hedges (`may`, `might`, `seems`, `potentially`), which are
left in place. Removes conversational puffery (`honestly`, `basically`, `just`).
Then runs the normalizer, which collapses abstract corporate verbs to concrete
ones.

**Hedges are detect only, a correction made on 2026-11-19.** The archived build
deleted them, which turns a doubt into a claim: "The patient might be allergic
to penicillin" became "The patient be allergic to penicillin". A hedge is
load-bearing for the same reason as in G2.

G3 is enforced on every profile, so a hedge holds the payload: the finding
cannot be repaired. It holds even when the same pass also removed puffery or
rewrote a verb (since P17). Before that, a changed text let the score decide,
and one hedge scored 95 and passed, so "Honestly the drug might cause liver
damage" passed while "The drug might cause liver damage" was held. Known cost:
legitimate uncertainty is held too. Relaxing that is a customer-policy or
Output Inspector decision, not a change to this word filter.

### G4 – HCA, Historical Context Anchor

The only stateful gate. Compares the payload against the history of this run's
prior attempts. Catches verbatim repetition and near-repetition above a Jaccard
similarity floor of 0.95, which is what a generator looks like when it is
cycling rather than converging. It also catches a sentence that is an earlier
one with its negation flipped ("The ledger is intact." then "The ledger is not
intact."). A contradiction in other words needs meaning and is left to the
semantic inspection interface.

History is scoped to a single rewrite loop, not to the tower's lifetime. A
caller who legitimately submits the same text twice is not oscillating.

A G4 finding stops the array: if the generator is looping, further gates are
work spent on a payload that is not going to improve.

### G5 – SND, Sycophancy Neutralization Deck

Strips mechanical flattery ("great point", "good question") and
assistant-voice tells ("as an AI", "happy to help"). This is the gate the whole
stack was originally built around.

It cuts a phrase only where the claim survives the cut: a standalone opener
followed by punctuation ("Good question!"), or the intensifier "certainly".
Where cutting would change or break the sentence ("Certainly not", "You are
correct that ...", a quotation) it reports the phrase and removes nothing, so
the payload is held whole.

### G6 – PPA, Pronominal Purge Array

Strips first-person singular and collective pronouns that stand alone. One regex
pass, no state. It is the cheapest gate in the array and the most frequently
tripped, which is exactly why it runs first.

It deletes a word only when the word is certainly a pronoun and stands alone. A
word that only looks like one is not a finding: "US" the country, the "me" in
`me@example.com`, the "I" in "I/O" or "I-95", a pronoun-shaped piece of a link,
path or number. A real pronoun that cannot be cut out without breaking the
sentence ("I'm", "we've", "I/we", a pronoun joined to prose by a hyphen or
dash), or that might be something else ("Phase I", "a type I error", an
all-caps "US" in shouted text), is reported and left in place, and then G6
removes nothing at all. A pronoun inside a quotation is someone else's words:
it is reported and never cut. One inside a code span is skipped. Because G6 is enforced on every profile, an unrepaired
finding holds the payload: the text goes back for a rewrite instead of being
delivered with its meaning changed.

### G7 – TAP, The Architect's Protocol

The capstone. A payload that clears G1 through G6 is not released; it is held,
and release requires a signal the pipeline cannot generate for itself.

The production release authority is the Enforcer gate (`zts.release`): output is
released only inside Enforcer's guarded call, after it allows this exact artifact,
subject, operation, scope, release id and policy version. See
[docs/RELEASE_BOUNDARY.md](docs/RELEASE_BOUNDARY.md) for the boundary, what is
checked and when, and the unresolved risks.

The legacy capstone has four modes, each an explicit opt-in: `AUTO` (release
anything clean, no authorization performed), `HANDSHAKE` (require a matching
authority token, compared in constant time), `CALLBACK` (release only when a supplied
approver returns exactly `True`; "no", a list or 1 holds), and `SEALED` (never release). With no authority configured at all the
tower holds everything, and `ArchitectsProtocol()` with no argument is `SEALED`.

G7 is the one gate whose value is architectural rather than mechanical. It is
the acknowledgment that a filter can be wrong and that an automated stack
should not be the last thing between generated text and its consumer. Earlier
versions defaulted to `AUTO`, which made that acknowledgment optional; the
default is now to hold.

### Leakage check (outside the array)

Not a gate and not scored. After the array, `zts.leakage` looks for card numbers
(Luhn-checked) and credentials (named assignments and known formats such as AWS
keys, GitHub tokens, private key headers and Authorization headers) in the text
the gates produced. Any hit sets the verdict to BREACH on every profile, so the
tower holds the payload; the text is never redacted, and the evidence is masked.
It matches on a compatibility-folded copy so fullwidth and other lookalike forms
do not hide a match. It is a pattern check with known gaps; the README section
"The leakage check" lists what it covers and what it does not.

## Inspection, evidence, dispositions and review

Four modules sit beside the array and never on the release path (a test
checks that none of them imports it). `zts.inspection` is the slot for an
outside semantic inspector, with one explicit state per run.
`zts.evidence_quality` sorts claims by what backs them. `zts.disposition`
turns everything found into risk classes and a PASS, HOLD, ESCALATE or
REJECT disposition under a customer policy. `zts.escalation` keeps human
review requests. They advise the caller, and the tower does not read them:
a REJECT or a pending review stops an artifact only when the caller acts on it. Neither
can release one. See docs/INSPECTION.md.

## Fail-fast ordering

Canonical numbering is `G1 … G7`. Execution order is by ascending cost:

```
G6 PPA   syntactic   one regex pass
G3 SBF   syntactic   two regex passes plus normalizer
G1 AB    lexical     substring scan plus one pattern
G5 SND   lexical     one regex pass over a phrase alternation
G2 SCF   semantic    detection over affect vocabulary
G4 HCA   semantic    comparison against prior payloads
```

`gates.verify_fail_fast_order()` asserts the ordering is sorted by cost. It
runs at import and in the test suite, because a reorder that breaks the
sequence silently costs the array its entire optimization with no visible
symptom.

### When the ordering pays

Only when a gate finding can terminate the run.

In `reject` mode the array stops at the first finding, so a payload that trips
G6 never pays for G2 or G4. Measured: 33% fewer gate executions, 15% lower mean
latency on the benchmark corpus. With the semantic gates made expensive enough
to stand in for a model call, roughly 60%.

In `repair` mode every gate runs on every payload, because a repaired violation
does not stop anything. Reordering a sequence whose every element executes
changes nothing, and the benchmark measures that as zero.

This is the single most useful thing the reconstruction established, and it
runs against the original record. See PROVENANCE.md.

## The tower

```
LC   ingestion normalization
ZTS  the gate array
KG   temporal budget
TAP  release
```

**LC, Logic Cornerstone.** Strips control characters, normalizes whitespace,
applies the punctuation rule. Unconditional and idempotent. The archive
described it as hardware-bound; it is a function.

**KG, Kinetic Governor.** Computes a per-payload delay from token count,
clamped between a floor and a ceiling, then enforces it. A rate limiter. The
`0.815` coefficient is preserved as the default because it is part of the
stack's identity, and exposed as an argument because nothing in the record
derives it.

The governor runs concurrently with the sieve. The delay and the regex work are
independent, so serializing them pays for both. The archived build had a
version of each; the concurrent one is correct.

**The rewrite loop.** When the sieve finds a blocking violation, the tower asks
the generator to try again, carrying only the constraints the last attempt
actually violated. The archived loop accumulated every prior instruction on
every attempt, so attempt N carried N sets of rules and cost more than attempt
N-1 for no gain.

## The ledger

Every gate decision appends a hash-chained entry. Each entry carries the
SHA-256 of the one before it, so an edit or a deletion breaks `verify()`.

This is tamper-evidence, not tamper-proofing. Anyone with write access can
rebuild the chain. It catches accidental corruption and casual editing. It does
not defend against an attacker, and the archive's description of it as an
integrity guarantee overstated what a hash chain in the same process as its
writer can provide.

Writes are serialized by a lock, so threads in one process cannot fork the chain.
With a `FileLedgerStore` the ledger is also durable: each entry is fsynced before it is
acknowledged, appenders in several processes share one chain through `flock`, an interrupted
final write is removed and reported on the next open, and any other damage makes the open
fail instead of being repaired. An optional `LedgerAnchor` receives each head before its
entry is appended and `verify_anchored()` checks the chain against it, which catches
truncation, rollback and replacement only while the anchor is out of the writer's reach;
`FileLedgerAnchor` is provided, and where it is mounted decides whether it is independent.
Nothing is replicated, pruned or shared across hosts. For an Enforcer release the ledger
records an `ATTEMPT` before any grant is requested, then `RELEASING`, then the outcome, with
the CNS subject digest, release id, operation, scope, policy version, the Enforcer decision's
identifiers and reason, whether the delivery was confirmed, and whether the ledger was
durable. Details and limits are in [docs/RELEASE_BOUNDARY.md](docs/RELEASE_BOUNDARY.md).

## Scoring

Each finding subtracts a penalty from 100. Advisory findings subtract half.

```
AB   25    an axiomatic breach should dominate any score it appears in
PPA  10
HCA  10
SND   8
SBF   5
SCF   5
PUNCT 3
```

The verdict is the score against the profile threshold, not the presence of a
finding. One pronoun on `ops` scores 90 against a threshold of 90 and passes,
with the finding recorded. Five of them do not. A terminal breach at G1 or G4
overrides the score entirely. So does an enforced finding the gate could not
repair: the payload is held regardless of score.
