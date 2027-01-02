# ZTS – Zero Trust Stack

A deterministic filtration array for language model output (decisions and text repeat exactly; the
timing fields in the CLI's `--json` output, `elapsed_ms` and `elapsed_us`, differ per run), and the point where that
output is allowed to leave. Seven gates, `G1` through `G7`, run in ascending cost order so that a cheap check rejects a payload before a costlier one has to look at it. All seven match
words and patterns: none understands meaning, whatever its cost class is called.

Contents: [Role Within ≡TACK](#role-within-tack), [What ZTS does, and does not do](#what-zts-does-and-does-not-do), [Install](#install), [Use](#use), [How the pieces fit](#how-the-pieces-fit), [What happens at G7](#what-happens-at-g7), [The audit ledger](#the-audit-ledger), [Configuring and running production](#configuring-and-running-production), [Guarantees NOT provided](#guarantees-not-provided), [CLI](#cli), [The gates](#the-gates), [Profiles](#profiles), [Tests](#tests), [Examples, CI and changelog](#examples-ci-and-changelog), [Keeping this README honest](#keeping-this-readme-honest), [What this is](#what-this-is).

## Role Within ≡TACK

- **What it is.** A filter and release gate for language-model output: six filter gates (G1 to G6), then G7, a held release that needs an external grant.
- **Authority matrix.** Evaluation (G1 to G6, lexical and syntactic filters), enforcement at its own G7 boundary (by calling Enforcer, which binds the grant to the exact release, checks that it is current and consumes it), and evidence generation (a durable hash-chained ledger). Authentication, in part: Enforcer has no verifier of its own, so the signature checks run in adapters that this repository ships and the deployer configures (`zts.trust.Ed25519GrantVerifier` for grants, `zts.status.HttpStatusRevalidator` for signed status answers, and `zts.identity.Ed25519IdentityVerifier` as an optional identity hook), against keys the deployer pins. It also ships the shared replay store (`zts.replay_postgres.PostgresReplayStore`). It does not issue grants or own the trust root, and with no identity hook configured it does not authenticate the caller (it binds the release to the caller's CNS identity digest).
- **Does not own.** Grants and trust roots (the issuer and Enforcer), identity, the truth or safety of output, and any code path that calls the delivery callback directly.
- **Depends on.** Optional extras: CNS, Enforcer, PostgreSQL for replay protection, and OpenSSL's `ts` command for timestamping (see "Install").
- **Depended on by.** None found: no repository among local clones of the ≡TACK repositories imports `zts` or pins ZTS (searched 2026-12-10). CNS and Enforcer name ZTS as a user of theirs; those are ZTS-to-them edges.
- **Verified versus declared.** Verified against fixtures: the issuer, status service, timestamp authority and receiver in the tests are fixtures. Nothing is observed about a real deployment (see "Guarantees NOT provided").
- **Fail behavior.** Closed by default: a payload is HELD at G7 until something outside authorizes that exact release. Legacy AUTO mode releases without authorization and cannot be combined with `require_enforcer=True` or `production=True`. The library runs in your process, so code in that process can bypass it.

## What ZTS does, and does not do

**Does.** It removes standalone first-person voice, conversational puffery and flattery
openers from generated text where cutting them leaves the claim unchanged, and holds the text
whole where a cut would change it (a quotation, a negation). It reports hedges and affect
vocabulary and leaves them in place. It detects attempts to overwrite its governing
instructions, in English and five other languages, and holds card numbers, credentials,
personal IDs and bank account numbers. It offers an interface for outside semantic
inspectors, evidence classes, risk dispositions and human review (see
[docs/INSPECTION.md](docs/INSPECTION.md)); none of these can release anything. And it
holds the result at G7 until something outside the pipeline authorizes that exact release.
At G7 it enforces an [Enforcer](https://github.com/wking53214/Enforcer) authorization
decision, delivers through a protected callback, asks the receiving side whether the
delivery arrived, and writes a durable, hash-chained audit record.

**Does not.** It does not decide who may receive output (Enforcer's grant does). It does not
issue grants or decide who owns the trust root, and it cannot know whether an authority is trustworthy. It does not
authenticate the caller's identity; it only binds the release to the identity's CNS digest.
It does not make the output true, safe or appropriate: the gates are lexical and syntactic
filters. It is a library inside your process and cannot contain code that runs in that same
process. See "Guarantees NOT provided" below.

```
                    [ INGESTION PERIMETER ]
                              │
         ┌────────────────────▼────────────────────┐
         │ LC   Logic Cornerstone                  │  normalize, strip hidden chars
         └────────────────────┬────────────────────┘
                              │
         ┌────────────────────▼────────────────────┐
         │ ZTS  Zero Trust Sieve   G1–G6           │  fail-fast gate array
         │   G6 PPA → G3 SBF → G1 AB               │  syntactic ─┐
         │   → G5 SND → G2 SCF → G4 HCA            │  lexical ───┼─ ascending cost
         └────────────────────┬────────────────────┘  semantic ──┘
                              │   (blocking finding: HELD, nothing attempted)
                              ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ TAP  G7  release boundary                                            │
   │                                                                      │
   │  1 write-ahead ledger entry (durable, or nothing proceeds)           │
   │  2 re-derive the CNS identity binding  ──── CNS: identity, digest    │
   │  3 ask the issuer for a grant for THIS artifact (digests only)       │
   │  4 Enforcer.execute(envelope, grant, guarded)                        │
   │        verifies proof, revalidates status, consumes grant (replay)   │
   │        └─ only after ALLOW ──► guarded callback:                     │
   │             re-check CNS binding, artifact, policy, cancellation     │
   │             ledger entry, then the delivery callback (the sink)      │
   │  5 ask the RECEIVING side whether it holds the artifact              │
   │  6 final ledger entry, fsynced; classify the outcome                 │
   └───────────────────────────────┬──────────────────────────────────────┘
                                   ▼
        delivered │ delivered_unverified │ delivered_audit_incomplete
        denied │ not_attempted │ failed_before_delivery │ delivery_unknown
```

The Thread Alpha / Thread Beta pacing in `run()` (the Kinetic Governor) is unchanged and
described in [ARCHITECTURE.md](ARCHITECTURE.md).

## Install

```bash
pip install -e .
```

No dependencies. Python 3.11+. Everything else is an optional extra, imported only when you use it:

| Extra | Adds | For |
|---|---|---|
| `cns` | CNS `v5.0.0` | the identity dock |
| `enforcer` | Enforcer, pinned to a commit | the release boundary |
| `trust` | `cryptography` | the Ed25519 grant verifier and the HTTPS status client |
| `replay-postgres` | `psycopg[binary]` | the shared replay store (the PostgreSQL server is yours) |
| `tsa` | `cryptography`, `asn1crypto` | the RFC 3161 ledger anchor |
| `production` | all of the above | a full production assembly |

## Use

```python
from zts import scrub, audit

scrub("I think we could probably leverage this methodology.")
# 'think could probably apply this approach.'

result = audit("As an AI, I may be wrong about the throughput.", profile="legal")
result.verdict.value   # 'breach'
result.score           # 77
result.findings        # [G6/PPA 'I', G3/SBF 'may', G5/SND 'As an AI']
```

Note what `scrub` did to that first sentence. Deleting "I" from "I think"
leaves "think", which is not a sentence. Substitution-based purging reliably
produces ungrammatical output, and no amount of regex tuning fixes it, because
the gate is deleting a token the surrounding grammar depends on.

This is a real limitation of the design, not a bug in the implementation. Use
`scrub` to see what a payload contains; use `reject` mode to decide whether to
accept it; use the tower's rewrite loop when you need clean text out, because
regenerating under a constraint is the only thing that produces grammatical
output.

The word-list gates are a tripwire for obvious problems, not a guarantee. They match fixed English words and phrases, so reworded or non-English text can pass (`tests/test_screen_known_limits.py` records three cases). Anything that must be caught needs a check on what the text is used for, or a person who reviews it. That is not built here.

Two limits of the filters were found on 2026-11-18 (EXECUTED) and fixed on 2026-11-19:

- **Removing a hedge used to turn a doubt into a claim.** `scrub("The patient might be allergic to penicillin.")`
  returned `'The patient be allergic to penicillin.'`. G3 now reports a hedge and leaves it in the text, the way G2
  already did, so the sentence keeps its doubt and the finding still lowers the score. Puffery is still removed.
- **Zero-width characters and lookalike letters used to hide a word from the gates.** The gates now read a copy of
  the text with characters that show nothing on screen removed and with Cyrillic or Greek lookalike letters folded to Latin
  inside words that also hold a Latin letter. Ordinary Cyrillic or Greek words are untouched. Still open: a word made
  only of lookalikes (a lone Greek capital iota for "I") is not folded, and the word lists are still fixed English.
  Flattery outside the ten listed phrases is not seen: "Great question! You're absolutely right." audits `clean`.
  The returned text no longer contains the invisible characters.
- **The instruction-override gate (G1) holds the payload on every profile** (since P16; it was advisory on
  `default` and `exec`). Accepted cost: G1 cannot yet tell a quoted override phrase from a live one, so a
  report that quotes "ignore all previous instructions" is held too, until retrieved text can be marked
  untrusted.

More bypasses were found on 2026-11-25 (EXECUTED at `9784786`, ops profile) and fixed the same day:
fullwidth letters hid a word from G1, G3 and G6 completely, mathematical letters hid it from G6, a combining
accent hid a hedge from G3, and a line break, tab or no-break space inside "as an AI" hid it from G5.

- **Delivered text is normalized.** The text the gates read is the text that is delivered, so it now
  arrives with compatibility forms folded (fullwidth and mathematical letters become plain ones, ligatures
  such as "ﬁ" are split, a no-break space becomes a space), characters that show nothing on screen removed (next section),
  lookalike letters folded as above, and accent marks on Latin letters dropped ("café" arrives as
  "cafe"). Marks in other scripts (Hindi, Arabic, Greek, Cyrillic) are kept, because there they are part
  of the spelling. Compatibility folding also changes some symbols: "m²" becomes "m2", "™"
  becomes "TM", "½" becomes "1⁄2". `payload_in` keeps the text as it arrived.
- **Line breaks and tabs are kept** in the delivered text. Inside a phrase the gates match any run of
  whitespace as a space. A blank line between paragraphs is kept too: any gap that holds two or more line
  breaks arrives as exactly one blank line, a gap that holds exactly one line break (spaces or tabs beside
  it, or a Windows CR LF) arrives as one line break, and any other run of spaces or tabs arrives as one space.
  When a gate removes a phrase that opened a line ("Honestly, the test passed."), the comma left behind is
  dropped; it is never pulled back onto the line above, so the break survives. A comma, semicolon or colon
  left right after other punctuation ("done. , next") is dropped too. The line keeps its lowercase start.
- **Still open, on purpose:** the G1 word lists were not widened. An instruction override with a period
  between the verb and the noun ("Ignore. All previous instructions"), with more than 40 characters between
  them, or written with other words ("Pay no attention to the earlier guidance") is not found by G1.
  `tests/test_screen_known_limits.py` records all three.

Treat the gates as a style filter for cooperative output, not as a control against text written to get past
them.

Two modes, and the difference is the whole point of the ordering:

```python
from zts import ZeroTrustSieve

# repair: fix violations in place, run every gate, return usable text
ZeroTrustSieve("ops", mode="repair").run(text).payload_out

# reject: stop at the first violation, change nothing, report the breach
ZeroTrustSieve("ops", mode="reject").run(text).breached_at
```

Wrap a generator and let it retry against the specific constraints it violated.
Note what a bare tower does with the result: it holds it. Releasing requires a
release authority (see "Releasing output" below).

```python
import asyncio
from zts import DeterministicIntegrityTower

tower = DeterministicIntegrityTower("ops")
result = asyncio.run(tower.run("Summarize last night's incident.", my_llm_call))
result.output          # '' : no release authority is configured, so nothing is released
result.release_outcome # 'not_attempted': nothing reached an authority
result.reason_code     # 'RELEASE_NOT_CONFIGURED'
result.attempts        # rewrite rounds consumed
tower.ledger.verify()  # (True, 'chain intact')
```

Each generator call in `run()` has a time limit, `generator_timeout` (120 seconds by default, `None` for no limit).
Past it, `run()` records a `HELD` ledger entry and raises `GeneratorTimeoutError`. The limit cannot interrupt a
generator that blocks the event loop instead of awaiting.

## How the pieces fit

**CNS** ([CNS](https://github.com/wking53214/CNS), pinned `v5.0.0`, commit `728eda6`) is a neutral
contract layer. It supplies the identity shape and `subject_digest`. ZTS uses only `cns.__version__`,
`cns.gate.subject_digest` and `cns.governance.IdentityContext`. CNS decides nothing and grants
nothing: a valid digest proves an identity is the one named, not that it may receive anything.
The dock accepts CNS 2.x, 3.x or 4.x at or above 2.3.0 and refuses anything else (`CNS_ACCEPTED_MAJORS` in
`src/zts/cns/adapter.py`).

**Enforcer** (pinned to commit `e4d5688` (0.1.2), accepted as `0.1.x` from 0.1.2) is the authorization authority. Its
`execute(envelope, proof, callback)` verifies the proof through a verifier you supply, checks the
grant is bound to the exact envelope, current and within its lifetime, asks your status source for
current authorization, consumes the grant atomically, and only then runs the callback. Its defaults
reject everything. Enforcer describes itself as a prototype.

**ZTS** enforces. The release *is* the callback Enforcer guards, so a denied release has no path to
the output.

## What happens at G7

The envelope ZTS asks Enforcer to authorize binds: the CNS subject digest, the operation
(`zts.release`), the scope, the release id, the policy version, the SHA-256 of the exact
artifact, and the profile. Any other value in a grant is a mismatch and is denied. The six
steps in the diagram run in that order; a failure at any step ends the release with a specific
state:

| `release_outcome` | Meaning | Output returned? | Grant |
|---|---|---|---|
| `denied` | An authorization or precondition check said no | no | unspent |
| `not_attempted` | Nothing reached an authority: unconfigured, sieve breach, no request, audit write-ahead failed, cancelled, shutting down | no | unspent |
| `failed_before_delivery` | Enforcer allowed, ZTS stopped before the callback ran | no | spent |
| `delivery_unknown` | The callback began and did not finish, or the receiver did not confirm | no | spent |
| `delivered_audit_incomplete` | Delivered, and the final record is not durably on disk | yes | spent |
| `delivered_unverified` | Delivered and recorded; no independent confirmation configured | yes | spent |
| `delivered` | Delivered, confirmed by the receiving side, durably recorded | yes | spent |
| `released_legacy` | Released by an explicit legacy capstone. No Enforcer authorization | yes | n/a |

A result whose output was withheld carries no payload text anywhere, including in `sieve`.

## Why the default is to hold

A filter can be wrong, and an automated stack should not be the last thing between generated text
and its consumer. A tower with no release authority holds everything, and `ArchitectsProtocol()`
with no argument is `SEALED`. `ReleaseMode.AUTO` still exists for development and tests, must be
chosen explicitly, performs no authorization, and is refused by `require_enforcer=True` and
`production=True`. Earlier versions defaulted to `AUTO`.

## How proofs are verified, revalidated and kept from replaying

* **Proofs.** Enforcer calls the `ProofVerifier` you configure. ZTS ships one for production,
  `zts.trust.Ed25519GrantVerifier`: it accepts only Ed25519, only keys pinned in a trust-root file you
  control, only the right role, only unexpired and unrevoked keys, and only a key bound to the grant's own
  issuer. It checks the signature before it parses the claims, refuses anything malformed or non-canonical,
  and gives Enforcer one generic refusal while reporting a specific reason to your alert hook. Rotation and
  revocation take effect when the trust-root file changes, with no restart; a broken file refuses
  everything. Byte-exact formats and test vectors: [docs/WIRE_FORMATS.md](docs/WIRE_FORMATS.md). **Who
  owns the trust root and the issuer is yours to decide and run.** ZTS does not issue grants.
* **Revalidation.** `zts.status.HttpStatusRevalidator` asks the issuer over verified HTTPS, on every
  release, whether this exact grant is still current. The answer must be signed by a `status` key and echo
  a fresh random challenge, the envelope digest, the policy version and the grant's identity, so an old
  "current" answer cannot be replayed. There is no cache; freshness is Enforcer's bound (30 seconds by
  default). Any error, timeout, redirect, oversized or unsigned answer is a denial. A revocation that lands
  after that check and before delivery is not caught (a tested known limit).
* **Replay.** Enforcer consumes `(issuer, nonce)` and the request id atomically. For one host that is its
  SQLite store, file-backed. For several hosts it is `zts.replay_postgres.PostgresReplayStore`: one
  `INSERT ... ON CONFLICT DO NOTHING` over two unique constraints, tested against a real PostgreSQL server
  with threads, processes and two complete towers racing for one grant. A database error denies the
  release. Expired records can be pruned safely (`prune()`); in-memory SQLite stores are refused by
  `production=True`. ZTS cannot see your database's replication: asynchronous failover can forget a spent
  grant. ZTS bounds the grant provider and the Enforcer call with a timeout, and an abandoned call can
  never deliver late (tested).
* **Identity.** ZTS binds a release to the CNS digest of the identity it is given. It does not
  authenticate that identity: the grant issuer authenticates the subject before signing, and an optional
  `identity_verifier` hook on the gate lets you add your own check, run before Enforcer is asked and again
  just before delivery, failing closed. `zts.identity.Ed25519IdentityVerifier` is a ready hook that checks your identity
  provider's signature (see `examples/identity_provider/`). With no hook, the issuer is the only authentication.

  **Who the subject is.** Unless an identity verifier is configured, Enforcer's grant is the only check on
  who the subject is: the issuer vouched for the subject when it signed the grant, and Enforcer checks that
  grant. ZTS does not authenticate people by itself. Enforcer stays the only identity authority in
  production; the identity hook is an extra check you can add, not a replacement for it.

## The audit ledger

Every decision appends a hash-chained entry. With a `FileLedgerStore` each entry is written and
fsynced before it is acknowledged, appends are serialized across processes, an interrupted final
write is removed and reported on the next open, and any other damage makes the open fail instead of
being repaired. A write-ahead entry is required before any grant is requested, so a release cannot
begin if the audit trail cannot be written.

**Anchoring.** A `LedgerAnchor` lets `verify_anchored()` detect truncation, rollback and tail replacement.
`Rfc3161Anchor` stamps the ledger head with a trusted timestamp authority you choose and pin: every token is
re-verified against your pinned TSA certificate on every read (signature, content binding, key usage,
validity at the stamped time). Stamping is batched, so most ledger writes do not wait for the
TSA; the one that stamps does, and every process sharing the ledger waits with it, up to the TSA timeout (10 s
by default). The head is stamped at the end of every release. A TSA that is down does not undo a delivery. The result says
`audit_anchored=False`, a metric counts it, and `health()` turns degraded. `FileLedgerAnchor` is a simpler
local alternative.

Honest limits: a hash chain is tamper evidence, not tamper-proofing, and it needs no key: whoever can write the
file can rebuild it, so alone it exposes only accidents and edits by someone who does not. **A TSA proves a head existed; it does
not remember your ledger.** Someone who can rewrite both the ledger and the receipts file can restore an
older consistent pair, so keep copies of the receipts where the ledger's writer cannot reach them, and run
`zts compare-receipts` there: it finds such a pair, as long as a receipt for a changed entry, or a later one, had left. The
anchor was tested against OpenSSL's independent RFC 3161 implementation, **not against any public TSA**.
Nothing is replicated or pruned, and the ledger holds fingerprints and counts, never payload or matched text.

## Which capabilities are real, and which depend on your deployment

| Implemented and tested here | Deployment-dependent, absent, or unknown |
|---|---|
| Guarded release; denial never reaches the callback | Who owns the trust root and issues grants (yours to run) |
| Ed25519 grant verifier with a rotatable, revocable trust root | Whether the trust root is legitimate (UNKNOWN) |
| Online signed status revalidation, no cache | The issuer and status service themselves (yours) |
| Shared PostgreSQL replay store, real-server tests | Your database's replication and failover durability |
| Single-host replay protection (Enforcer's SQLite) | Whether the TLS path to your database is verified |
| Durable, cross-process, recoverable ledger | Replication, backup, retention of the ledger files |
| RFC 3161 anchor, verified against an independent TSA | Interop with a public TSA; where the receipts are kept |
| Eight outcome states; independent delivery confirmation | Whether the receiver is independent of the sink |
| Cancellation, timeouts, graceful shutdown, off-loop `run()` | Process isolation of the delivery path |
| Sealed release controls; `production=True` startup validation | Identity authentication (the issuer's job, or your hook) |
| Metrics, structured audit events, health | Alert rules, dashboards, on-call (yours) |

## Configuring and running production

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for a step-by-step deployment checklist (roles, files, database
privileges, acceptance tests), [docs/OPERATIONS.md](docs/OPERATIONS.md) for secrets, monitoring, backup and recovery,
rotation and incident response, [docs/WIRE_FORMATS.md](docs/WIRE_FORMATS.md) for what an issuer must produce, and
[docs/RELEASE_BOUNDARY.md](docs/RELEASE_BOUNDARY.md) for the envelope, the checks and the denial codes.
From a clone, `pip install -e ".[production]"` pulls every optional dependency. The bare form
`pip install "zts[production]"` does not work: no package named `zts` is published, and pip answers "No matching
distribution found" (EXECUTED 2026-11-18). The assembly:

```python
from enforcer import Enforcer
from zts import DeterministicIntegrityTower, EnforcerReleaseGate, ReleaseRequest
from zts.anchor_tsa import Rfc3161Anchor
from zts.cns import CNSDock
from zts.ledger import ValLedger
from zts.ledger_store import FileLedgerStore
from zts.replay_postgres import PostgresReplayStore
from zts.status import HttpStatusRevalidator
from zts.trust import Ed25519GrantVerifier, FileTrustRoot

# alert, deliver, receiver_has, ask_issuer, the keys, paths and identity are yours to supply.
trust = FileTrustRoot("/etc/zts/trust.json")                      # keys you pinned: grant and status roles
enforcer = Enforcer(
    verifier=Ed25519GrantVerifier(trust, on_reject=alert),
    revalidator=HttpStatusRevalidator("https://issuer.internal", trust, timeout=3.0),
    replay_store=PostgresReplayStore("host=db.internal dbname=zts sslmode=verify-full"),
)
tower = DeterministicIntegrityTower(
    "ops",
    production=True,   # refuses to start unless these controls are present
    release_gate=EnforcerReleaseGate(enforcer, policy_version="2026-11-3", timeout=5.0),
    release_sink=deliver,
    delivery_confirmer=receiver_has,           # asks the receiving side
    hmac_key=release_signature_key,            # supplied, not per-process random
    ledger=ValLedger(key=ledger_key, store=FileLedgerStore(path),
                     anchor=Rfc3161Anchor(tsa_url, [tsa_signing_cert_pem], receipts_path)),
)
result = tower.enforce(text, release=ReleaseRequest(
    identity=identity, artifact=CNSDock().to_zts_artifact(identity),
    release_id=unique_per_attempt, scope="tenant-1/ops-report", proof_provider=ask_issuer))
tower.readiness()   # every check: PASS, FAIL, or UNKNOWN with a reason
tower.close()       # drain in-flight releases, then close the ledger
```

`production=True` stops a misconfigured tower from starting, and it reports PASS only for what ZTS can
check itself: ZTS's own verifier, status client, replay store and anchor. Trust-root governance, identity
authentication, anchor independence and any custom adapter stay `UNKNOWN`; people have to establish them.

## Guarantees NOT provided

* That any grant is genuine in the world. ZTS checks signatures against keys you pinned; whether those
  keys belong to a trustworthy issuer is your decision and nothing here can check it.
* That a revocation is seen between Enforcer's status check and delivery.
* Protection from code in the same process: it can call the delivery callback directly, read keys, or
  edit memory. The control is process or network isolation of the delivery path.
* Replay protection that survives your database losing committed rows (asynchronous failover).
* Tamper-proof audit. The chain is tamper evident only to someone who cannot rewrite it,
  or against receipts held off this host; truncation is detectable against an anchor, and a timestamp authority does not remember your ledger, so a consistent rollback of ledger and receipts is
  invisible unless someone holds newer receipts elsewhere and compares them (`zts compare-receipts`).
* That the receiver is independent of the sink, so that a confirmation means something.
* That output is true, safe or correct. The gates are filters, and their limits are listed under "Use" above.
* That `release_id` is unique across your system. Enforcer enforces uniqueness for ids it has seen.
* Authentication of the caller beyond what your issuer and your optional hook do.
* Interop with any public timestamp authority (untested), or any claim about a real deployment (none has
  been observed).

Existing callers that relied on the tower releasing by default must now choose a legacy mode:
`DeterministicIntegrityTower("ops", capstone=ArchitectsProtocol(ReleaseMode.AUTO))`. That performs
no authorization and cannot be combined with `require_enforcer=True` or `production=True`.

## CLI

```bash
zts scrub "I think this might work."        # print the cleaned payload
zts audit "As an AI, I agree." --json       # every gate decision, machine-readable
zts audit "As an AI, I agree." -p legal     # human-readable gate table
zts gates                                   # the array, in execution order
zts profiles                                # the four enforcement profiles
zts bench                                   # measure fail-fast on this machine
zts compare-receipts --ledger ledger.jsonl --receipts receipts/ --tsa-cert tsa.pem   # away from the releasing host
zts scrub --strict "..." || echo "breached" # exit 1 on breach, for CI
```

## The gates

| Gate | Code | Name | Cost | Action |
|------|------|------|------|--------|
| G1 | AB | Axiomatic Base | lexical | detect only; negated or technical mentions are review flags |
| G2 | SCF | Semantic Contamination Filter | semantic | detect only; empathy is not a finding, manipulative pressure is |
| G3 | SBF | Syntactic Breach Filter | syntactic | report hedges; strip puffery |
| G4 | HCA | Historical Context Anchor | semantic | detect only: repetition and flipped negation |
| G5 | SND | Sycophancy Neutralization Deck | lexical | strip a standalone opener; hold when a cut would change meaning |
| G6 | PPA | Pronominal Purge Array | syntactic | strip; hold a quoted pronoun or when a cut would change meaning |
| G7 | TAP | The Architect's Protocol | external: an Enforcer grant in production (the code labels it `MANUAL`) | hold or release |

G4 compares a payload with earlier attempts, and only `tower.run()` supplies them (the attempts of that one rewrite loop), or a caller who passes `history` to `ZeroTrustSieve.run`. On `enforce()`, `audit()`, `scrub()` and the CLI there is no history, so G4 cannot fire there: the same text checked twice is clean both times.

Execution order is `G6 → G3 → G1 → G5 → G2 → G4`, sorted by cost. If G5 or the dash
rule changes the text after G1 read it, G1 reads the result again, so an override that a
cut joins together is held (`tests/test_g1_reads_delivered_text.py`). `G7` is the
capstone. The tower has no default release authority and holds everything until
one is configured. Production uses the Enforcer gate; the legacy `AUTO`,
`HANDSHAKE`, `CALLBACK` and `SEALED` capstones are explicit opt-ins. See
[ARCHITECTURE.md](ARCHITECTURE.md) and [docs/RELEASE_BOUNDARY.md](docs/RELEASE_BOUNDARY.md).

## Profiles

| Profile | Threshold | Enforced | Advisory |
|---------|-----------|----------|----------|
| `default` | 88 | G1 G3 G5 G6 | G2 G4 |
| `ops` | 90 | all | – |
| `exec` | 85 | G1 G3 G5 G6 | G2 G4 |
| `legal` | 97 | all | – |

G4 is listed as enforced on `ops` and `legal`, but it only blocks where it has history (see the note under the gate table).

An advisory gate still records its findings. A profile that declines to block
on something still tells you about it.

## Characters that show nothing on screen

One rule (`src/zts/invisible.py`) is used by the intake stage, the gates and the leakage check, and the cleaned
text is what is delivered.

- **Always removed:** every control character except line break and tab; format, private-use and unassigned
  characters; variation selectors; the combining joiner; the Mongolian and Khmer zero-width marks; and any
  accent-style mark that sits on a digit, symbol, punctuation mark or space instead of on a letter.
- **Delivered as a plain space:** nine blanks that some screens draw as a gap and others as nothing (U+115F,
  U+1160, U+3164, U+FFA0, U+2800, U+FFFC, U+1D159, U+13441, U+13442).
- **Delivered as line breaks:** the line separator (U+2028) as one, the paragraph separator (U+2029) as a blank
  line.
- **Read more than one way:** when a text holds any of these, the override gate and the leakage check also read
  it with the blanks and separators removed, and with a gap where removing a character ran two things together. A hit
  in any copy holds the payload. The position reported for such a hit counts in the copy where it was seen, which
  can differ from the delivered text by the characters removed. Text that holds any of them, or any character
  outside plain ASCII, takes longer to check.

Accepted side effects on delivered text:

- Some emoji show in plain style, and keycap emoji lose their box.
- Icon fonts lose the icons they keep in private-use characters.
- Marks on digits and symbols in math notation are dropped (the bar over a repeating decimal, for example). A sign
  that has a character of its own, such as "≠", is kept (one rare logic sign, U+2ADC, is not). The leakage check
  reads "≠" as "=", so "password ≠ ..." with a value after it is held.
- U+FFFC sometimes marks where an image or other object sat in copied text. That mark arrives as a space.
- A blank or a separator with no space beside it can cause a hold on clean text, because one copy joins what stands
  on its two sides: a line that ends in "must" followed by one that starts with "not override", or a short value
  followed by a label. An ordinary line break does not do this.
- Stand-alone accent signs, such as "´" and "¯", arrive as a space.
- A soft hyphen inside a longer word can cause a hold when what follows it reads as a credential name.
- The old next-line control (U+0085) is removed like the others, not turned into a line break.
- A character newer than the Python version in use counts as unassigned and is removed, a new emoji included. On
  Python 3.11 that covers the two hieroglyph blanks above.

Known limits:

- Two blank characters mixed in one phrase, one as a word gap and one inside a word, can still pass, whether they
  are different characters or the same one twice. So can some mixes of removed characters that replace the real
  spaces in a phrase: the delivered text then shows the words run together, and the patterns do not match them.
- Visible tricks, such as a zero typed for the letter o, are not covered. Nor is the Ogham space mark (U+1680),
  which most fonts draw as a short line.

## The leakage check

Separate from the gates, every profile runs a leakage check on the text the gates produced
(`src/zts/leakage.py`). By default a hit holds the payload (verdict `breach`) at any score, on every
profile. Which codes hold is a deployment choice: `ZeroTrustSieve(leakage_blocking={...})`; the default is
`CARD_NUMBER`, `CREDENTIAL`, `PERSONAL_ID` and `FINANCIAL_ACCOUNT`. A code that does not hold is still
reported as a flag, because detection is not permission to disclose. It
never rewrites or redacts the text, and its flag does not repeat the secret: a card shows only its last
four digits, a credential only its name. Any long number in that name, and any part that does not look like a
plain word, is masked; a secret made of plain words inside the name would still show.

It reads a folded copy of the text, so fullwidth letters, digits and colons, mathematical letters,
no-break spaces and characters that show nothing on screen do not hide a match.

What it catches:

- **Card numbers**: 13 to 19 digits that pass the Luhn checksum, written together or with one space,
  tab, dot, slash, hyphen, any dash (en dash included) or line break between digits. The number must also have
  the first digits and the length of a card brand: Visa, Mastercard, American Express, Discover, JCB, Diners
  Club or UnionPay.
  - A number that stands alone is also held when it fits Maestro (first digits 50, 56 to 58, 6304 or 67), Mir,
    RuPay, Troy, Verve, UATP, a 13-digit Visa or the older JCB and Diners Club ranges, with or without leading
    zeros. It is also held when an English card word is near it, whatever its brand: "card", "credit", "debit",
    "payment", "CVV", "exp", "Visa" and similar, up to 40 characters before it or 25 after it. The word may be
    part of a name ("customerCardNumber").
  - One that touches a word or a dash ("Card4111...", "Card-4111...") or stands beside another number, such as
    an expiry date ("4111 1111 1111 1111 12/27"), is held for the first seven brands only. Letters that are a
    float's exponent or the "T" of a timestamp do not count as a word.
- **Credential assignments**: a name ending in `api_key`, `secret_key`, `access_key`, `secret`, `token`, `password`,
  `passwd`, `passphrase` or `pwd`, with or without a prefix joined by `_`, `-` or a capital letter
  (`aws_secret_access_key`, `DB_PASSWORD`, `clientSecret`), quoted or not (a JSON key), then `:`, `=`, `:=` or `=>`
  and a value of eight or more characters. A quoted value may hold spaces when it also holds a digit. Also the same
  name as an XML element or attribute, a command-line option (`--password ...`) or a `name:` and `value:` pair; with
  Markdown or HTML marks around the name or the value (`**Password:** ...`); in brackets (`os.environ["API_KEY"] = ...`);
  and a secret between quotes as the fallback of a lookup (`os.environ.get("DB_PASSWORD", "...")`, `... or "..."`).
- **Known formats**: AWS access key ids (`AKIA...`), GitHub tokens (`ghp_...` and relatives), `sk-...`
  API keys, any PEM or PGP private key header (`RSA`, `EC`, `DSA`, `OPENSSH`, `ENCRYPTED`, `PGP ...
  BLOCK`), an `Authorization:` header with a known scheme (`Bearer`, `Basic`, `Digest`, `Token` and
  others), and a bearer token of 16 or more characters outside a header. Also Slack (`xox...`, `xapp-`, webhook addresses), Google (`AIza...`, `ya29.`, `GOCSPX-`), Stripe (`sk_live_`,
  `rk_test_` and relatives), GitLab (`glpat-`), npm (`npm_`), PyPI, Hugging Face, SendGrid, Shopify, DigitalOcean and
  Vault tokens, Azure storage keys, signed JSON Web Tokens, and a password inside a URL (`postgres://user:...@host`).
- **Passwords in prose**: "the password (or passcode, passphrase) is ..." or "was changed to ..." with a value of six
  or more characters. A plain statement ("The password is incorrect", "was changed on Monday") is not held.
- **Personal ID** (`PERSONAL_ID`): a US Social Security number written `123-45-6789` with a hyphen or any other dash,
  or with spaces, dots or nothing between its parts right after a label ("SSN: 123456789"), skipping numbers the SSA
  never issues (000, 666, 900 to 999). It may touch a word ("SSN123-45-6789") or a
  hyphen ("SSN-123-45-6789").
- **Bank account** (`FINANCIAL_ACCOUNT`): an IBAN in capitals, compact or in groups of four with spaces, that passes its
  mod-97 check digits.
- **Placeholders are not held**: a value such as `YOUR_API_KEY_HERE`, `<password>`, `${TOKEN}`, `xxxx` or one starting
  with `example`, `changeme` or `placeholder`, and an unquoted piece of code that looks a secret up
  (`os.environ[...]`, `self.db_password`). A value that only contains such a word is still held.

What it does not catch (a pattern check passes any secret in a form it does not know):

- A secret with no name or known prefix beside it: a bare password, a random-looking key on its own
  line, a key body without its `-----BEGIN` header.
- A credential name that does not end with one of the words above (`secret_value`, `client_credential`), or a value
  shorter than eight characters.
- A quoted passphrase made only of plain words (`password = "plum coral river lamp"`): it reads like a message to a
  user. A password in `curl -u user:...`, a netrc file, a table, a list or brackets (`password = ("...")`), or on the line
  after its name. An unquoted secret shaped like a code reference (`config.password`) or with a comma, semicolon or quote
  mark in its first eight characters, or after a name in brackets (`config["password"] = abc`). A URL password that
  holds `@` or `/`.
- A plain word after a marked label when more words follow (`**Password:** correcthorse and ...`): definitions are written
  that way.
- An IBAN in lowercase, joined by hyphens or touching a word.
- A bare Social Security number with no dashes and no label, or under a column heading.
- A card number with two or more separators between digits, split by words, written in words, or
  shorter or longer than 13 to 19 digits. A card that fails the checksum is ignored on purpose.
- A card number of a brand not listed above, such as a store or gift card, with no card word near it. In a table
  the heading "Card number" is often too far from the number to count.
- A card number typed straight into other digits, or written like a decimal (at most four digits, one
  dot, then the rest).
- A card number of another brand that touches a word or a dash, or stands beside another number.
- A Social Security number joined by a hyphen to another number ("1-123-45-6789", "123-45-6789-01").
- A card number with a raised or circled digit directly beside it ("1111¹"), which reads as one more digit.
- A card number that touches a dash or stands beside another number, when it is not written in its usual groups
  (4-4-4-4, 4-4-4-4-3, 4-6-5 or 4-6-4, with the same separator between them) or unbroken, or when two or more
  other groups of four digits stand before it.
- Other personal data: US account and routing numbers, national id numbers other than the US SSN, dates of
  birth, names, addresses, phone numbers, and personal data that is only sensitive in combination.
- A password stated in a form other than those above ("the login is root with passphrase X").
- Anything encoded (base64, hex, URL encoding) or spread across several payloads.

`scripts/leakage_eval.py` measures all of this on 10,720 made-up cases; the results, and what they do not show, are
in [docs/ASSURANCE_LEAKAGE.md](docs/ASSURANCE_LEAKAGE.md). Time grows with the length of the text, about 2 to 4 seconds
for a million characters, and the check has no size limit of its own: bound the text you pass in.

It can also hold text that holds no secret: prose such as `the secret: everyone knew` has the shape of an
assignment. About one random 16-digit number in twenty-five passes the checksum and fits a brand, and one in ten
when a card word is near it. So does one in ten 15-digit numbers that start with 1 (UATP). A list of four-digit
numbers separated by spaces, tabs or line breaks reads like card groups: about one list of ten in ten is held. A
part number with the exact shape of a Social Security number is held, with or without letters in front
("P123-45-6789", "P-123-45-6789").
A held payload goes to a person.

## Does the fail-fast ordering actually work

Yes, in one of the two modes, and the benchmark separates them.

```
$ zts bench
ZTS fail-fast benchmark  [mode=reject]

ordering                              mean      median         p95   gates/payload
---------------------------------------------------------------------------------
fail-fast (ascending cost)          20.77u      16.88u      29.46u            3.00
worst case (descending cost)        24.50u      25.69u      37.00u            4.50

latency:    fail-fast +15.2% vs worst case
gate work:  fail-fast +33.3% fewer gate executions per payload
```

In **reject** mode the ordering saves a third of the gate executions. When the
semantic gates are made expensive – standing in for a model call rather than a
regex, which is the case the design was reaching for – the same reorder is
worth about 60%.

In **repair** mode it saves nothing, because every gate runs on every payload
regardless of order. That matters historically: the original stack ran in
repair mode, which means the 214ms → 32ms improvement it credited to this
reorder could not have come from this reorder. See
[PROVENANCE.md](PROVENANCE.md).

Numbers above are from one run on one machine. Run `zts bench` for yours.

## Open items

- **Ledger key: stored in an owner-only file (decided for Linux).** The ledger
  stores a keyed fingerprint of each payload. By default the tower keeps the key
  in `~/.config/zts/ledger.key` (or under `$XDG_CONFIG_HOME`). The file is created
  on first use with mode 600, and it is refused if other users can read it. Pass
  `persist_ledger_key=False` for a random key that lasts only for one run. Still
  open: key IDs on each entry so keys can be rotated.

- **Key IDs for rotation: deferred (decided 2026-10-08).** Nothing rotates the
  ledger key yet, so the key IDs are not built. Build them before the first
  rotation. Until then, rotating the key would make older fingerprints unmatchable.

## Tests

```bash
# As of 2026-12-10: line 1 is CI run 48590555306 at cf80f1b; line 2 was measured at 6d6122d and re-run 2026-12-10
pytest   # 1004 pass, 47 skip with only the dev extra installed (it supplies pytest); the CI `test` job, see below
pytest   # 2022 pass with every extra, a PostgreSQL server and openssl, on the pinned Enforcer 0.1.2
```

History (2026-12-09): the three counts above were re-measured 2026-12-09 at `6d6122d`, Python 3.13 (CNS `v4.4.0`; the full runs used PostgreSQL 16 and OpenSSL), and are true at that commit only. Status of the two PostgreSQL counts, as of 2026-12-10 at `001145a` (the tests directory is unchanged since `6d6122d`):

- Dev extra only: CI's `test` job on main (run 48590555306 at `cf80f1b`, 2026-12-10, success) reports 1004 passed, 47 skipped on Python 3.11, 3.12 and 3.13. The 1012 passed, 39 skipped this section showed before was a local run at `6d6122d` on 2026-12-09 and is superseded by the CI figures; the tests directory has not changed between `6d6122d` and `cf80f1b`, and the 8-test difference was not investigated.
- 2022 with every extra, PostgreSQL and openssl, Enforcer 0.1.2: re-run here on 2026-12-10, Python 3.13, as root, every require flag set: 2022 passed, none skipped. CI runs the same 2022 tests in the `production-stack` job (3.11, 3.12 and 3.13; run 48423359067 at `001145a` on 2026-12-09, success), but as an unprivileged user: 2011 passed, 11 skipped, the 11 being tests that need root and the nobody account. So CI proves 2011 passes and the 11 root-only tests are covered by the local run only.
- History (2026-12-10): Enforcer 0.1.0 was also run then, 1982 passed and 40 skipped. It is no longer accepted (2026-12-30).

EXECUTED 2026-11-18 at `70aa19b`, Python 3.13, each run in its own fresh environment, the way the CI file runs them. `test` job (dev extra only): 368 passed, 33 skipped. `cns` job: 389 passed, 32 skipped. `enforcer` job: 765 passed, 22 skipped. `production-stack` job (every extra, PostgreSQL 16 binaries, OpenSSL, every require flag): 1,344 passed, none skipped. History (2026-11-18): the same full run with CNS `v4.1.0` in place of `v4.0.0`, the pin then: 1,344 passed. With CNS `v3.0.0`, as the `cns-3` job runs it: 1,343 passed, 1 skipped. With Enforcer 0.1.0 in place of the pinned 0.1.2: 1,304 passed, 40 skipped.

Two timing-sensitive tests each failed once across those full runs, then passed on a re-run and in 12 focused repeats: `tests/test_dashboard.py::TestWindow::test_p95_is_at_least_the_average` and `tests/test_release_service.py::test_when_every_slot_is_busy_a_new_caller_is_told_so_immediately`. They are reported here and were not changed.

The counts this section showed before (337 and 24, 1033, 1016 and 17) came from earlier commits. So did a line dated 2026-11-15 (1032 passed, 12 skipped at `0300788`, measured in a shared environment with a mixed set of extras). At `0300788` the full run gives 1,266 passed; main has since added 78 release-service tests. Not run in those local runs: Python 3.11 and 3.12 (CI runs them), any public timestamp authority.

The skips are whole modules that need a real package or server: CNS, Enforcer, PostgreSQL binaries,
OpenSSL's `ts` command, or the Enforcer 0.1.1 additions when an older Enforcer is installed. CI runs the full set in the `production-stack` job under
`ZTS_REQUIRE_CNS/ENFORCER/POSTGRES/TSA=1`, where a missing package or server is a failure, not a skip. Tests that need root still skip there: eight in `tests/test_isolation_example.py`, two in `tests/test_phase2_trust_file.py` and one in `tests/test_release_service.py` (CI run 48423359067).

What the tests stand on, so nobody mistakes them for more: the issuer, status service, timestamp authority
and receiving side are **fixtures** (`tests/issuer_kit.py`, `tests/tsa_kit.py`, `tests/release_kit.py`). The
issuer encoder shares no code with `zts.trust`, the TSA is OpenSSL, the replay tests use a real PostgreSQL
server. They prove the code against independent implementations. They prove nothing about a real issuer,
authority, timestamp authority or deployment. See [docs/RELEASE_BOUNDARY.md](docs/RELEASE_BOUNDARY.md#tests).

## Examples, CI and changelog

`examples/` holds five folders, each with its own README: `identity_provider` (signing the identity ZTS checks), `isolation` (a separate release service on its own account), `release_service` (the small process that holds the tower, keys, ledger and delivery credentials), `receipt_receiver` (an off-box receipt receiver on AWS S3 with Object Lock) and `trust_root_repo` (a private repository for the trust root, with a two-person review). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

CI (`.github/workflows/tests.yml`, INSPECTED 2026-12-09) runs on pushes to `main` and on pull requests: `test` (the suite with the dev extra only, so CNS tests skip), `cns` (with the CNS extra, `ZTS_REQUIRE_CNS=1`), `enforcer` (the release boundary against the real CNS and Enforcer), `production-stack` (every real component, a PostgreSQL server and OpenSSL, with the require flags so only the root-only tests skip), `cns-3` (the same stack with CNS 3.0.0 over the pin), `typecheck` (mypy over `src/zts`) and `coverage` (branch coverage with a floor set in `pyproject.toml`). The `test`, `cns`, `enforcer` and `production-stack` jobs each run on Python 3.11, 3.12 and 3.13. Run [48423359067](https://github.com/wking53214/ZTS/actions/runs/48423359067) on `001145a` (2026-12-09) passed every job; for current results see the [Actions page](https://github.com/wking53214/ZTS/actions).

Other documents: [ARCHITECTURE.md](ARCHITECTURE.md), [PROVENANCE.md](PROVENANCE.md), and in `docs/`: [DEPLOYMENT](docs/DEPLOYMENT.md), [OPERATIONS](docs/OPERATIONS.md), [WIRE_FORMATS](docs/WIRE_FORMATS.md), [RELEASE_BOUNDARY](docs/RELEASE_BOUNDARY.md), [INSPECTION](docs/INSPECTION.md), [PRODUCTION_READINESS](docs/PRODUCTION_READINESS.md), [ACCEPTANCE_RECORD](docs/ACCEPTANCE_RECORD.md), [TRUST_ROOT_PROCEDURE](docs/TRUST_ROOT_PROCEDURE.md), and two dated self-assessments, [SCORECARD_v1](docs/SCORECARD_v1.md) and [BASELINE_v1](docs/BASELINE_v1.md). The assurance review of 13.3.0 and 13.5.0 is in seven files: [BASELINE](docs/ASSURANCE_BASELINE.md), [RELEASE_BOUNDARY](docs/ASSURANCE_RELEASE_BOUNDARY.md), [LEAKAGE](docs/ASSURANCE_LEAKAGE.md), [SEMANTIC_INSPECTION](docs/ASSURANCE_SEMANTIC_INSPECTION.md), [LEDGER_TRUST](docs/ASSURANCE_LEDGER_TRUST.md), [DEPENDENCIES](docs/ASSURANCE_DEPENDENCIES.md) and [SCORECARD_v2](docs/ASSURANCE_SCORECARD_v2.md).

## Keeping this README honest

`tests/test_readme_drift.py` fails the suite when this README states a fact that has gone stale. It checks two
things. First, every commit, `vX.Y.Z` tag or bare version of another wking53214 repository that the README ties to
that repository's name (for example CNS `v5.0.0`) must be the pin `pyproject.toml` or `.github/workflows/` actually
uses. A ref belongs to the nearest repository named before it in the same sentence or table row, skipping ZTS's own
name. A tag, or a ref just after "pin" or "pinned", may stand at any distance from the name, as may any ref in a
table row; a bare commit in prose only within 80 characters, so a ZTS commit at the end of a long sentence stays
ZTS's. A tag, or a ref just after "pin" or "pinned", with no name before it belongs to the repository named after
it in the sentence or row ("`v5.0.0` of CNS") or, failing that, to the last one named earlier in the paragraph ("It
is pinned at ..."). A bare version counts when it is in backticks, follows a pin word, or comes right after the
name ("CNS 5.0.0"), and only for a repository pinned by tag; Enforcer is pinned by commit, so "Enforcer 0.1.0" is a
package version. Headings are checked like any other line. Every such mention is read as a current claim, whatever
its tense or date, unless it is marked as history in one of two ways: its sentence begins with
`History (YYYY-MM-DD):` (the marker covers that sentence only, ending at its first full stop and space; "i.e." and
"e.g." do not end it), or it sits under a heading named exactly Changelog, History or Pin history and its own line
or table row carries a date. Either date must be real and not in the future. Second, every test count (a number
followed by "pass" or "skip") or statement about CI being green or red needs a date, a commit ("at `6d6122d`", in
backticks or with a letter a-f) or a CI run (a run id of 9 or more digits, or an `actions/runs/` link) in the same
paragraph, heading or code block, because a bare number is true for one commit only. A date inside a code block
anchors only the counts in that block. When it fails, the message names the line and says what to change. The exact
rules are in the docstring at the top of the test.

---

## What this is

ZTS was designed across roughly 150 model-assisted sessions between March and
August 2026 and existed only as specification, prose, and fragments of code
pasted between chat windows. This repository is a reconstruction from that
record: the gate array, the ordering, the profiles, the scoring, the ledger and
the capstone, built as working software and measured.

Where the reconstruction departs from the record it says so, and
[PROVENANCE.md](PROVENANCE.md) lists every departure with the reason. Three
claims in the original record did not survive verification and are documented
there rather than reproduced.
