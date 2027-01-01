# Assurance: dependencies and integration

Labels: see [ASSURANCE_BASELINE.md](ASSURANCE_BASELINE.md).

## What is installed

| Package | Pin or range | Resolved here | Judgment |
|---|---|---|---|
| ZTS core | no dependencies | | Held: `import zts` loads no third-party package and starts nothing (EXECUTED) |
| CNS | tag `v5.0.0` | commit `728eda6` | A tag can be moved. Pin the commit. Not changed here: an existing test states the tag form, so it is the owner's decision |
| Enforcer | commit `e4d5688` | 0.1.2 | Good. At run time only the version text is checked (INSPECTED) |
| cryptography | `>=42` | 51.0.1 | Today's version has no known advisory; old versions inside the range do (EXECUTED, pip-audit) |
| psycopg, asn1crypto | `>=3.1`, `>=1.5` | 3.3.11, 1.5.1 | No known advisory (EXECUTED) |
| setuptools (build) | `>=77.0.3`, was `>=68` | | Changed, see below |
| GitHub Actions | tags `@v4`, `@v5` | | Tags can be moved. Pin commits (recommended, not done) |

There is no lock file and there are no hashes, so an install is not reproducible byte for byte. A constraints file with
hashes for production would close that (recommended, not done: it needs an owner for updates).

## The one change made

The licence field used a form setuptools stops supporting on 2027-02-18, which would break every fresh install and CI job.
It now uses the current form, which needs setuptools 77.0.3 to build. Nothing else was upgraded.

## Enforcer 0.1.2

| Question | Answer | Label |
|---|---|---|
| Does `ops._adapters` still read private attributes? | No. Enforcer 0.1.2 exposes `verifier`, `revalidator` and `replay_store`, and ZTS reads those. No private attribute of Enforcer or CNS is read anywhere in `src` | EXECUTED (syntax-tree scan) |
| Could `describe()` replace them? | It should not. A fake adapter can copy an identifier; the check looks at the object | EXECUTED |
| Versions accepted | 0.1.2 and later 0.1.x; CNS from its floor up to major 5. 17 version cases behave as documented | EXECUTED |

## Installs (EXECUTED, fresh environments, Python 3.11, 3.12 and 3.13)

| Install | Result |
|---|---|
| Minimal | Works, no dependencies |
| Each extra alone | Every module imports; a release attempt is denied with a clear code, nothing delivered |
| Production | Works, `pip check` clean |
| CNS and Enforcer without `cryptography` | Started as production and looked ready, then refused every grant. Readiness now fails |
| Neither Enforcer nor CNS | `production=True` started at 13.3.0. Now refused |

## Integration defects fixed in 13.5.0

- HTTP query strings were dropped, so a timestamp authority that needs one could not work.
- The single deadline of an HTTP exchange did not hold in two cases ([ASSURANCE_LEDGER_TRUST.md](ASSURANCE_LEDGER_TRUST.md)).

## Not tested

Windows (INFERRED: `import zts` fails there, for lack of `fcntl`), macOS, and the lowest versions each range allows.
