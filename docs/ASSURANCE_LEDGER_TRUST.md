# Assurance: ledger, trust and replay

Scope: `zts.ledger_store`, `zts.ledger`, `zts.anchor_tsa`, `zts.receipts`, `zts.trust`, `zts.status`, `zts.replay_postgres`,
`zts.identity` and the HTTP client they share. An auditor ran 65 probes against 13.3.0 with a real PostgreSQL 16 and
OpenSSL's timestamp authority (EXECUTED). Labels: see [ASSURANCE_BASELINE.md](ASSURANCE_BASELINE.md).

## Three words that are not the same

- **Tamper-evident:** a change can be noticed by someone who holds the right reference.
- **Tamper-resistant:** a change is hard to make.
- **Tamper-proof:** a change cannot be made. Nothing in ZTS is.

The hash chain uses no key. Whoever can write the file can rebuild it.

| Setup | Against an attacker who can change the ledger writer's machine | Label |
|---|---|---|
| No anchor | No protection. Accidental damage and careless edits are evident | EXECUTED |
| `FileLedgerAnchor` on the same machine | No protection: both files are rewritten together | EXECUTED |
| `Rfc3161Anchor`, receipts on the same machine | No protection against a rewrite: a timestamp authority stamps any hash from anyone, so a forged history can be stamped again, with recent times as the only trace. A token cannot be backdated | EXECUTED |
| Receipts exported to a receiver the writer cannot change | Tamper-evident for entries whose receipts left before the attack: all 6 forged entries contradicted the off-box copy | EXECUTED |
| The same, in a bucket with Object Lock | The receipts, not the ledger, would be tamper-resistant | INFERRED, never run on AWS |

An attacker who controls the process can also write false entries from the start. No anchor detects that.

**Independence.** The timestamp authority is independent for "this hash existed by this time" and for nothing else: it
does not know your ledger and has no memory of it. The receiver is independent only in a separate account with no shared
credentials, and the host still decides what it sends.

**Main gap at 13.5.0, closed in 13.6.0.** ZTS had no tool that compares off-box receipts with the ledger. `zts
compare-receipts` now does (`tests/test_receipt_check.py`: rewrites, rollbacks, restamped histories and receipts held back,
EXECUTED against local stand-ins). Running it on a schedule, away from the host, is the deployment's part. Entries
rewritten before a receipt for them was stored may show as stamped late or as a stretch without stamps, or not at all.

## Scenarios

| Scenario | Observed | Label |
|---|---|---|
| 8 threads; 8 processes, 480 entries | One intact chain | EXECUTED |
| Forked after opening | Ledger corrupted; 34 of 200 forks accepted a spent grant over PostgreSQL. Both fixed: 0 of 200 | EXECUTED |
| Killed while writing, 12 times | No acknowledged entry lost | EXECUTED |
| Cut at every byte of the last entry | The torn part is dropped, kept aside and reported | EXECUTED |
| Only the final newline removed | The last entry is dropped although it was acknowledged; `recovery` reports it | EXECUTED, open |
| Torn anchor or receipt line, then another write | File ruined. Fixed | EXECUTED |
| Disk full, or one writer killed mid-write | Every writer blocked until a restart. Fixed | EXECUTED |
| Truncated or tail replaced, anchor intact | Detected | EXECUTED |
| Ledger and anchor rolled back together | Not detected | EXECUTED, stated limit |
| Ledger file edited or deleted while running | Health stayed `ok`. Fixed | EXECUTED |
| Repeated keys, BOM or UTF-16 in the ledger | Accepted. Fixed | EXECUTED |
| Anchor unavailable | Releases go on to a set backlog, then are refused; recovers | EXECUTED |
| Old timestamp token reused | Refused | EXECUTED |
| Older trust root put back | Refused with a serial store; accepted without one | EXECUTED, stated limit |
| Key revoked or rotated | Takes effect at the next use | EXECUTED |
| Rollback mark writable by others, or deleted | Accepted. Fixed | EXECUTED |
| Replay races, 8 processes for 60 grants | 60 winners | EXECUTED |
| Replay constraint removed | Refused on the next use | EXECUTED |
| UNLOGGED table or asynchronous commit | Grants forgotten after a database crash. Fixed: refused, and turned on | EXECUTED |
| Two roles with two schemas | One grant spent twice. `schema=` now fixes the table; without it, still possible | EXECUTED |
| Database clock moved 10 minutes, then pruned | A live grant became usable again | EXECUTED, stated limit |
| Database down or connection lost after commit | Denied, never spent twice | EXECUTED |
| Database silent without closing | `statement_timeout` did not help. Connection timeouts are now set; a proxy that keeps acknowledging while silent is bounded only by the gate timeout | options EXECUTED, silent network UNKNOWN |
| Wrong host name, unknown or expired certificate | Refused, nothing sent | EXECUTED |
| Server dripping bytes | Cut at the deadline, except in the TLS handshake and after `Connection: close`. Fixed | EXECUTED |

| Two threads of one process, one reading the anchor file while the other writes | The reader released the lock for both. Fixed | EXECUTED |
| Several processes on one ledger, one of them idle | The idle one counted only its own stamps, raised `anchor_backlog` and refused a release. Fixed | EXECUTED |
| Receipt receiver down for a while | The alarm cleared with the next receipt although earlier ones were missing. `receipt_export_gap` now stays | EXECUTED |
| Ledger disk full, receipts on another volume | The receipts hold a head the ledger never got; health stays degraded until the runbook's steps are followed | EXECUTED, open |

Tests: `tests/test_store_faults.py`, `tests/test_store_faults_services.py` and `tests/test_operations_faults.py`.

## Residual risks

- Losing committed database rows (asynchronous failover) forgets spent grants.
- A timestamp authority stamps what a host sends, true or not, so a compromised host can fill the receiver with false heads.
- A slow timestamp authority stalls the write that stamps, and every process sharing the ledger, up to its timeout.
- Every `health()` call reads the whole ledger and grows with it: about a third of a second at 50,000 entries. It no longer
  holds writers up: the longest write beside a polling process was 21 ms, where the first version of this fix gave 1,469 ms.
- The ledger is kept in memory and has no automatic rotation. The steps are in [OPERATIONS.md](OPERATIONS.md) section 6.
- Forking while several threads write to one `ValLedger` can leave the children stuck, in 13.3.0 too. Fork first.
- Which receipts never left the host is forgotten at a restart. Compare with the destination after one.

## Not tested

Real power loss, network file systems, PostgreSQL replication or PgBouncer, separate physical hosts, a public timestamp
authority, AWS, macOS and Windows. All UNKNOWN.
