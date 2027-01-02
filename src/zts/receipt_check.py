"""Compare a ledger with the timestamp receipts that were kept off the releasing host.

Run this on a machine the releasing host cannot change, with a copy of the ledger and a copy of the receipts from the
destination (``aws s3 sync s3://BUCKET/receipts/ receipts/``). Fetch the receipts FIRST, wait ten seconds, then fetch the
ledger: a receipt leaves the host just before its entry is written, so otherwise it can be for an entry that is not in
your copy yet.

Each receipt names one entry and its digest. The digest covers every entry before it, so a receipt that agrees shows that
the ledger up to there is what it was when that receipt was stamped. A rewrite disagrees with every receipt that was
stored, for the changed entry or a later one, before the rewrite.

    MATCH       every receipt agrees, no entry waited too long for its stamp, and few enough are still waiting
    MISMATCH    the ledger is broken, or a receipt is for something the ledger does not hold
    NOT_PROVEN  nothing disagrees, but part of the ledger is not vouched for, or a receipt could not be used

What a MATCH does not show:

  * That the entries are true. A host that was taken over can write false ones and have them stamped.
  * That nothing was removed after the newest receipt.
  * That entries were not rewritten before a receipt for them was stored. Done quickly, or while other entries are
    stamped as usual, that leaves no trace. Otherwise it may: entries stamped late (NOT_PROVEN), or a stretch in which
    nothing was stamped. A quiet service leaves one too, so that is only a note: compare it with what you know.

Nothing here writes to the ledger, the receipts or the network. Needs the ``tsa`` extra, to check signatures.
"""

from __future__ import annotations

import base64
import json
import math
import os
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any, BinaryIO, NamedTuple

from .ledger import GENESIS
from .ledger_store import LedgerCorruptionError, _check_link, entry_from_line

MATCH, MISMATCH, NOT_PROVEN = "MATCH", "MISMATCH", "NOT_PROVEN"
DEFAULT_MAX_DELAY = 3600.0
DEFAULT_MAX_UNCOVERED = 500  # the anchor's own default limit
MAX_RECEIPT_BYTES = 16384  # the reference receiver's limit
MAX_LINE_BYTES = 1 << 24
MAX_UNUSABLE = 1000
CLOCK_SKEW = 300.0
_FIELDS = {"gen_time", "head", "sequence", "token"}
_HEAD = re.compile(r"[0-9a-f]{64}")
_LISTED = 10


class ReceiptCheckError(RuntimeError):
    """The comparison could not be made: a file is missing, unreadable or of the wrong kind."""


@dataclass(frozen=True)
class Comparison:
    """What the comparison found. ``problems`` is empty exactly when ``verdict`` is MATCH."""

    verdict: str
    problems: list[str]
    notes: list[str]
    entries: int
    receipts: int
    #: Receipts that agree with the ledger and whose signature verifies.
    agreeing: int
    #: Entries 0 to this one are what they were at ``proven_at``. -1: none. With a mismatch, only receipts stamped
    #: before the first one that disagrees count: later ones may have been made for the changed ledger. If one that
    #: disagrees has no verified time, none count.
    proven_through: int
    #: When that entry's receipt was stamped (ISO 8601), or "".
    proven_at: str
    #: Sequence numbers of receipts the ledger disagrees with, lowest first.
    disagreeing: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class _Receipt(NamedTuple):
    sequence: int
    head: str
    stamped: datetime | None  # None: the signature does not verify


class _Entry(NamedTuple):
    digest: str
    written: Any


def compare(ledger: str | Path, receipts: str | Path, tsa_certificates: list[bytes | str], *,
            max_delay: float = DEFAULT_MAX_DELAY, max_uncovered: int = DEFAULT_MAX_UNCOVERED,
            explained: Mapping[int, str] | None = None, explained_late: Sequence[tuple[int, int]] = (),
            now: datetime | None = None) -> Comparison:
    """Compare the ledger file with a folder of receipts (one JSON file each) or a receipts ``.jsonl`` file.

    ``tsa_certificates``: every authority certificate the receipts were made under, retired ones included.
    ``max_delay``: seconds an entry may have waited for its stamp. ``max_uncovered``: how many of the newest entries may
    have no receipt yet.
    ``explained``: ``{sequence: head}`` of receipts that disagree because a write was interrupted, and
    ``explained_late``: ``(first, last)`` of entries that were stamped late for a known reason, once a person has
    established either. Exactly those are then reported as notes. Entries that have a receipt cannot change any more
    without a mismatch, so explaining them does not open a gap.
    """
    if not isinstance(max_delay, (int, float)) or isinstance(max_delay, bool) or not 0 < max_delay < math.inf:
        raise ValueError("max_delay must be a positive number of seconds")
    if not isinstance(max_uncovered, int) or isinstance(max_uncovered, bool) or max_uncovered < 0:
        raise ValueError("max_uncovered must be a whole number, 0 or more")
    for item in tsa_certificates:
        if (item.encode() if isinstance(item, str) else item).count(b"-----BEGIN CERTIFICATE") > 1:
            raise ValueError("give one certificate at a time: only the first of several in one file would be used")
    from .anchor_tsa import load_pinned

    known = dict(explained or {})
    pinned = load_pinned(tsa_certificates)
    unusable: list[str] = []
    held = sorted((_verified(raw, pinned) for raw in _read_receipts(Path(receipts), unusable)), key=lambda r: r.sequence)
    entries, broken, unfinished = _read_ledger(Path(ledger))

    wrong: list[str] = []
    open_: list[str] = []
    notes: list[str] = []
    against: list[_Receipt] = []
    used: set[int] = set()
    if broken:
        wrong.append(f"the ledger itself does not verify: {broken}")
    if unfinished:
        notes.append("the ledger ends in an unfinished line, which was left out: a write in progress when it was "
                     "copied, or an interrupted one")
    agreeing: list[_Receipt] = []
    unverified: list[int] = []
    for r in held:
        inside = r.sequence < len(entries)
        if inside and entries[r.sequence].digest == r.head:
            agreeing.append(r) if r.stamped else unverified.append(r.sequence)
        elif r.stamped and known.get(r.sequence) == r.head and r.sequence <= len(entries):  # one ahead at most
            used.add(r.sequence)
            notes.append(f"the receipt for entry {r.sequence} disagrees and was given as explained")
        else:
            against.append(r)
            wrong.append(_disagreement(r, len(entries), bool(broken)))

    vouching, where = _locate(agreeing, against)
    wrong += where
    newest = max(vouching, key=lambda r: r.sequence, default=None)

    if unverified:
        open_.append(f"{_count(unverified, 'receipt')} {_list(unverified)} could not be verified with the certificates "
                     "given: add the authority's earlier certificates, or the receipts are not genuine")
    open_ += unusable
    open_ += [f"no disagreeing receipt for entry {n} with the head given as explained" for n in sorted(set(known) - used)]
    if not held:
        open_.append("there are no receipts, so nothing vouches for this ledger")
    else:
        late, remarks = _timing(entries, agreeing, max_delay, max_uncovered, (now or datetime.now(UTC)).timestamp(),
                                explained_late)
        open_ += late
        notes += remarks

    problems = [*wrong, *open_]
    return Comparison(
        verdict=MISMATCH if wrong else NOT_PROVEN if problems else MATCH,
        problems=problems, notes=notes, entries=len(entries), receipts=len(held), agreeing=len(agreeing),
        proven_through=newest.sequence if newest else -1,
        proven_at=newest.stamped.isoformat() if newest and newest.stamped else "",
        disagreeing=sorted({r.sequence for r in against}))


def _disagreement(r: _Receipt, length: int, broken: bool) -> str:
    when = f", stamped {r.stamped.isoformat()}" if r.stamped else ""
    if r.sequence < length:
        text = f"entry {r.sequence} is not the one in its receipt{when}"
    elif broken:
        text = f"a receipt exists for entry {r.sequence}{when}, and the ledger does not verify that far"
    else:
        text = f"a receipt exists for entry {r.sequence}{when}, and the ledger has only {length} entries"
        if r.sequence == length:
            text += " (if the ledger was copied within seconds of that time, fetch it again and compare once more)"
    return text if r.stamped else text + " (that receipt's own signature does not verify)"


def _locate(agreeing: list[_Receipt], against: list[_Receipt]) -> tuple[list[_Receipt], list[str]]:
    """The agreeing receipts that still vouch for something, and where the change lies as far as that can be said.

    Whoever holds the host can have anything stamped, for any entry that has no receipt yet, but not with an earlier
    time. So only the order of the stamps says which receipts came before the trouble; the entry numbers do not.
    """
    if not against:
        return agreeing, []
    untimed = [r.sequence for r in against if r.stamped is None]
    if untimed:
        return [], [f"nothing is called proven: {_count(untimed, 'receipt')} {_list(untimed)} that disagree have no "
                    "verified time to compare the others with (is a certificate missing?)"]
    timed = [(r.stamped, r.sequence) for r in against if r.stamped]
    first, at = min(timed)
    before = [r for r in agreeing if r.stamped and r.stamped < first]
    good = max((r.sequence for r in before), default=-1)
    if good >= at:
        return before, [f"the ledger up to entry {good} was already stamped before the first receipt that disagrees "
                        f"(entry {at}, {first.isoformat()}): that receipt was made for something else"]
    start = f"after entry {good}" if good >= 0 else "anywhere from the first entry"
    return before, [f"if the host was sound until {first.isoformat()}, when the first receipt that disagrees was "
                    f"stamped, the first change lies {start} and no later than entry {at}"]


def _timing(entries: Sequence[_Entry], agreeing: list[_Receipt], max_delay: float, max_uncovered: int, now: float,
            explained_late: Sequence[tuple[int, int]] = ()) -> tuple[list[str], list[str]]:
    """What the times say: entries still waiting, stamped late, or dated after their stamp, and silent stretches."""
    steps: list[tuple[float, int]] = []  # the stamps that covered something new, in the order they were made
    for at, n in sorted((r.stamped.timestamp(), r.sequence) for r in agreeing if r.stamped):
        if not steps or n > steps[-1][1]:
            steps.append((at, n))
    undated, late, waiting, ahead = [], [], [], []
    step = 0
    for n, entry in enumerate(entries):
        while step < len(steps) and steps[step][1] < n:
            step += 1
        written = entry.written
        if type(written) not in (int, float) or not 0 <= written < 1e12:  # also refuses NaN
            undated.append(n)
        elif step == len(steps):
            if now - written > max_delay:
                waiting.append(n)
            elif written - now > CLOCK_SKEW:
                ahead.append(n)
        elif steps[step][0] - written > max_delay:
            late.append(n)
        elif written - steps[step][0] > CLOCK_SKEW:
            ahead.append(n)
    found, notes = [], []
    left = set(late)
    for first, last in explained_late:
        given = range(first, last + 1)
        if not given or len(given) > len(late) or not set(given) <= set(late):
            found.append(f"entries {first}-{last} were given as explained, and not all of them were stamped late")
        else:
            left -= set(given)
            notes.append(f"entries {first}-{last} were stamped late and given as explained")
    late = sorted(left)
    if undated:
        found.append(f"{_count(undated, 'entry')} {_list(undated)} without a usable time")
    if late:
        found.append(f"{_count(late, 'entry')} {_list(late, MAX_UNUSABLE)} stamped more than {max_delay:g} seconds after "
                     "the time written in them: an outage, a quiet service without the stamping timer, or entries written later than they say")
    if ahead:
        found.append(f"{_count(ahead, 'entry')} {_list(ahead)} dated later than the stamp or this machine's clock: a "
                     "wrong clock, or a false time")
    if waiting:
        found.append(f"{_count(waiting, 'entry')} {_list(waiting)} older than {max_delay:g} seconds and still without "
                     "a receipt")
    uncovered = len(entries) - 1 - (steps[-1][1] if steps else -1)
    if uncovered > max_uncovered:
        found.append(f"the newest {uncovered} entries have no receipt (the limit given is {max_uncovered})")
    if steps and uncovered and not waiting and now - steps[-1][0] > max_delay:
        found.append(f"the newest {uncovered} entries have no receipt, and the last stamp is from {_time(steps[-1][0])}: "
                     "their own times say they are recent, which a changed entry can say too. After a quiet time, a "
                     "release between the two copies looks like this: fetch both again")
    times = [at for at, _ in steps] + ([now] if steps and not uncovered else [])
    silent = [(b - a, a, b) for a, b in pairwise(times) if b - a > max_delay]
    if silent:
        length, a, b = max(silent)
        notes.append(f"nothing was stamped from {_time(a)} to {_time(b)} ({length / 3600:.1f} hours), the longest of "
                     f"{len(silent)} such stretches: check that the service was quiet then")
    return found, notes


def _time(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds")


def _count(items: list[int], word: str) -> str:
    return f"{len(items)} {word if len(items) == 1 else word[:-1] + 'ies' if word.endswith('y') else word + 's'}"


def _list(items: Iterable[int], limit: int = _LISTED) -> str:
    """``(3, 11-19)``: numbers and ranges, lowest first."""
    ranges: list[list[int]] = []
    for n in sorted(set(items)):
        if ranges and n == ranges[-1][1] + 1:
            ranges[-1][1] = n
        else:
            ranges.append([n, n])
    shown = [f"{a}" if a == b else f"{a}-{b}" for a, b in ranges[:limit]]
    return f"({', '.join(shown)}{', ...' if len(ranges) > limit else ''})"


def _read_ledger(path: Path) -> tuple[list[_Entry], str, bool]:
    """The entries up to the first one that does not verify, why it does not, and whether an unfinished line follows.

    Read here rather than through FileLedgerStore, which would lock the file, and repair an unfinished line.
    """
    entries: list[_Entry] = []
    previous = GENESIS
    with _opened(path, "ledger") as file:
        while line := file.readline(MAX_LINE_BYTES):
            if not line.endswith(b"\n") and len(line) < MAX_LINE_BYTES:
                return entries, "", True
            try:
                entry = entry_from_line(line)
                _check_link(entry, previous, len(entries))
                if not isinstance(entry.key_id, str):  # the digest leaves out an empty one, whatever its type
                    raise LedgerCorruptionError("the key id is not text")
            except LedgerCorruptionError as exc:
                reason = str(exc)[:200]
                return entries, reason if reason.startswith("entry ") else f"entry {len(entries)}: {reason}", False
            entries.append(_Entry(entry.digest, entry.timestamp))
            previous = entry.digest
    return entries, "", False


def _read_receipts(path: Path, unusable: list[str]) -> Iterator[dict[str, Any]]:
    """Every well-formed receipt. What is not one is described in ``unusable``: it may have been a receipt once."""
    folder, more = path.is_dir(), 0
    for name, number, raw in _files_in(path) if folder else _lines_of(path):
        receipt = _parse(raw) if raw is not None else None
        if raw is None:
            unusable.append(f"{name} is not a receipt: a link, not a file, or too large")
        elif receipt is None:
            unusable.append(f"{name} is not a receipt ZTS could have sent")
        elif number is not None and number != receipt["sequence"]:
            unusable.append(f"{name} holds the receipt for entry {receipt['sequence']}: it was renamed or swapped")
        else:
            yield receipt
        if len(unusable) > _LISTED:  # counted, not listed: a flood of them must not hide the answer
            unusable.pop()
            more += 1
            if more > MAX_UNUSABLE and not folder:
                raise ReceiptCheckError(f"more than {MAX_UNUSABLE} lines are not receipts: is this the right file?")
    if more:
        unusable.append(f"{more} more files or lines are not receipts")


def _files_in(folder: Path) -> Iterator[tuple[str, int | None, bytes | None]]:
    """Name, the entry number in the name, and content (None: not to be read) of everything under ``folder``."""
    def stop(exc: OSError) -> None:  # a folder left out without a word could be the one that disagrees
        raise ReceiptCheckError(f"part of the receipts folder could not be read: {exc.strerror}")

    for root, folders, files in os.walk(folder, onerror=stop):
        folders.sort()
        for item in sorted([*files, *(f for f in folders if os.path.islink(os.path.join(root, f)))]):
            file = Path(root, item)
            name = ascii(os.path.relpath(file, folder))
            number = int(file.stem) if re.fullmatch(r"[0-9]{1,20}", file.stem) else None
            usable = file.is_file() and file.stat().st_size <= MAX_RECEIPT_BYTES
            if usable:
                with _opened(file, "receipt") as f:
                    yield name, number, f.read(MAX_RECEIPT_BYTES)
            else:
                yield name, None, None


def _lines_of(path: Path) -> Iterator[tuple[str, int | None, bytes | None]]:
    with _opened(path, "receipts") as file:
        number = 0
        while line := file.readline(MAX_RECEIPT_BYTES + 1):
            number += 1
            if len(line) > MAX_RECEIPT_BYTES:
                raise ReceiptCheckError(f"line {number} of the receipts file is too long for a receipt")
            yield f"line {number} of the receipts file", None, line


def _opened(path: Path, what: str) -> BinaryIO:
    try:
        if path.is_file():
            return path.open("rb")
    except OSError as exc:
        raise ReceiptCheckError(f"the {what} file could not be read: {exc.strerror}") from None
    raise ReceiptCheckError(f"the {what} file does not exist or is not a file: {str(path)!a}")


def _parse(raw: bytes) -> dict[str, Any] | None:
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("repeated key")
        return found

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=once)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict) or set(value) != _FIELDS:
        return None
    sequence = value["sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 0 <= sequence < 10**12:
        return None
    if not all(isinstance(value[k], str) for k in ("head", "gen_time", "token")) or not _HEAD.fullmatch(value["head"]):
        return None
    return value


def _verified(receipt: dict[str, Any], pinned: list[Any]) -> _Receipt:
    from .anchor_tsa import TimestampError, head_digest, verify_token

    stamped: datetime | None = None
    try:
        token = base64.b64decode(receipt["token"], validate=True)
        stamped = verify_token(token, head_digest(receipt["sequence"], receipt["head"]), pinned)
        if datetime.fromisoformat(receipt["gen_time"]) != stamped:
            stamped = None
    except (TimestampError, ValueError):
        pass
    return _Receipt(receipt["sequence"], receipt["head"], stamped)


__all__ = ["MATCH", "MISMATCH", "NOT_PROVEN", "Comparison", "ReceiptCheckError", "compare"]
