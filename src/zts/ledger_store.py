"""Durable storage for the VAL ledger, and a file-backed anchor.

What this is. A local, one-entry-per-line file that ZTS only appends to and that survives a
restart, plus a second file that records the latest head. Each append is written
and fsynced before it returns, so a write that returned is on the disk the
operating system reports. Appends are serialized across processes with a POSIX
``flock``, so several processes can share one chain, forked children included.

What this is not, so nothing downstream claims more:

  * Not tamper-proof. Whoever can write the file can rewrite it. The hash chain
    detects edits and the anchor detects truncation, and the anchor only helps if
    the writer cannot also rewrite the anchor (a different account, a different
    volume, or a different machine). ZTS cannot see where a path is mounted, so
    whether an anchor is independent is a deployment fact, not a property of this
    class.
  * Not replicated. One file on one volume. Backup is the operator's.
  * ``flock`` is advisory and unreliable on some network filesystems. Do not
    share a ledger file across hosts over NFS and treat that as coordination.
  * POSIX only. Where ``fcntl`` is missing the classes refuse to open rather
    than run without the lock.

Recovery. A crash during an append can leave a final line without its newline.
That entry was never acknowledged, so opening the store removes it (after
copying the fragment to ``<path>.torn`` for inspection) and reports it. A running
writer does the same with a line that another, killed writer left. Anything
else wrong with the file, a line that does not parse, a broken link, a digest
mismatch, is corruption or tampering. The store refuses to open and does not
repair it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
import threading
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .ledger import GENESIS, LedgerEntry

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - exercised only off POSIX
    # Guarded: _require_posix() refuses to open the durable store when fcntl is None.
    fcntl = None  # type: ignore[assignment]


class LedgerStoreError(RuntimeError):
    """The store could not complete a read or write. Callers must treat it as a failed write."""


class LedgerCorruptionError(LedgerStoreError):
    """The file does not hold a valid chain. Not repaired: tampering and damage look alike."""


@dataclass(frozen=True)
class RecoveryReport:
    """What opening the store found."""

    entries: int
    #: Bytes of an unacknowledged final line that were removed. 0 means a clean file.
    torn_tail_bytes: int = 0
    #: Where the removed fragment was copied, if any.
    torn_copy: str = ""


def _require_posix() -> None:
    if fcntl is None:
        raise LedgerStoreError("the durable ledger needs POSIX file locking and is unavailable here")


def _check_file(path: Path) -> None:
    """A regular file, owned by this user and not writable by others."""
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise LedgerStoreError(f"{path} is not a regular file")
    if info.st_uid != os.getuid():
        raise LedgerStoreError(f"{path} is not owned by the current user")
    if info.st_mode & 0o022:
        raise LedgerStoreError(f"{path} is writable by other users; set its mode to 600")


def _open(path: Path) -> int:
    _require_posix()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    existed = path.exists()
    if existed:
        _check_file(path)  # before opening: opening a pipe would wait for someone at its other end
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    if not existed:
        _fsync_dir(path.parent)
    try:
        _check_file(path)
    except LedgerStoreError:
        os.close(fd)
        raise
    return fd


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise LedgerStoreError("short write")
        view = view[written:]


class _LockedFile:
    """An open file that is only touched under an exclusive ``flock``.

    Three things are checked each time the lock is taken:

      * The process. ``flock`` belongs to the open file, which a forked child shares with its parent, so
        both would hold "the exclusive lock" at once. A child therefore opens the file for itself.
      * The thread. Two threads share one open file too, and the first to finish would release it for both.
      * The path. A file that was deleted or replaced stays open here, and a write to it is lost. The
        open file must still be the one at the path.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd = _open(path)
        self._pid = os.getpid()
        self._threads, self._busy = threading.RLock(), False

    @contextlib.contextmanager
    def exclusive(self) -> Iterator[None]:
        if self._fd >= 0 and self._pid != os.getpid():
            self._threads, self._busy = threading.RLock(), False  # a thread of the parent may have held the old one
            self._reopen()
        with self._threads:
            if self._busy:
                # A signal handler, run while this same thread was writing or waiting for the file. Waiting
                # here would never end.
                raise LedgerStoreError(f"{self.path} is in use by this same thread")
            self._busy = True
            try:
                try:
                    fcntl.flock(self._fd, fcntl.LOCK_EX)
                except OSError as exc:
                    raise LedgerStoreError(f"{self.path} could not be locked") from exc
                try:
                    self._check_still_there()
                    yield
                finally:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                self._busy = False

    def _reopen(self) -> None:
        """Give this process its own open file (and so its own lock) on the same file."""
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND)
        except OSError as exc:
            raise LedgerStoreError(f"{self.path} could not be reopened in this process") from exc
        if not os.path.samestat(os.fstat(fd), os.fstat(self._fd)):
            os.close(fd)
            raise LedgerCorruptionError(f"{self.path} was replaced while it was open")
        os.close(self._fd)  # the child's copy only: the parent's stays open and keeps its lock
        self._fd, self._pid = fd, os.getpid()

    def _check_still_there(self) -> None:
        try:
            there = os.path.samestat(os.stat(self.path), os.fstat(self._fd))
        except FileNotFoundError:
            there = False
        except OSError as exc:
            raise LedgerStoreError(f"{self.path} could not be looked up") from exc
        if not there:
            raise LedgerCorruptionError(f"{self.path} was deleted or replaced while it was open")

    def _unfinished_line(self) -> tuple[int, bytes]:
        """Where a final line without a newline starts, and its bytes. Call with the lock held.

        Nobody else is writing while the lock is held, so such a line is what a killed or failed write left
        behind. It was never acknowledged, and appending after it would ruin the next line too.
        """
        size = os.fstat(self._fd).st_size
        if size == 0 or os.pread(self._fd, 1, size - 1) == b"\n":
            return size, b""
        start, tail = size, b""
        while start > 0 and b"\n" not in tail:
            step = min(start, 1 << 16)
            start -= step
            tail = os.pread(self._fd, step, start) + tail
        cut = start + tail.rfind(b"\n") + 1
        return cut, tail[cut - start:]

    def _cut(self, size: int) -> None:
        os.ftruncate(self._fd, size)
        os.fsync(self._fd)

    def _append_line(self, line: bytes) -> None:
        """Write one line and fsync, or leave the file as it was. Call with the lock held."""
        before = os.fstat(self._fd).st_size
        try:
            _write_all(self._fd, line)
            os.fsync(self._fd)
        except (OSError, LedgerStoreError):
            # A full disk can leave half a line. Take it back, so the next write has a clean end to follow.
            with contextlib.suppress(OSError):
                os.ftruncate(self._fd, before)
            raise

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


def _read_from(fd: int, offset: int) -> bytes:
    chunks = []
    position = offset
    while True:
        chunk = os.pread(fd, 1 << 20, position)
        if not chunk:
            break
        chunks.append(chunk)
        position += len(chunk)
    return b"".join(chunks)


def entry_from_line(line: bytes) -> LedgerEntry:
    try:
        entry = LedgerEntry(**canonical_line(line))
    except (ValueError, TypeError, RecursionError) as exc:
        raise LedgerCorruptionError("a ledger line does not parse as an entry") from exc
    return entry


def canonical_line(line: bytes) -> Any:
    """The JSON value on a line, which must be written exactly the way ZTS writes it.

    The chain covers an entry's values, not its text. A line that says ``"status"`` twice has one reading
    here and another in a tool that keeps the first, so any other spelling is refused. Raises ValueError.
    """
    value = json.loads(line)
    if json.dumps(value, sort_keys=True).encode("utf-8") != line.removesuffix(b"\n"):
        raise ValueError("not in canonical form")
    return value


class FileLedgerStore(_LockedFile):
    """Append-only JSONL ledger file. ``durable`` is True: each append is fsynced."""

    durable = True

    def __init__(self, path: str | Path, *, repair_torn_tail: bool = True) -> None:
        super().__init__(Path(path))
        self._offset = 0
        self._seen = hashlib.sha256()  # of the file up to _offset, as it was read or written
        self._repair = repair_torn_tail
        self.recovery = RecoveryReport(entries=0)

    # -- opening ---------------------------------------------------------------

    def load(self) -> list[LedgerEntry]:
        """Read and verify the whole chain, repairing only an unacknowledged torn tail."""
        with self.exclusive():
            torn, torn_copy = self._repair_tail()
            data = _read_from(self._fd, 0)
            entries = _chain(data, GENESIS, 0)
            self._offset, self._seen = len(data), hashlib.sha256(data)
            self.recovery = RecoveryReport(entries=len(entries), torn_tail_bytes=torn, torn_copy=torn_copy)
            return entries

    def _repair_tail(self) -> tuple[int, str]:
        """Copy an unfinished final line to ``<path>.torn`` and remove it. Returns its size and the copy."""
        cut, fragment = self._unfinished_line()
        if not fragment:
            return 0, ""
        if not self._repair:
            raise LedgerCorruptionError("the file ends in an unfinished line and repair is off")
        copy = str(self.path) + ".torn"
        try:
            fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            try:
                _write_all(fd, fragment + b"\n")
                os.fsync(fd)
            finally:
                os.close(fd)
            self._cut(cut)
        except OSError as exc:
            raise LedgerStoreError("an unfinished final line could not be set aside") from exc
        return len(fragment), copy

    def unchanged(self) -> Callable[[], bool]:
        """A check that the file still holds, byte for byte, what this store verified or wrote.

        Call this inside exclusive() and the returned function outside it: reading a large file takes a
        while, and nobody has to wait, because entries appended meanwhile come after the part it reads.
        """
        fd, length, expected = os.dup(self._fd), self._offset, self._seen.digest()

        def check() -> bool:
            digest, at = hashlib.sha256(), 0
            try:
                while at < length:
                    piece = os.pread(fd, min(1 << 20, length - at), at)
                    if not piece:
                        return False
                    digest.update(piece)
                    at += len(piece)
            finally:
                os.close(fd)
            return digest.digest() == expected

        return check

    # -- writing and catching up -------------------------------------------------

    def read_new(self, previous: str, next_sequence: int) -> list[LedgerEntry]:
        """Entries another writer appended since this store last looked. Call inside exclusive().

        Raises LedgerCorruptionError if the file is now shorter than what this store has
        already seen: someone removed acknowledged entries while we were running, and
        appending onto what is left would turn truncation into a corrupt chain.
        """
        try:
            if os.fstat(self._fd).st_size < self._offset:
                raise LedgerCorruptionError("the file is shorter than what was already written: truncated")
            self._repair_tail()  # a writer killed half way through an entry must not stop the others
            data = _read_from(self._fd, self._offset)
        except OSError as exc:
            raise LedgerStoreError("the ledger file could not be read") from exc
        entries = _chain(data, previous, next_sequence)
        self._offset += len(data)
        self._seen.update(data)
        return entries

    def append(self, entry: LedgerEntry) -> None:
        """Write one entry and fsync. Call inside exclusive(). Raises LedgerStoreError on any failure."""
        line = (json.dumps(asdict(entry), sort_keys=True) + "\n").encode("utf-8")
        try:
            self._append_line(line)
        except OSError as exc:
            raise LedgerStoreError("the ledger entry could not be written durably") from exc
        self._offset += len(line)
        self._seen.update(line)


def _chain(data: bytes, previous: str, next_sequence: int) -> list[LedgerEntry]:
    """The entries in ``data``, each checked against the one before it."""
    entries = []
    for line in data.split(b"\n")[:-1]:
        entry = entry_from_line(line)
        _check_link(entry, previous, next_sequence)
        entries.append(entry)
        previous, next_sequence = entry.digest, next_sequence + 1
    return entries


def _check_link(entry: LedgerEntry, previous: str, expected_sequence: int) -> None:
    if entry.sequence != expected_sequence:
        raise LedgerCorruptionError(f"entry {expected_sequence}: sequence is {entry.sequence}")
    if entry.previous != previous:
        raise LedgerCorruptionError(f"entry {expected_sequence}: broken link")
    if entry.digest != entry.compute_digest():
        raise LedgerCorruptionError(f"entry {expected_sequence}: digest mismatch")


class FileLedgerAnchor(_LockedFile):
    """Appends each ``(sequence, head)`` to its own file, fsynced.

    Whether this anchors anything depends on where the file lives. On the same
    volume and account as the ledger it adds a second copy to rewrite, not
    independence. Mount it where the ledger's writer has append-only access
    (a WORM volume, another account, another host) to get the property.
    """

    durable = True

    def __init__(self, path: str | Path) -> None:
        super().__init__(Path(path))

    def publish(self, sequence: int, head: str) -> None:
        line = (json.dumps({"head": head, "sequence": sequence}, sort_keys=True) + "\n").encode("utf-8")
        with self.exclusive():
            try:
                cut, fragment = self._unfinished_line()
                if fragment:
                    self._cut(cut)
                self._append_line(line)
            except OSError as exc:
                raise LedgerStoreError("the anchor could not be written durably") from exc

    def latest(self) -> tuple[int, str] | None:
        """The last complete line, or None if there is none."""
        heads = self.history()
        return heads[-1] if heads else None

    def history(self) -> list[tuple[int, str]]:
        """Every complete line, oldest first. An unfinished final line was never acknowledged and is ignored."""
        with self.exclusive():
            data = _read_from(self._fd, 0)
        heads: list[tuple[int, str]] = []
        for line in data.split(b"\n")[:-1]:
            try:
                raw: dict[str, Any] = canonical_line(line)
                sequence, head = raw["sequence"], raw["head"]
            except (ValueError, KeyError, TypeError, RecursionError) as exc:
                raise LedgerCorruptionError("the anchor file holds a line that does not parse") from exc
            if not isinstance(sequence, int) or not isinstance(head, str):
                raise LedgerCorruptionError("the anchor file holds a malformed record")
            heads.append((sequence, head))
        return heads


@contextlib.contextmanager
def opened(path: str | Path) -> Iterator[FileLedgerStore]:
    store = FileLedgerStore(path)
    try:
        yield store
    finally:
        store.close()


__all__ = [
    "FileLedgerAnchor",
    "FileLedgerStore",
    "LedgerCorruptionError",
    "LedgerStoreError",
    "RecoveryReport",
    "entry_from_line",
    "opened",
]
