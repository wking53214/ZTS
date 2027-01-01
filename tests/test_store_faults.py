"""Faults in the durable files: a killed writer, a full disk, a forked process, a file changed underneath.

Each test here failed on 13.4.0. They come from the ledger and trust audit in docs/ASSURANCE_LEDGER_TRUST.md.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from zts.ledger import LedgerKeyError, ValLedger, load_or_create_ledger_key
from zts.ledger_store import (
    FileLedgerAnchor,
    FileLedgerStore,
    LedgerCorruptionError,
    LedgerStoreError,
    _LockedFile,
)
from zts.ops import check_runtime
from zts.trust import FileSerialStore, TrustRoot, TrustRootError, parse_time

KEY = b"k" * 32


@pytest.fixture
def led(tmp_path):
    opened = []

    def make(anchor=True):
        ledger = ValLedger(key=KEY, store=FileLedgerStore(tmp_path / "l"),
                           anchor=FileLedgerAnchor(tmp_path / "a") if anchor else None)
        opened.append(ledger)
        return ledger

    yield make
    for ledger in opened:
        ledger._store.close()
        if ledger.anchor is not None:
            ledger.anchor.close()


def chain_check(ledger):
    """What a tower's health() says about the ledger, without building a tower."""
    class Tower:
        release_gate, closing = None, False
    Tower.ledger = ledger
    return {c.name: c.status for c in check_runtime(Tower)}["ledger_chain"]


# ------------------------------------------------------------------- killed writers and full disks


def test_a_killed_writer_does_not_stop_the_others(led, tmp_path):
    survivor = led()
    survivor.log("T", "OK", "a")
    with open(tmp_path / "l", "ab") as f:
        f.write(b'{"detail": "half')
    survivor.log("T", "OK", "b")
    assert (tmp_path / "l.torn").read_bytes() == b'{"detail": "half\n'
    assert [e.detail for e in led()] == ["a", "b"]


def test_an_unfinished_anchor_line_does_not_ruin_the_next_one(led, tmp_path):
    led().log("T", "OK", "a")
    with open(tmp_path / "a", "ab") as f:
        f.write(b'{"head": "ab')
    ledger = led()
    ledger.log("T", "OK", "b")
    assert ledger.verify_anchored()[0] and led().verify_anchored()[0]


@pytest.mark.parametrize("full", ["l", "a"])
def test_writing_works_again_once_a_full_disk_has_space(tmp_path, full):
    """A real short write, made with a file-size limit in a child process that is then lifted."""
    code = f"""
import os, resource, signal
from zts.ledger import ValLedger
from zts.ledger_store import FileLedgerAnchor, FileLedgerStore
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
log = ValLedger(key=b'k' * 32, store=FileLedgerStore('l'), anchor=FileLedgerAnchor('a'))
log.log('T', 'OK', 'first')
if {full!r} == 'a':  # the limit is per process, so the anchor has to be the larger file to be the one that hits it
    for _ in range(60):
        log.anchor.publish(0, log.head)
hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
resource.setrlimit(resource.RLIMIT_FSIZE, (os.path.getsize({full!r}) + 20, hard))
try:
    log.log('T', 'OK', 'disk is full')
    print('ACKNOWLEDGED')
except Exception as exc:
    print('refused')
resource.setrlimit(resource.RLIMIT_FSIZE, (hard, hard))
log.log('T', 'OK', 'space is back')
print([e.detail for e in log], log.verify_stored()[0])
"""
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, cwd=tmp_path,
                       env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    assert r.stdout.splitlines() == ["refused", "['first', 'space is back'] True"], r.stderr


# --------------------------------------------------------------------------------- forked processes


def in_children(count, work):
    """Fork ``count`` children that each run ``work(n)``. Returns their exit codes."""
    pids = []
    for n in range(count):
        pid = os.fork()
        if pid == 0:
            code = 1
            try:
                work(n)
                code = 0
            finally:
                os._exit(code)
        pids.append(pid)
    return [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in pids]


@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_forked_children_share_one_chain(led):
    ledger = led()
    ledger.log("T", "OK", "parent")
    assert in_children(4, lambda n: [ledger.log("T", "OK", f"{n}:{i}") for i in range(40)]) == [0] * 4
    ledger.log("T", "OK", "parent again")
    again = led()
    assert len(again) == 162 and again.verify_anchored()[0]
    for n in range(4):
        assert [e.detail for e in again if e.detail.startswith(f"{n}:")] == [f"{n}:{i}" for i in range(40)]


@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_a_forked_child_refuses_a_file_that_was_replaced(led, tmp_path):
    ledger = led(anchor=False)
    ledger.log("T", "OK")
    (tmp_path / "other").write_bytes((tmp_path / "l").read_bytes())
    os.replace(tmp_path / "other", tmp_path / "l")

    def work(_):
        with pytest.raises(LedgerCorruptionError, match="replaced"):
            ledger.log("T", "OK")

    assert in_children(1, work) == [0]


# --------------------------------------------------------------- a file changed under a running process


@pytest.mark.parametrize("how", ["deleted", "replaced"])
def test_a_write_to_a_file_that_is_gone_is_not_acknowledged(led, tmp_path, how):
    ledger = led(anchor=False)
    ledger.log("T", "OK", "a")
    path = tmp_path / "l"
    data = path.read_bytes()
    path.unlink()
    if how == "replaced":
        path.write_bytes(data)
        path.chmod(0o600)
    with pytest.raises(LedgerStoreError, match="deleted or replaced"):
        ledger.log("T", "OK", "b")
    assert chain_check(ledger) == "FAIL"


@pytest.mark.parametrize("how", ["edited", "shortened"])
def test_health_reads_the_ledger_file_again(led, tmp_path, how):
    ledger = led()
    for detail in "abc":
        ledger.log("T", "HELD", detail)
    assert chain_check(ledger) == "PASS"
    data = (tmp_path / "l").read_bytes()
    with open(tmp_path / "l", "r+b") as f:
        if how == "edited":
            f.write(data.replace(b'"HELD"', b'"EVIL"'))
        else:
            f.truncate(data.index(b"\n") + 1)
    assert ledger.verify()[0], "the copy in memory is fine, which is why it is not enough"
    assert chain_check(ledger) == "FAIL"
    assert not ledger.verify_stored()[0]


def test_an_anchor_check_on_an_unreadable_ledger_is_an_answer_not_an_exception(led, tmp_path):
    ledger = led()
    ledger.log("T", "OK")
    os.truncate(tmp_path / "l", 0)
    ok, reason = ledger.verify_anchored()
    assert not ok and "cannot be read" in reason


# ------------------------------------------------------------------------- one reading for each line


@pytest.mark.parametrize("respell", [
    lambda line: line.replace(b'"status": "HELD"', b'"status": "RELEASED", "status": "HELD"'),
    lambda line: b"\xef\xbb\xbf" + line,
    lambda line: line.replace(b": ", b":"),
    lambda line: line.decode().encode("utf-16"),
    lambda line: b"[" * 50_000,
])
def test_a_line_zts_would_not_have_written_is_refused(led, tmp_path, respell):
    led().log("T", "HELD", "a")
    line = (tmp_path / "l").read_bytes().rstrip(b"\n")
    (tmp_path / "l").write_bytes(respell(line) + b"\n")
    with pytest.raises(LedgerCorruptionError):
        led()


def test_an_anchor_line_with_a_repeated_key_is_refused(led, tmp_path):
    led().log("T", "OK")
    data = (tmp_path / "a").read_bytes()
    (tmp_path / "a").write_bytes(data.replace(b'"sequence": 0', b'"sequence": 9, "sequence": 0'))
    assert led().verify_anchored() == (False, "anchor unavailable")


def test_details_with_number_keys_read_back_as_they_were_written(led):
    led().log("T", "OK", steps={9: "nine", 10: "ten"}, pair=(1, 2))
    again = led()
    assert again.verify_stored()[0]
    assert again.entries[0].extra == {"steps": {"9": "nine", "10": "ten"}, "pair": [1, 2]}


# ------------------------------------------------------------------------------- files of the wrong kind


def test_a_pipe_in_place_of_a_file_is_refused_at_once(tmp_path):
    os.mkfifo(tmp_path / "pipe", 0o600)
    with pytest.raises(LedgerStoreError, match="regular file"):
        FileLedgerStore(tmp_path / "pipe")
    with pytest.raises(LedgerKeyError, match="regular file"):
        load_or_create_ledger_key(tmp_path / "pipe")
    store = FileSerialStore(tmp_path / "pipe")
    with pytest.raises(TrustRootError, match="regular file"):
        store.record(1, "d")
    store.close()


def test_the_torn_copy_is_private_and_never_follows_a_link(led, tmp_path):
    led(anchor=False).log("T", "OK")
    with open(tmp_path / "l", "ab") as f:
        f.write(b"half")
    led(anchor=False)
    assert (tmp_path / "l.torn").stat().st_mode & 0o777 == 0o600
    (tmp_path / "l.torn").unlink()
    (tmp_path / "victim").write_bytes(b"")
    (tmp_path / "l.torn").symlink_to(tmp_path / "victim")
    with open(tmp_path / "l", "ab") as f:
        f.write(b"half")
    with pytest.raises(LedgerStoreError):
        led(anchor=False)
    assert (tmp_path / "victim").read_bytes() == b""


# ------------------------------------------------------------------------------- the trust-root mark


def test_deleting_the_mark_does_not_reset_it(tmp_path):
    store = FileSerialStore(tmp_path / "mark")
    store.record(9, "nine")
    (tmp_path / "mark").unlink()
    with pytest.raises(TrustRootError, match="deleted"):
        store.record(1, "one")
    store.close()
    (tmp_path / "mark.lock").unlink()  # both files gone: starting over on purpose
    store = FileSerialStore(tmp_path / "mark")
    store.record(1, "one")
    store.close()


def test_a_mark_from_an_older_version_is_remembered_from_its_first_use(tmp_path):
    (tmp_path / "mark").write_text(json.dumps({"digest": "nine", "serial": 9}))
    (tmp_path / "mark").chmod(0o600)
    store = FileSerialStore(tmp_path / "mark")
    store.record(9, "nine")
    (tmp_path / "mark").unlink()
    with pytest.raises(TrustRootError, match="deleted"):
        store.record(9, "nine")
    store.close()


def test_a_mark_others_can_write_is_refused_and_a_planted_link_is_not_followed(tmp_path):
    store = FileSerialStore(tmp_path / "mark")
    (tmp_path / "victim").write_text("untouched")
    (tmp_path / "mark.tmp").symlink_to(tmp_path / "victim")
    store.record(9, "nine")
    assert (tmp_path / "victim").read_text() == "untouched"
    (tmp_path / "mark").chmod(0o666)
    with pytest.raises(TrustRootError, match="writable by others"):
        store.record(10, "ten")
    store.close()


def test_every_bad_trust_document_gives_the_documented_error(tmp_path):
    from zts.trust import FileTrustRoot, Rejected

    path = tmp_path / "root.json"
    path.write_bytes(b'{"version": 1, "keys": ' + b"[" * 50_000)
    path.chmod(0o600)
    with pytest.raises(TrustRootError):
        FileTrustRoot(path).current()
    with pytest.raises(Rejected):
        parse_time("0001-01-01T00:00:00+14:00")
    with pytest.raises(TrustRootError):
        TrustRoot.from_dict({"version": True, "keys": []})


@pytest.mark.parametrize("kind", ["anchor", "receipts", "mark"])
def test_a_line_nested_past_the_parsers_depth_is_the_documented_error(tmp_path, kind):
    """It raised RecursionError, which no caller of these classes expects."""
    path = tmp_path / "f"
    path.write_bytes(b"[" * 200_000 + b"\n")
    path.chmod(0o600)
    if kind == "mark":
        with pytest.raises(TrustRootError):
            FileSerialStore(path).record(1, "0" * 64)
        return
    if kind == "receipts":
        cls = pytest.importorskip("zts.anchor_tsa").Rfc3161Anchor
        anchor = cls.__new__(cls)
        _LockedFile.__init__(anchor, path)
        with pytest.raises(LedgerCorruptionError):
            anchor.receipts()
    else:
        anchor = FileLedgerAnchor(path)
        with pytest.raises(LedgerCorruptionError):
            anchor.history()
    anchor.close()


def test_two_threads_do_not_share_the_lock_on_one_file(tmp_path):
    """They share one open file, so the first to finish released the lock for both."""
    import fcntl
    import threading

    anchor = FileLedgerAnchor(tmp_path / "a")
    anchor.publish(0, "h")
    with anchor.exclusive():
        reader = threading.Thread(target=anchor.history)
        reader.start()
        reader.join(0.3)
        with (tmp_path / "a").open("rb") as other, pytest.raises(BlockingIOError):
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    reader.join(5)
    assert not reader.is_alive()
    anchor.close()
