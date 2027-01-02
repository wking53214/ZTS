"""Comparing a ledger with the receipts kept off the releasing host (zts.receipt_check).

The ledger, the anchor, the receiver and the OpenSSL authority are the real ones. The attacks are what someone who
controls the releasing host can do: rewrite, roll back, or hold receipts back, and stamp the result again.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from tsa_kit import Tsa

from zts.anchor_tsa import Rfc3161Anchor
from zts.cli import main
from zts.ledger import GENESIS, LedgerEntry, ValLedger
from zts.ledger_store import FileLedgerStore
from zts.receipt_check import MATCH, MISMATCH, NOT_PROVEN, ReceiptCheckError, _Entry, _list, _Receipt, _timing, compare

SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "receipt_receiver" / "receiver.py"
spec = importlib.util.spec_from_file_location("receiver_for_check", SCRIPT)
rx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rx)
TOKEN = "t" * 40


def write_lines(path, entries):
    from dataclasses import asdict
    path.write_bytes(b"".join((json.dumps(asdict(e), sort_keys=True) + "\n").encode() for e in entries))


def rebuilt(entries, start, **changes):
    """The chain with entry ``start`` changed and every later link made right again. No key is needed for that."""
    out = list(entries[:start])
    for e in entries[start:]:
        fields = {**e.__dict__, "previous": out[-1].digest if out else GENESIS, **(changes if e.sequence == start else {})}
        new = LedgerEntry(**fields)
        new.digest = new.compute_digest()
        out.append(new)
    return out


def tick():
    """Wait for the next second: the authority's stamps have no finer time."""
    time.sleep(1.01 - time.time() % 1)


class Site:
    """A releasing host (ledger, anchor) and an off-box folder written by the reference receiver."""

    def __init__(self, root, tsa):
        root.mkdir(exist_ok=True)
        self.root, self.tsa, self.pem = root, tsa, tsa.pem.read_bytes()
        self.ledger, self.offbox = root / "ledger.jsonl", root / "offbox"
        self.receiver = rx.Receiver(rx.LocalStore(str(self.offbox)), TOKEN, verifier=rx.tsa_verifier([self.pem]))
        self.answers = []
        self.exporting = True
        self.local = root / "receipts.jsonl"
        self.open()

    def open(self):
        self.anchor = Rfc3161Anchor(self.tsa.url, [self.pem], self.local, min_interval=3600, on_receipt=self._send)
        self.log_ = ValLedger(key=b"k" * 32, store=FileLedgerStore(self.ledger), anchor=self.anchor)

    def _send(self, receipt):
        if not self.exporting:
            raise OSError("held back")
        self.answers.append(self.receiver.handle(json.dumps(receipt).encode(), {"Authorization": f"Bearer {TOKEN}"})[0])

    def write(self, count, stamp=True):
        for _ in range(count):
            self.log_.log("TEST", "OK", "detail", payload="p")
        if stamp:
            self.anchor.flush()
            tick()

    def take_over(self, entries, *stamped):
        """What someone who holds the host does: write this ledger, and have these (sequence, head) stamped and sent."""
        write_lines(self.ledger, entries)
        self.local.unlink()
        self.open()
        self.answers.clear()
        for sequence, head in stamped:
            self.anchor.publish(sequence, head)
            self.anchor.flush()

    def compare(self, **options):
        return compare(self.ledger, self.offbox, [self.pem], **options)


@pytest.fixture(scope="module")
def tsa(tmp_path_factory):
    server = Tsa(tmp_path_factory.mktemp("tsa"))
    yield server
    server.close()


@pytest.fixture(scope="module")
def built(tmp_path_factory, tsa):
    """20 entries, with receipts for entries 0, 4, 9, 14 and 19."""
    site = Site(tmp_path_factory.mktemp("site") / "s", tsa)
    site.write(1)  # the first entry is stamped at once
    site.write(4)
    for _ in range(3):
        site.write(5)
    return site


@pytest.fixture
def site(built, tmp_path):
    """A copy of the built site, to damage."""
    root = tmp_path / "copy"
    shutil.copytree(built.root, root)
    copy = SimpleNamespace(root=root, ledger=root / "ledger.jsonl", offbox=root / "offbox", pem=built.pem, tsa=built.tsa,
                           entries=built.log_.entries)
    copy.compare = lambda **o: compare(copy.ledger, copy.offbox, [copy.pem], **o)
    return copy


# ---------------------------------------------------------------------------- nothing wrong


def test_an_untouched_ledger_matches(site):
    found = site.compare()
    assert found.verdict == MATCH and found.problems == [] and found.notes == []
    assert (found.entries, found.receipts, found.agreeing, found.proven_through) == (20, 5, 5, 19)
    assert datetime.fromisoformat(found.proven_at).tzinfo is not None


def test_entries_nobody_released_after_are_stamped_in_time_where_a_timer_asks(tmp_path, tsa):
    """Text that is held writes entries and stamps nothing. Left alone they wait for the next release, perhaps for hours."""
    for polled in (True, False):
        site = Site(tmp_path / str(polled), tsa)
        site.anchor._min_interval, site.anchor._max_age = 0.1, 0.3
        site.write(3)
        site.anchor._last_publish = time.monotonic()
        site.write(4, stamp=False)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            time.sleep(0.2)
            if polled:
                assert site.log_.anchor_behind() is None  # what the example service's timer calls
        site.write(1)
        found = site.compare(max_delay=2)
        assert found.verdict == (MATCH if polled else NOT_PROVEN), found


def test_the_host_s_own_receipts_file_can_be_read_too(site):
    assert compare(site.ledger, site.root / "receipts.jsonl", [site.pem]).verdict == MATCH


def test_nothing_is_written_and_read_only_copies_are_fine(site):
    with open(site.ledger, "ab") as f:
        f.write(b'{"half')
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in site.root.rglob("*") if p.is_file()}
    site.ledger.chmod(0o444)
    found = site.compare()
    assert found.verdict == MATCH and "unfinished line" in found.notes[0]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in site.root.rglob("*") if p.is_file()}


def test_new_entries_may_wait_for_their_stamp_but_are_not_called_proven(tmp_path, tsa):
    site = Site(tmp_path / "s", tsa)
    site.write(3)
    site.write(4, stamp=False)
    found = site.compare()
    assert found.verdict == MATCH and found.entries == 7 and found.proven_through == 2
    assert site.compare(max_uncovered=4).verdict == MATCH
    found = site.compare(max_uncovered=3)
    assert found.verdict == NOT_PROVEN and "newest 4 entries have no receipt" in found.problems[0]


# ---------------------------------------------------------------------------- attacks on the ledger


@pytest.mark.parametrize("changed, last_good, disagreeing", [
    (0, -1, [0, 4, 9, 14, 19]), (5, 4, [9, 14, 19]), (9, 4, [9, 14, 19]), (12, 9, [14, 19]), (19, 14, [19])])
def test_a_rewrite_with_every_link_made_right_again_is_found_and_placed(site, changed, last_good, disagreeing):
    write_lines(site.ledger, rebuilt(site.entries, changed, status="FORGED"))
    FileLedgerStore(site.ledger).load()  # the chain itself is perfect
    found = site.compare()
    assert found.verdict == MISMATCH
    assert found.disagreeing == disagreeing and found.proven_through == last_good
    assert f"no later than entry {disagreeing[0]}" in " ".join(found.problems)


def test_a_rewrite_that_was_stamped_again_is_still_found(built, tmp_path, tsa):
    """The attacker owns the host: ledger, local receipts and the authority's address. Not the off-box copy."""
    site = Site(tmp_path / "s", tsa)
    site.write(1)
    site.write(4)
    forged = rebuilt(site.log_.entries, 2, status="FORGED")
    site.take_over(forged, (3, forged[3].digest), (4, forged[4].digest))
    assert site.answers == [200, 409]  # the forged entry 3 had no receipt yet, so it was taken
    site.write(3)
    assert site.log_.verify_anchored()[0]  # on the host, everything looks right
    assert 200 in site.answers  # and the newer receipts were accepted off-box
    found = site.compare()
    assert found.verdict == MISMATCH and found.disagreeing == [4] and found.proven_through == 0
    assert "lies after entry 0 and no later than entry 4" in found.problems[-1]


@pytest.fixture(scope="module")
def three_built(tmp_path_factory, tsa):
    site = Site(tmp_path_factory.mktemp("three") / "s", tsa)
    for count in (1, 4, 5, 5):
        site.write(count)
    return site


@pytest.fixture
def three(three_built, tmp_path, tsa):
    """A host and its off-box copy, with receipts for entries 0, 4, 9 and 14, to take over."""
    shutil.copytree(three_built.root, tmp_path / "s")
    return Site(tmp_path / "s", tsa)


def test_a_receipt_bought_after_the_change_does_not_move_it(three):
    """A head for an entry that has no receipt yet can always be stamped and sent. Only its time gives it away."""
    real = three.log_.entries
    three.take_over(rebuilt(real, 12, status="FORGED"), (1, "a" * 64))
    assert three.answers == [200]
    found = three.compare()
    assert found.disagreeing == [1, 14] and found.proven_through == 9
    assert "lies after entry 9 and no later than entry 14" in found.problems[-1]
    write_lines(three.ledger, real)  # nothing was changed at all, only the decoy was sent
    found = three.compare()
    assert found.verdict == MISMATCH and found.disagreeing == [1] and found.proven_through == 14
    assert "up to entry 14 was already stamped before" in found.problems[-1]


def test_receipts_that_disagree_without_a_signature_give_no_place(three):
    edit(three, 9, head="a" * 64)
    found = three.compare()
    assert found.disagreeing == [9] and found.proven_through == -1 and found.proven_at == ""
    assert "nothing is called proven: 1 receipt (9)" in found.problems[1]


def test_junk_sent_off_box_does_not_hide_a_mismatch(three):
    """The destination is write-once: whatever would turn MISMATCH into "not compared" would do so for good."""
    for n in range(100, 1300):
        (three.offbox / f"{n:012d}.json").write_text("{}")
    assert three.compare().verdict == NOT_PROVEN
    write_lines(three.ledger, rebuilt(three.log_.entries, 12, status="FORGED"))
    found = three.compare()
    assert found.verdict == MISMATCH and found.disagreeing == [14] and found.proven_through == 9
    assert "1190 more files or lines are not receipts" in found.problems[-1] and len(found.problems) < 20


def test_a_held_back_tail_with_fresh_times_is_not_proven_and_leaves_a_silence(three):
    """The attacker writes the entries' times too. What they cannot write is a stamp for the time in between."""
    month = datetime.now(UTC) + timedelta(days=30)
    tail = [LedgerEntry(**{**e.__dict__, "timestamp": month.timestamp() - 600}) for e in three.log_.entries[10:]]
    (three.offbox / "000000000014.json").unlink()
    write_lines(three.ledger, rebuilt([*three.log_.entries[:10], *tail], 10))
    found = three.compare(now=month)
    assert found.verdict == NOT_PROVEN and found.proven_through == 9
    assert "their own times say they are recent" in found.problems[0]


@pytest.mark.parametrize("entries, stamps, now, note", [
    (3, {0: 0, 1: 10, 2: 9000}, 9010, "nothing was stamped from 1970-01-01T00:16:50+00:00 to 1970-01-01T02:46:40+00:00 (2.5 hours)"),
    (3, {0: 0, 2: 10}, 20000, "to 1970-01-01T05:50:00+00:00"),  # quiet since
    (3, {0: 0, 1: 9000, 2: 9100}, 9200, "nothing was stamped from 1970-01-01T00:16:40"),
    (4, {0: 0, 3: 9000, 1: 5000, 2: 5100}, 9200, "from 1970-01-01T00:16:40+00:00 to 1970-01-01T01:40:00+00:00 (1.4 hours), the longest of 2 such stretches"),
])
def test_a_silence_is_noted(entries, stamps, now, note):
    when = [min(at for m, at in stamps.items() if m >= n) for n in range(entries)]
    ledger = [_Entry("a", 1000.0 + at) for at in when]
    receipts = [_Receipt(n, "a", datetime.fromtimestamp(1000 + at, UTC)) for n, at in stamps.items()]
    problems, notes = _timing(ledger, receipts, 3600, 500, 1000 + now)
    assert len(notes) == 1 and note in notes[0], (problems, notes)


def test_long_lists_are_cut_short_and_say_so():
    assert _list([3, 1, 2, 2, 7]) == "(1-3, 7)"
    assert _list(range(0, 20, 2)) == "(0, 2, 4, 6, 8, 10, 12, 14, 16, 18)"
    assert _list(range(0, 22, 2)) == "(0, 2, 4, 6, 8, 10, 12, 14, 16, 18, ...)"
    late = [_Entry("a", 1000.0 if n % 2 else 9000.0) for n in range(60)]  # to be explained, all of them are needed
    (problem,), _ = _timing(late, [_Receipt(59, "a", datetime.fromtimestamp(9000, UTC))], 3600, 500, 9100)
    assert "57, 59)" in problem


def test_stamping_old_entries_again_does_not_fill_a_silence():
    ledger = [_Entry("a", 1000.0), _Entry("a", 1000.0), _Entry("a", 90000.0)]
    receipts = [_Receipt(n, "a", datetime.fromtimestamp(at, UTC)) for n, at in
                [(1, 1000), *((0, t) for t in range(2000, 90000, 2000)), (2, 90000)]]
    problems, notes = _timing(ledger, receipts, 3600, 500, 90000)
    assert problems == [] and "(24.7 hours)" in notes[0]


@pytest.mark.parametrize("kept, missing", [(19, [19]), (12, [14, 19]), (0, [0, 4, 9, 14, 19])])
def test_a_rollback_of_ledger_and_local_receipts_is_found(site, kept, missing):
    write_lines(site.ledger, site.entries[:kept])
    found = site.compare()
    assert found.verdict == MISMATCH and found.disagreeing == missing
    assert f"has only {kept} entries" in found.problems[0]


@pytest.mark.parametrize("damage, at", [
    (lambda ls: ls[:7] + ls[8:], 7), (lambda ls: ls[:6] + [ls[6].replace(b'"OK"', b'"NO"')] + ls[7:], 6),
    (lambda ls: [*ls[:3], b"junk\n", *ls[3:]], 3), (lambda ls: [*ls[:3], b"\n", *ls[3:]], 3)])
def test_a_ledger_that_does_not_verify_is_a_mismatch_up_to_where_it_breaks(site, damage, at):
    lines = site.ledger.read_bytes().splitlines(keepends=True)
    site.ledger.write_bytes(b"".join(damage(lines)))
    found = site.compare()
    assert found.verdict == MISMATCH and found.entries == at and found.proven_through < at
    assert "the ledger itself does not verify" in found.problems[0]


def test_held_back_receipts_show_as_a_late_stamp(site):
    """Entries rewritten before any receipt for them left, with their old times: the stamp is much later than they say."""
    old = [LedgerEntry(**{**e.__dict__, "timestamp": e.timestamp - 7200}) for e in site.entries[:5]]
    forged = rebuilt(old, 0)
    write_lines(site.ledger, forged)
    shutil.rmtree(site.offbox)
    anchor = Rfc3161Anchor(site.tsa.url, [site.pem], site.root / "r2.jsonl")
    anchor.publish(4, forged[4].digest)
    found = compare(site.ledger, site.root / "r2.jsonl", [site.pem])
    assert found.verdict == NOT_PROVEN and found.agreeing == 1
    assert "5 entries (0-4) stamped more than 3600 seconds after" in found.problems[0]
    assert compare(site.ledger, site.root / "r2.jsonl", [site.pem], max_delay=9000).verdict == MATCH
    explained = compare(site.ledger, site.root / "r2.jsonl", [site.pem], explained_late=[(0, 4)])
    assert explained.verdict == MATCH and "entries 0-4 were stamped late and given as explained" in explained.notes
    for part in ([(0, 3)], [(0, 5)], [(4, 0)], [(0, 10**11)], [(7, 7)]):
        found = compare(site.ledger, site.root / "r2.jsonl", [site.pem], explained_late=part)
        assert found.verdict == NOT_PROVEN
        assert ("not all of them were stamped late" in found.problems[0]) == (part != [(0, 3)]), found
        if part == [(0, 3)]:
            assert "1 entry (4) stamped" in found.problems[0]


def test_entries_dated_after_their_own_stamp_are_reported(site):
    future = rebuilt([LedgerEntry(**{**e.__dict__, "timestamp": e.timestamp + 4000}) for e in site.entries[:2]], 0)
    write_lines(site.ledger, future)
    anchor = Rfc3161Anchor(site.tsa.url, [site.pem], site.root / "r2.jsonl", min_interval=3600)
    anchor.publish(0, future[0].digest)
    found = compare(site.ledger, site.root / "r2.jsonl", [site.pem])
    assert found.verdict == NOT_PROVEN and "2 entries (0-1) dated later" in found.problems[0]


@pytest.mark.parametrize("value", ["yesterday", None, True, float("nan"), float("inf"), 10**400, -5])
def test_an_entry_without_a_usable_time_is_reported(site, value):
    write_lines(site.ledger, [*site.entries, *rebuilt([*site.entries, LedgerEntry(**{
        **site.entries[-1].__dict__, "sequence": 20, "timestamp": value})], 20)[20:]])
    found = site.compare()
    assert found.verdict == NOT_PROVEN and "1 entry (20) without a usable time" in found.problems[0]


def test_the_earliest_stamp_that_covers_an_entry_is_the_one_that_counts():
    def receipt(n, at):
        return _Receipt(n, "a" * 64, datetime.fromtimestamp(at, UTC))

    entries = [_Entry("a" * 64, 1000.0 + n) for n in range(3)]
    late_again = [receipt(0, 1001), receipt(1, 9000), receipt(1, 1002), receipt(1, 9000), receipt(2, 9000)]
    (only,), _ = _timing(entries, late_again, 3600, 500, 9000)
    assert only.startswith("1 entry (2) stamped more than")
    assert _timing(entries[:2], [receipt(0, 9000), receipt(1, 1002)], 3600, 500, 1100) == ([], [])


def test_a_break_after_the_newest_receipt_is_placed(site):
    with open(site.ledger, "ab") as f:
        f.write(b"junk\n")
    found = site.compare()
    assert found.verdict == MISMATCH and found.disagreeing == [] and found.proven_through == 19
    assert found.problems == ["the ledger itself does not verify: entry 20: a ledger line does not parse as an entry"]


def test_an_old_entry_that_never_got_a_receipt_is_reported(site):
    (site.offbox / "000000000019.json").unlink()
    assert site.compare().verdict == MATCH and site.compare().proven_through == 14
    found = site.compare(now=datetime.now(UTC) + timedelta(hours=2))
    assert found.verdict == NOT_PROVEN and "5 entries (15-19) older than" in found.problems[0]


# ---------------------------------------------------------------------------- the receipts themselves


def test_no_receipts_proves_nothing(site):
    shutil.rmtree(site.offbox)
    site.offbox.mkdir()
    found = site.compare()
    assert found.verdict == NOT_PROVEN and found.proven_through == -1 and "no receipts" in found.problems[0]


def test_an_empty_ledger_is_a_mismatch_with_receipts_and_unproven_without(site):
    site.ledger.write_bytes(b"")
    assert site.compare().verdict == MISMATCH
    shutil.rmtree(site.offbox)
    site.offbox.mkdir()
    assert site.compare().verdict == NOT_PROVEN


def edit(site, n, **changes):
    path = site.offbox / f"{n:012d}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **changes}))


def test_a_receipt_whose_signature_does_not_verify_vouches_for_nothing(site, tsa, tmp_path):
    other = Tsa(tmp_path, "other")
    try:
        found = compare(site.ledger, site.offbox, [other.pem.read_bytes()])
        assert found.verdict == NOT_PROVEN and found.agreeing == 0 and found.proven_through == -1
        assert "5 receipts (0, 4, 9, 14, 19) could not be verified" in found.problems[0]
        both = compare(site.ledger, site.offbox, [other.pem.read_bytes(), site.pem])
        assert both.verdict == MATCH
    finally:
        other.close()


def test_a_receipt_with_another_time_than_its_token_vouches_for_nothing(site):
    edit(site, 9, gen_time="2020-01-01T00:00:00+00:00")
    found = site.compare()
    assert found.verdict == NOT_PROVEN and "1 receipt (9) could not be verified" in found.problems[0]


def test_a_disagreeing_receipt_counts_even_if_its_signature_does_not_verify(site):
    edit(site, 9, head="a" * 64)
    found = site.compare()
    assert found.verdict == MISMATCH and found.disagreeing == [9] and "signature does not verify" in found.problems[0]


@pytest.mark.parametrize("content", [
    b"", b"[]", b"null", b"{}", b"\xff\xfe", b"[" * 5000, b"x" * 20000,
    b'{"gen_time":"t","head":"' + b"a" * 64 + b'","sequence":1,"sequence":2,"token":"dG9r"}',
    b'{"gen_time":"t","head":"' + b"a" * 64 + b'","sequence":true,"token":"dG9r"}',
    b'{"gen_time":"t","head":"' + b"a" * 64 + b'","sequence":-1,"token":"dG9r"}',
    b'{"gen_time":"t","head":"' + b"a" * 64 + b'","sequence":1000000000000,"token":"dG9r"}',
    b'{"gen_time":"t","head":"\\u001b[2J","sequence":1,"token":"dG9r"}',
    b'{"gen_time":1,"head":"' + b"a" * 64 + b'","sequence":1,"token":"dG9r"}'])
def test_a_file_that_is_no_receipt_is_reported_not_skipped(site, content):
    (site.offbox / "000000000007.json").write_bytes(content)
    found = site.compare()
    assert found.verdict == NOT_PROVEN and "000000000007.json" in found.problems[0]
    assert "is not a receipt" in found.problems[0]


def test_an_oversized_receipt_is_not_read(site):
    path = site.offbox / "000000000009.json"
    path.write_bytes(path.read_bytes() + b" " * 20000)
    assert "too large" in site.compare().problems[0]


def test_a_time_written_with_another_offset_is_the_same_time(site):
    path = site.offbox / "000000000009.json"
    at = datetime.fromisoformat(json.loads(path.read_text())["gen_time"])
    from datetime import timezone
    edit(site, 9, gen_time=at.astimezone(timezone(timedelta(hours=-5))).isoformat())
    assert site.compare().verdict == MATCH


def test_part_of_the_receipts_left_out_is_never_silent(site, monkeypatch):
    (site.offbox / "more").mkdir()
    (site.offbox / "000000000009.json").rename(site.offbox / "more" / "000000000009.json")
    assert site.compare().agreeing == 5
    (site.offbox / "more").rename(site.root / "elsewhere")
    (site.offbox / "more").symlink_to(site.root / "elsewhere")
    assert "'more' is not a receipt: a link" in site.compare().problems[0]
    real = os.scandir

    def refused(path):
        if str(path).endswith("shut"):
            raise PermissionError(13, "Permission denied")
        return real(path)

    (site.offbox / "shut").mkdir()
    monkeypatch.setattr(os, "scandir", refused)
    with pytest.raises(ReceiptCheckError, match="part of the receipts folder could not be read"):
        site.compare()


def test_a_flood_of_lines_that_are_no_receipts_is_cut_short(site):
    junk = site.root / "junk"
    junk.write_bytes(b"\n" * 1100)
    with pytest.raises(ReceiptCheckError, match="right file"):
        compare(site.ledger, junk, [site.pem])
    junk.write_bytes(b"x" * 20000)
    with pytest.raises(ReceiptCheckError, match="too long"):
        compare(site.ledger, junk, [site.pem])


def test_a_huge_sparse_ledger_is_refused_without_reading_it_all(site):
    with open(site.ledger, "r+b") as f:
        f.truncate(0)
        f.truncate(1 << 38)
    found = site.compare()
    assert found.verdict == MISMATCH and found.entries == 0
    with pytest.raises(ReceiptCheckError, match="too long"):
        compare(site.ledger, site.ledger, [site.pem])


@pytest.mark.parametrize("value", [0, {}, [], None, False])
def test_a_key_id_the_digest_does_not_cover_is_refused(site, value):
    plain = rebuilt([LedgerEntry(**{**e.__dict__, "key_id": ""}) for e in site.entries], 0)
    lines = [json.dumps({**e.__dict__, "key_id": value if e.sequence == 2 else ""}, sort_keys=True) for e in plain]
    site.ledger.write_text("\n".join(lines) + "\n")
    assert "entry 2: the key id is not text" in site.compare().problems[0]


def test_a_renamed_receipt_is_reported(site):
    (site.offbox / "000000000009.json").rename(site.offbox / "000000000010.json")
    found = site.compare()
    assert found.verdict == NOT_PROVEN and "renamed or swapped" in found.problems[0]


def test_a_dangling_link_and_a_bad_line_are_reported(site):
    (site.offbox / "000000000007.json").symlink_to(site.root / "gone")
    assert "not a file" in site.compare().problems[0]
    with open(site.root / "receipts.jsonl", "a") as f:
        f.write("junk")
    found = compare(site.ledger, site.root / "receipts.jsonl", [site.pem])
    assert found.verdict == NOT_PROVEN and "line 6" in found.problems[0]


# ---------------------------------------------------------------------------- an interrupted write, once explained


@pytest.fixture
def interrupted(tmp_path, tsa):
    """A head was stamped and sent, its entry was never written, and the ledger went on."""
    site = Site(tmp_path / "s", tsa)
    site.write(3)
    site.anchor.publish(3, "b" * 64)
    site.anchor.flush()
    return site


def test_an_interrupted_write_is_a_mismatch_until_a_person_explains_that_exact_head(interrupted):
    site = interrupted
    assert site.compare().disagreeing == [3]
    assert site.compare(explained={3: "b" * 64}).verdict == MATCH  # still the newest receipt
    site.write(2, stamp=False)
    site.anchor.flush()
    assert site.compare().verdict == MISMATCH
    found = site.compare(explained={3: "b" * 64})
    assert found.verdict == MATCH and found.proven_through == 4 and "given as explained" in found.notes[0]
    assert site.compare(explained={3: "c" * 64}).verdict == MISMATCH
    found = site.compare(explained={3: "b" * 64, 1: "b" * 64})
    assert found.verdict == NOT_PROVEN and "no disagreeing receipt for entry 1" in found.problems[0]


def test_the_explained_head_may_have_been_stamped_twice(interrupted):
    site = interrupted
    site.anchor.publish(3, "b" * 64)
    site.anchor.flush()
    found = compare(site.ledger, site.local, [site.pem], explained={3: "b" * 64})
    assert found.verdict == MATCH and found.receipts == 4


def test_an_explained_receipt_needs_a_signature_that_verifies(interrupted):
    edit(interrupted, 3, gen_time="2020-01-01T00:00:00+00:00")
    assert interrupted.compare(explained={3: "b" * 64}).verdict == MISMATCH


@pytest.mark.parametrize("ahead, verdict", [(0, MATCH), (1, MISMATCH), (2, MISMATCH)])
def test_only_one_entry_ahead_can_be_an_interrupted_write(site, ahead, verdict):
    write_lines(site.ledger, site.entries[:19 - ahead])
    found = site.compare(explained={19: site.entries[19].digest})
    assert found.verdict == verdict
    assert ("fetch it again" in site.compare().problems[0]) == (ahead == 0)


def test_explaining_cannot_cover_a_rollback_of_more_than_the_one_entry(site):
    write_lines(site.ledger, site.entries[:10])
    heads = {n: site.entries[n].digest for n in (14, 19)}
    assert site.compare(explained=heads).disagreeing == [14, 19]


# ---------------------------------------------------------------------------- refusals and the command


@pytest.mark.parametrize("options", [{"max_delay": 0}, {"max_delay": float("nan")}, {"max_delay": float("inf")},
                                     {"max_delay": True}, {"max_uncovered": -1}, {"max_uncovered": 1.5}])
def test_limits_that_would_switch_a_check_off_are_refused(site, options):
    with pytest.raises(ValueError, match="max_"):
        site.compare(**options)


def test_the_defaults_are_the_documented_ones(capsys):
    from zts.receipt_check import CLOCK_SKEW, DEFAULT_MAX_DELAY, DEFAULT_MAX_UNCOVERED
    assert (DEFAULT_MAX_DELAY, DEFAULT_MAX_UNCOVERED, CLOCK_SKEW) == (3600, 500, 300)
    from zts.cli import build_parser
    args = build_parser().parse_args(["compare-receipts", "--ledger", "l", "--receipts", "r", "--tsa-cert", "c"])
    assert (args.max_delay, args.max_uncovered) == (3600, 500)


def test_a_file_with_several_certificates_is_refused(site):
    with pytest.raises(ValueError, match="one certificate at a time"):
        compare(site.ledger, site.offbox, [site.pem + site.pem])


def test_missing_files_are_an_error_not_a_verdict(site):
    with pytest.raises(ReceiptCheckError, match="ledger file does not exist"):
        compare(site.root / "none", site.offbox, [site.pem])
    with pytest.raises(ReceiptCheckError, match="receipts file does not exist"):
        compare(site.ledger, site.root / "none", [site.pem])


def command(site, *more):
    return ["compare-receipts", "--ledger", str(site.ledger), "--receipts", str(site.offbox),
            "--tsa-cert", str(site.tsa.pem), *more]


def test_the_command_s_exit_codes_and_output(site, capsys):
    assert main(command(site)) == 0
    out = capsys.readouterr().out
    assert out.startswith("MATCH\n") and "entries 0 to 19" in out
    (site.offbox / "x\x1b[2J.json").write_text("{}")
    assert main(command(site)) == 2
    out = capsys.readouterr().out
    assert out.startswith("NOT_PROVEN\n") and "\x1b" not in out
    write_lines(site.ledger, rebuilt(site.entries, 12, status="FORGED"))
    assert main(command(site, "--json")) == 1
    found = json.loads(capsys.readouterr().out)
    assert found["verdict"] == "MISMATCH" and found["disagreeing"] == [14, 19]


def test_the_command_says_when_it_could_not_compare(site, capsys, tmp_path):
    site.ledger.unlink()
    assert main(command(site)) == 2
    assert "the comparison was not made" in capsys.readouterr().err
    bad = tmp_path / "bad.pem"
    bad.write_text("-----BEGIN nothing")
    assert main([*command(site)[:5], "--tsa-cert", str(bad)]) == 2
    for wrong in ("3", "3:abc", "x:" + "b" * 64, "\u00b2:" + "b" * 64):
        with pytest.raises(SystemExit):
            main(command(site, "--explained", wrong))


def test_the_command_passes_its_limits_on(site, capsys):
    (site.offbox / "000000000019.json").unlink()
    assert main(command(site, "--max-uncovered", "4")) == 2
    assert "newest 5 entries have no receipt" in capsys.readouterr().out
    time.sleep(0.05)
    assert main(command(site, "--max-delay", "0.01")) == 2
    assert "without a receipt" in capsys.readouterr().out
    assert main(command(site, "--max-delay", "nan")) == 2
    assert main(command(site, "--explained", "3:" + "b" * 64, "--explained", "3:" + "c" * 64)) == 2
    assert "the same entry twice" in capsys.readouterr().err


def test_a_crash_is_not_reported_as_a_mismatch(site, capsys, monkeypatch):
    import zts.receipt_check as rc

    def crash(*a, **k):
        raise MemoryError

    monkeypatch.setattr(rc, "compare", crash)
    assert main(command(site)) == 2
    assert "MemoryError" in capsys.readouterr().err


def test_the_command_takes_explained_late_entries(site, capsys):
    (site.offbox / "000000000019.json").unlink()
    assert main(command(site, "--explained-late", "3-4")) == 2
    assert "entries 3-4 were given as explained" in capsys.readouterr().out
    assert main(command(site, "--explained-late", "3")) == 2
    assert "entries 3-3 were given" in capsys.readouterr().out
    for wrong in ("x", "3-", "-3", "1-2-3", "\u00b2"):
        with pytest.raises(SystemExit):
            main(command(site, f"--explained-late={wrong}"))


def test_the_command_takes_an_explained_head(interrupted, capsys):
    assert main(command(interrupted)) == 1
    assert main(command(interrupted, "--explained", "3:" + "B" * 64)) == 0
    assert "given as explained" in capsys.readouterr().out


def test_a_control_character_inside_the_ledger_does_not_reach_the_terminal(site, capsys):
    lines = site.ledger.read_bytes().splitlines(keepends=True)
    first = json.loads(lines[0])
    first["sequence"] = "\x1b[2J"
    site.ledger.write_bytes((json.dumps(first, sort_keys=True) + "\n").encode() + b"".join(lines[1:]))
    assert main(command(site)) == 1
    assert "\x1b" not in capsys.readouterr().out


def test_it_stays_quick_on_a_long_ledger(tmp_path, tsa):
    entries, previous, start = [], GENESIS, time.time() - 100
    for n in range(20000):
        e = LedgerEntry(n, start + n / 1000, "T", "OK", "d", "0" * 64, previous)
        e.digest = previous = e.compute_digest()
        entries.append(e)
    write_lines(tmp_path / "l", entries)
    Rfc3161Anchor(tsa.url, [tsa.pem.read_bytes()], tmp_path / "r").publish(19999, previous)
    began = time.monotonic()
    found = compare(tmp_path / "l", tmp_path / "r", [tsa.pem.read_bytes()])
    assert found.verdict == MATCH and found.proven_through == 19999
    assert time.monotonic() - began < 15
