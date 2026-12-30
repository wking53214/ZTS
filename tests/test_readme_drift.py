"""The README may not state a fact that has gone stale: sibling pins and undated test or CI claims.

Two rules, both read from the text of README.md with the standard library only (no network, no install):

Rule 1, pins. A ref is a 40-character commit, a short commit (7 to 39 hex characters, in backticks or with at
least one letter a-f), a vX.Y.Z tag, or a bare X.Y.Z version. A bare version counts only when it is in
backticks, comes right after a sibling's name ("CNS 4.1.0", "CNS at 4.1.0", "CNS is at 4.1.0"), or has "pin",
"pins" or "pinned" among the three words just before it (PIN_WORD); "accepts CNS 4.x at or above 2.3.0" states
a range, not a pin. Headings are scanned like any other line. A ref belongs to a sibling repository (another
wking53214 repository; this repository's own name, "ZTS" or "this repository", never counts) found this way.
A ref is PIN-SHAPED when a pin word is just before it, or when it is a tag or version and this repository's
own name does not come before it in the sentence; a commit with no pin word is not.
  1. The nearest sibling named before it in the same sentence (a table row is one sentence). A pin-shaped ref
     or a ref in a table row may stand at any distance after the name; a commit in prose that is not
     pin-shaped only within MAX_TIE (80) characters of it, so "CNS ... (a long clause) ... unchanged since
     `a7fc9c1`" stays this repository's commit.
  2. Otherwise, for a pin-shaped ref only, the nearest sibling named after it in the same sentence or table
     row ("`v4.1.0` of CNS"), or else the last sibling named in an earlier sentence of the same paragraph
     ("The contract layer is CNS. It is pinned at `v4.1.0`."; hard-wrapped lines are one paragraph; a code
     block line is not part of a paragraph).
A ref with no sibling found is ignored, so this repository's own commits ("EXECUTED 2026-11-18 at `70aa19b`",
"| 2026-12-13 | `a7fc9c1` | CNS `v4.4.0` | 2044 passed |") are anchors, not pins. Every pin the README states as CURRENT must be one this repository actually uses: a
`github.com/wking53214/<repo>...@<ref>` in pyproject.toml, requirements*.txt or .github/workflows/*.yml, or a
workflow checkout `repository: wking53214/<repo>` with its `ref:`. A short commit matches when a pinned full
commit starts with it. A tag and its commit count as the same pin when KNOWN_TAG_COMMITS records them (tags
cannot be resolved offline). A bare version is compared as the tag vX.Y.Z, and only for a sibling this
repository pins by tag: for a sibling pinned by commit, such as Enforcer, X.Y.Z is a package version
("supports Enforcer 0.1.0"), and the commit is the pin that is checked.

A mention is HISTORY, and is not checked, only when it is marked as such in one of two ways:
  (a) its sentence begins with the marker "History (YYYY-MM-DD):" (HISTORY_MARKER, after an optional list
      marker). The marker covers that one sentence: it ends at the first ". ", "! " or "? ", whatever
      follows, so a next sentence that starts in lower case or with a digit is checked; the other sentences
      of the same list item are checked too. "i.e.", "e.g.", "cf." and "vs." end no sentence; "etc." does, because it
      so often ends a real sentence.
  (b) it sits under a heading whose whole text is "Changelog", "History" or "Pin history" (any case), AND its
      own line (or table row) carries an ISO date. An undated "Current pins" line or table there is checked.
Either date must be a real calendar date and not after today's UTC date. Everything else is CURRENT, however
it is worded: past tense, a date elsewhere in the paragraph or "the pin then" does not exempt a ref. So
"History (2026-11-28): the CNS pin moved from `v4.1.0` to `v4.4.0`." is history, and "On 2026-11-28 CNS was
pinned at `v4.1.0`." is a current claim that fails while the pin is `v5.0.0`.

Rule 2, counts and CI status. A test count ("1,181 passed", "40 skip", "3 failures") or a CI status claim
("CI is green", "the build is red", "all tests pass", "passed every job") must have an anchor in the same
paragraph, list item, heading or code block: an ISO date (as in "EXECUTED 2026-11-18" or "as of 2026-12-10"),
a commit ("at `6d6122d`": after "at", in backticks or with at least one letter a-f, so "at 1000000 rps" is not
one) or a specific CI run ("run 48590555306", at least 9 digits as GitHub Actions run ids are, or an
`actions/runs/<id>` link). A number with no anchor is true for one commit and false soon after. A fenced code
block is one unit: a date anywhere in it anchors every count line in that block, and nothing outside it.

A failure names the README line, what it states, what the repository pins, and how to fix it.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"

#: This repository. Its name is skipped when a ref looks for the sibling it belongs to.
HOST = ("ZTS", "this repository")

#: The other wking53214 repositories, with the spellings the README may use. Plain English words that are also
#: repository names (constitution, Link, Research) are left out, so prose cannot tie a ref to them by accident.
LIBRARY: dict[str, tuple[str, ...]] = {
    "ASSAY": ("ASSAY",),
    "BURNISH": ("BURNISH", "Burnish"),
    "CNS": ("CNS",),
    "DGK": ("DGK",),
    "Enforcer": ("Enforcer", "tack-enforcer"),
    "GEMS": ("GEMS",),
    "GSA": ("GSA",),
    "Governance_Gateway": ("Governance_Gateway",),
    "HERALD": ("HERALD",),
    "OBSERVE": ("OBSERVE",),
    "PERCEIVE": ("PERCEIVE",),
    "SIGNET": ("SIGNET",),
    "STACK-Kernel": ("STACK-Kernel",),
    "SWIZZLE": ("SWIZZLE",),
    "Spine": ("Spine",),
    "Triad-42": ("Triad-42",),
    "URE": ("URE",),
    "WARDEN": ("WARDEN", "Warden"),
    "WATCHER_MCU": ("WATCHER_MCU",),
    "fortress-kernel": ("fortress-kernel",),
    "ghost_tools": ("ghost_tools",),
    "sentinel_os": ("sentinel_os",),
}

#: Tags and the commits they point at, so "pinned `v4.4.0`, commit `3c33217`" can be checked offline.
#: Verify a new entry with: git ls-remote https://github.com/wking53214/<repo> 'refs/tags/<tag>'
KNOWN_TAG_COMMITS: dict[str, dict[str, str]] = {
    "CNS": {"v4.4.0": "3c3321710eba7549bd13ee4c7e227399e4021722", "v4.5.1": "37e336a9ce82f34c26e4e4d7d9ae9666596b5604",
            "v5.0.0": "728eda653956865dd3032104d355780191fae8de"},
}

#: How far after a sibling's name a commit in prose, with no pin word before it, may stand and still be its pin.
MAX_TIE = 80
HEX40 = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(
    r"(?<![\w/.-])(?:`(?P<tick>[0-9a-f]{7,40})`|(?P<hex>[0-9a-f]{7,40})|(?P<tag>v\d+\.\d+\.\d+)|(?P<ver>\d+\.\d+\.\d+))"
    r"(?![\w-]|\.\d)"
)
TAG = re.compile(r"v?\d+\.\d+\.\d+")
#: What may stand between a sibling's name and a bare version for the version to count: "CNS 4.1.0", "CNS at
#: 4.1.0", "CNS is at 4.1.0", "CNS version 4.1.0", or table cell borders.
NAME_TO_VERSION = re.compile(r"[\s|]*(?:(?:is|was)\s+)?(?:(?:at|version|release)\s+)?`?", re.IGNORECASE)
PIN_WORD = re.compile(r"\bpin(?:s|ned)?\b(?:\W+\w+){0,3}\W*$", re.IGNORECASE)
HISTORY_HEADING = re.compile(r"changelog|history|pin history", re.IGNORECASE)  # the whole heading text
HISTORY_MARKER = re.compile(r"History \((\d{4}-\d\d-\d\d)\):")
#: "i.e.", "e.g.", "cf." and "vs." do not end a sentence. "etc." does: it so often ends a real sentence that
#: treating it as mid-sentence would let a History marker swallow the next, current sentence.
NOT_AN_END = r"(?<!\bi\.e)(?<!\be\.g)(?<!\bcf)(?<!\bvs)"
#: Where a sentence with the history marker ends: at its first . ! ? and a space, whatever follows.
MARKED_END = re.compile(NOT_AN_END + r"[.!?](\s+)\S")
ISO_DATE = re.compile(r"(?<!\d)(\d{4}-\d\d-\d\d)(?!\d)")
LIST_ITEM = re.compile(r"\s*(?:[-*+]|\d+\.)\s+")

COUNT_CLAIM = re.compile(
    r"(?<![\w.,])\d[\d,]*\s+(?:tests?\s+)?(?:pass(?:ed|es|ing)?|fail(?:ed|s|ures?)?|skip(?:ped|s)?|errors?)\b"
    r"|\b(?:CI|tests?|the suite|the build|checks?)\s+(?:is|are|was|were|went|stays?|turned)\s+"
    r"(?:green|red|passing|failing|broken)\b"
    r"|\ball (?:the )?tests pass(?:ed)?\b|\bpassed every job\b|\bevery job passed\b",
    re.IGNORECASE,
)
ANCHOR = re.compile(
    r"\b20\d\d-[01]\d-[0-3]\d\b"  # a date: EXECUTED 2026-11-18, as of 2026-12-10
    r"|\bat\s+(?:`[0-9a-f]{7,40}`|(?=\d*[a-f])[0-9a-f]{7,40}(?![\w]))"  # a commit: at `6d6122d`, at cf80f1b
    r"|actions/runs/\d+|\brun\s+\[?\d{9,}",  # a specific CI run: an Actions run id has 9 or more digits
    re.IGNORECASE,
)


@dataclass
class Unit:
    """A paragraph, list item, table row, heading or fenced code block, with the line each character came from."""

    text: str
    lines: list[int]
    heading: str
    code: bool
    table: bool = False

    def line_at(self, offset: int) -> int:
        return self.lines[min(offset, len(self.lines) - 1)]


def units(markdown: str) -> list[Unit]:
    out: list[Unit] = []
    heading = ""
    buf: list[tuple[int, str]] = []
    in_code = False

    def flush(code: bool = False) -> None:
        if not buf:
            return
        text, owners = "", []
        for number, line in buf:
            piece = (line if code else line.strip()) + "\n"
            text += piece
            owners += [number] * len(piece)
        out.append(Unit(text, owners, heading, code, table=not code and text.startswith("|")))
        buf.clear()

    for number, line in enumerate(markdown.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            if in_code:
                flush(code=True)
            else:
                flush()
            in_code = not in_code
            continue
        if in_code:
            buf.append((number, line))
            continue
        if not line.strip():
            flush()
        elif line.startswith("#"):
            flush()
            heading = line.lstrip("#").strip()
            buf.append((number, heading))  # a heading is scanned as a unit of its own
            flush()
        elif re.match(r"\s*(?:[-*+]|\d+\.)\s|\|", line):
            flush()
            buf.append((number, line))
        else:
            buf.append((number, line))
    flush(code=in_code)
    return out


def sentences(unit: Unit) -> list[tuple[int, int]]:
    """(start, end) offsets. Code is split by line and a table row is one sentence. Prose is split at . ! ?
    followed by space and a capital or symbol; a sentence with the history marker ends at its first . ! ?
    followed by space, whatever comes next, so the marker cannot cover the sentence after it. "i.e.", "e.g.",
    "cf." and "vs." end neither; "etc." ends both."""
    if unit.table:
        return [(0, len(unit.text))]
    pattern = r"()\n" if unit.code else NOT_AN_END + r"[.!?]()\s+(?=[A-Z`(*\[\"])"
    spans, start = [], 0
    for match in re.finditer(pattern, unit.text):
        spans.append((start, match.start(1)))
        start = match.end()
    spans.append((start, len(unit.text)))
    if unit.code:
        return spans
    out = []
    for start, end in spans:
        stop = re.search(MARKED_END, unit.text[start:end]) if marked_history(unit.text[start:end]) else None
        if stop:
            out += [(start, start + stop.start(1)), (start + stop.end(1), end)]
        else:
            out.append((start, end))
    return out


def _spellings() -> list[tuple[str, str]]:
    pairs = [(spelling, repo) for repo, names in LIBRARY.items() for spelling in names]
    pairs += [(spelling, HOST[0]) for spelling in HOST]
    return pairs


NAME = re.compile(
    "|".join(rf"(?<![\w-]){re.escape(s)}(?![\w-])" for s, _ in sorted(_spellings(), key=lambda p: -len(p[0])))
)
REPO_OF = {spelling: repo for spelling, repo in _spellings()}


@dataclass
class Mention:
    line: int
    repo: str
    ref: str
    history: bool
    sentence: str
    bare: bool = False  # a bare X.Y.Z version, checked only against a sibling pinned by tag


def past_date(text: str) -> bool:
    """True when text is a real calendar date that is not after today's UTC date."""
    try:
        return date.fromisoformat(text) <= datetime.now(UTC).date()
    except ValueError:
        return False


def marked_history(text: str) -> bool:
    """True when text (a sentence) begins with "History (YYYY-MM-DD):", after an optional list marker, and the
    date is real and not in the future."""
    item = LIST_ITEM.match(text)
    match = HISTORY_MARKER.match(text, item.end() if item else 0)
    return bool(match) and past_date(match.group(1))


def mentions(markdown: str) -> list[Mention]:
    raw = markdown.splitlines()
    found = []
    for unit in units(markdown):
        under_history = bool(HISTORY_HEADING.fullmatch(unit.heading.strip()))
        earlier = None  # the last sibling named in an earlier sentence of this paragraph
        for start, end in sentences(unit):
            sentence = unit.text[start:end]
            names = list(NAME.finditer(sentence))
            siblings = [n for n in names if REPO_OF[n.group(0)] != HOST[0]]
            for ref in REF.finditer(sentence):
                value = ref.group("tick") or ref.group("hex") or ref.group("tag") or ref.group("ver")
                if ref.group("hex") and not re.search(r"[a-f]", value):
                    continue  # a bare run of digits is a number, not a commit
                lead = sentence[: ref.start()]
                pin_word = bool(PIN_WORD.search(lead))
                host_first = any(REPO_OF[n.group(0)] == HOST[0] and n.end() <= ref.start() for n in names)
                pin_shaped = pin_word or (bool(ref.group("tag") or ref.group("ver")) and not host_first)
                reach = len(sentence) if pin_shaped or unit.table else MAX_TIE
                before = [n for n in siblings if n.end() <= ref.start() and ref.start() - n.end() <= reach]
                after = [n for n in siblings if n.start() >= ref.end()]
                if ref.group("ver"):
                    ticked = lead.endswith("`")
                    next_to_name = bool(before) and bool(NAME_TO_VERSION.fullmatch(lead[before[-1].end() :]))
                    if not (ticked or pin_word or next_to_name):
                        continue  # a version in a range or a sentence, not a pin
                if before:
                    repo = REPO_OF[before[-1].group(0)]
                elif after and pin_shaped:
                    repo = REPO_OF[after[0].group(0)]
                elif pin_shaped and earlier and not unit.code:
                    repo = earlier
                else:
                    continue  # no sibling found: this repository's own commit, or not a pin
                line = unit.line_at(start + ref.start())
                dated_line = any(past_date(d) for d in ISO_DATE.findall(raw[line - 1]))
                history = marked_history(sentence) or (under_history and dated_line)
                found.append(Mention(line, repo, value, history, " ".join(sentence.split()), bool(ref.group("ver"))))
            if siblings:
                earlier = REPO_OF[siblings[-1].group(0)]
    return found


PIN_URL = re.compile(r"github\.com/wking53214/([\w.-]+?)(?:\.git)?@([\w.-]+)")
CHECKOUT = re.compile(r"repository:\s*['\"]?wking53214/([\w.-]+)['\"]?\s*\n\s*ref:\s*['\"]?([\w.-]+)")


def pin_sources(root: Path) -> list[Path]:
    paths = [root / "pyproject.toml", *sorted(root.glob("requirements*.txt")), *sorted(root.glob("requirements/*.txt"))]
    paths += sorted((root / ".github" / "workflows").glob("*.y*ml"))
    return [p for p in paths if p.is_file()]


def actual_pins(root: Path) -> dict[str, dict[str, set[str]]]:
    """repo (lower case) -> ref -> the files that pin it."""
    pins: dict[str, dict[str, set[str]]] = {}
    for path in pin_sources(root):
        text = path.read_text(encoding="utf-8")
        for repo, ref in [*PIN_URL.findall(text), *CHECKOUT.findall(text)]:
            pins.setdefault(repo.lower(), {}).setdefault(ref, set()).add(str(path.relative_to(root)))
    return pins


def matches(repo: str, ref: str, pinned: set[str]) -> bool:
    known = {k.lower(): v for k, v in KNOWN_TAG_COMMITS.items()}.get(repo.lower(), {})
    accepted = set(pinned)
    for tag, commit in known.items():
        if tag in pinned or commit in pinned:
            accepted |= {tag, commit}
    if TAG.fullmatch(ref):
        return any(TAG.fullmatch(a) and a.removeprefix("v") == ref.removeprefix("v") for a in accepted)
    return any(HEX40.match(a) and a.startswith(ref) for a in accepted)


def stale_pins(markdown: str, root: Path) -> list[str]:
    pins = actual_pins(root)
    problems = []
    for m in mentions(markdown):
        if m.history:
            continue
        pinned = pins.get(m.repo.lower(), {})
        if m.bare and not any(TAG.fullmatch(ref) for ref in pinned):
            continue  # a package version of a sibling pinned by commit (or not pinned), not a pin
        if matches(m.repo, m.ref, set(pinned)):
            continue
        where = "; ".join(f"{ref} ({', '.join(sorted(files))})" for ref, files in sorted(pinned.items()))
        uses = f"this repository pins {m.repo} at {where}" if where else f"this repository pins no {m.repo} at all"
        problems.append(
            f"README.md line {m.line}: states {m.repo} at `{m.ref}`, but {uses}.\n"
            f"    sentence: {m.sentence}\n"
            f"    fix: change `{m.ref}` to the current pin, or, if the sentence records the past, begin the sentence "
            f"with 'History (YYYY-MM-DD):', or move it under a heading named Changelog, History or Pin history "
            f"with a date on its own line."
        )
    return problems


def undated_claims(markdown: str) -> list[str]:
    problems = []
    for unit in units(markdown):
        if ANCHOR.search(unit.text):
            continue
        for claim in COUNT_CLAIM.finditer(unit.text):
            problems.append(
                f"README.md line {unit.line_at(claim.start())}: '{' '.join(claim.group(0).split())}' is a test count "
                f"or CI status with no date, commit or run in its paragraph.\n"
                f"    fix: add where it was measured to the same paragraph or code block (for example "
                f"'EXECUTED 2026-12-13 at `<commit>`' or 'CI run <id>'), or delete the number."
            )
    return problems


# The README itself.


def test_every_sibling_pin_the_readme_states_is_the_pin_this_repository_uses():
    problems = stale_pins(README.read_text(encoding="utf-8"), ROOT)
    assert not problems, "stale pins in the README:\n" + "\n".join(problems)


def test_every_test_count_or_ci_status_in_the_readme_is_dated():
    problems = undated_claims(README.read_text(encoding="utf-8"))
    assert not problems, "undated claims in the README:\n" + "\n".join(problems)


def declared_pins(root: Path) -> set[tuple[str, str]]:
    """(repo, ref) for every wking53214 requirement in pyproject.toml, read with tomllib, not with PIN_URL."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    extras = project.get("optional-dependencies", {}).values()
    requirements = [*project.get("dependencies", []), *(r for extra in extras for r in extra)]
    found = set()
    for requirement in requirements:
        url = requirement.partition("git+")[2]
        if "/wking53214/" in url:
            location, _, ref = url.rpartition("@")
            found.add((location.rstrip("/").rpartition("/")[2].removesuffix(".git").lower(), ref))
    return found


def test_the_check_sees_the_pins_this_repository_declares():
    """If the pin parsers find nothing, rule 1 would pass vacuously. The expected pins come from pyproject.toml,
    so a pin bump needs no edit here."""
    pins, declared = actual_pins(ROOT), declared_pins(ROOT)
    assert {repo for repo, _ in declared} >= {"cns", "enforcer"}
    assert all(ref in pins.get(repo, {}) for repo, ref in declared), (declared, pins)
    assert any(m.repo == "CNS" and not m.history for m in mentions(README.read_text(encoding="utf-8")))


# The rules, on fixed text, so a change to them is seen.


def _pins(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        'cns = ["cns @ git+https://github.com/wking53214/CNS.git@v4.4.0"]\n'
        'enforcer = ["e @ git+https://github.com/wking53214/Enforcer.git@e4d5688e1564d91ded7d5337e93c0b734375d073"]\n'
    )
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "ci.yml").write_text(
        "      with:\n        repository: wking53214/WARDEN\n        ref: " + "a" * 40 + "\n"
    )
    return tmp_path


def test_rule_1_accepts_current_pins_in_every_spelling(tmp_path):
    root = _pins(tmp_path)
    text = (
        "CNS (pinned `v4.4.0`, commit `3c33217`) and Enforcer (commit `e4d5688`).\n\n"
        "Warden at `" + "a" * 40 + "`, also `aaaaaaa`.\n"
    )
    assert stale_pins(text, root) == []


def test_rule_1_flags_a_stale_tag_a_stale_commit_and_an_unpinned_sibling(tmp_path):
    root = _pins(tmp_path)
    text = "CNS, pinned `v4.1.0`.\n\nEnforcer commit `3ff6a56` is the release boundary.\n\nSIGNET `v1.0.0` signs.\n"
    problems = stale_pins(text, root)
    assert [p.split(":")[0] for p in problems] == ["README.md line 1", "README.md line 3", "README.md line 5"]
    assert "pins CNS at v4.4.0 (pyproject.toml)" in problems[0]
    assert "pins no SIGNET at all" in problems[2]


def test_rule_1_treats_only_marked_mentions_as_history(tmp_path):
    root = _pins(tmp_path)
    text = (
        "History (2026-11-28): the CNS pin moved from `v4.1.0` to `v4.4.0`.\n\n"
        "- History (2026-11-18): a full run with CNS `v4.1.0`. History (2026-11-18): it also used Enforcer commit "
        "`3ff6a56`.\n\n"
        "EXECUTED 2026-11-18. History (2026-11-18): the run with CNS `v4.1.0` in place of `v4.0.0`.\n\n"
        "## Changelog\n\nCNS `v2.0.0` replaces `v1.9.0` (2026-10-01).\n\n"
        "## Pin history\n\nCNS `v4.3.0`, 2026-11-25.\n\n"
        "### history\n\nCNS `v4.2.0`, 2026-11-22.\n"
    )
    assert stale_pins(text, root) == []


def test_rule_1_checks_past_tense_and_dated_prose_as_current(tmp_path):
    root = _pins(tmp_path)
    current = "EXECUTED 2026-11-18. The run was then made with CNS `v4.4.0`, before the move.\n"
    assert stale_pins(current, root) == [], "a current pin in past-tense prose is fine"
    for text in (
        "EXECUTED 2026-11-18. The run was then made with CNS `v4.1.0`, before the move.\n",
        "On 2026-11-28 CNS was pinned at `v4.1.0`.\n",
        "EXECUTED 2026-11-18. The same full run with CNS `v4.1.0`, the pin then: 1,344 passed.\n",
        "CNS `v4.1.0`, which was split out of ZTS on 2026-11-01, signs the contracts.\n",
        "CNS moved from `v4.1.0`.\n",
        "As of 2026-12-01 CNS is pinned at `v4.1.0`.\n",
        "Earlier, History (2026-11-18): CNS `v4.1.0`.\n",
        "History (2026-02-30): CNS `v4.1.0`.\n",
        "History: CNS `v4.1.0`.\n",
        "history (2026-11-18): CNS `v4.1.0`.\n",
        "## Examples, CI and changelog\n\nCNS `v4.1.0`.\n",
    ):
        assert len(stale_pins(text, root)) == 1, text
    problems = stale_pins("- History (2026-11-18): CNS `v4.1.0`.\n- CNS `v4.1.0`.\n", root)
    assert [p.split(":")[0] for p in problems] == ["README.md line 2"], "the marker covers its own list item only"


def test_rule_1_gives_a_ref_to_the_nearest_sibling_and_skips_this_repositorys_name(tmp_path):
    root = _pins(tmp_path)
    problems = stale_pins("CNS, which ZTS pins at `v4.1.0`, is the contract layer.\n", root)
    assert len(problems) == 1 and "states CNS at `v4.1.0`" in problems[0]
    assert stale_pins("CNS, which ZTS pins at `v4.4.0`, is the contract layer.\n", root) == []
    problems = stale_pins("Enforcer, which this repository pins at commit `3ff6a56`, decides.\n", root)
    assert len(problems) == 1 and "states Enforcer at `3ff6a56`" in problems[0]
    problems = stale_pins("Enforcer needs CNS too (`v4.1.0`).\n", root)
    assert len(problems) == 1 and "states CNS at `v4.1.0`" in problems[0], "the nearest sibling name wins"


def test_rule_1_ignores_this_repositorys_own_commits_and_plain_numbers(tmp_path):
    root = _pins(tmp_path)
    text = "Re-run at `6d6122d` on CNS, CI run 48590555306.\n\nCNS is fine. ZTS at `9784786` held it.\n"
    assert stale_pins(text, root) == []


def test_rule_2_flags_undated_counts_and_ci_status():
    text = "```bash\npytest   # 1,181 pass, 3 skip\n```\n\nCI is green.\n\nAll tests pass.\n"
    problems = undated_claims(text)
    assert [p.split(":")[0] for p in problems] == ["README.md line 2"] * 2 + ["README.md line 5", "README.md line 7"]


def test_rule_2_accepts_a_date_a_commit_or_a_run_in_the_same_paragraph():
    for anchor in ("EXECUTED 2026-11-18.", "Measured at `6d6122d`.", "CI run 48590555306.", "(actions/runs/123)"):
        assert undated_claims(f"1004 passed, 47 skipped. {anchor}\n") == [], anchor
    assert undated_claims("EXECUTED 2026-11-18.\n\n1004 passed.\n"), "an anchor in another paragraph does not count"
    assert undated_claims("Cards: 13 to 19 digits that pass the Luhn check; two tests each failed once.\n") == []


def test_rule_2_a_run_anchor_is_an_actions_run_id_and_a_code_block_date_anchors_only_that_block():
    assert undated_claims("1004 passed, 47 skipped, run 1000000.\n"), "7 digits is not an Actions run id"
    assert undated_claims("1004 passed, 47 skipped, run 12345678.\n"), "8 digits is not an Actions run id"
    for anchor in ("run 48590555306", "CI run [48590555306](https://example.invalid/x)", "run 485905553"):
        assert undated_claims(f"1004 passed, 47 skipped, {anchor}.\n") == [], anchor
    text = "```bash\n# As of 2026-12-10\npytest   # 1004 pass\npytest   # 2022 pass\n```\n\n5 passed.\n"
    problems = undated_claims(text)
    assert [p.split(":")[0] for p in problems] == ["README.md line 7"]


# The gaps closed after review 4, one test each.


def test_rule_1_a_pin_in_the_next_sentence_belongs_to_the_last_sibling_named_in_the_paragraph(tmp_path):
    root = _pins(tmp_path)
    for text in (
        "The contract layer is CNS. It is pinned at `v4.1.0`.\n",
        "The contract layer is\nCNS. It is pinned at `v4.1.0` since the move.\n",
        "- Enforcer decides. CNS signs. Its pin is `v4.1.0`.\n",
    ):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "states CNS at `v4.1.0`" in problems[0], text
    assert stale_pins("The contract layer is CNS. It is pinned at `v4.4.0`.\n", root) == []
    assert stale_pins("CNS `v4.4.0` signs. The run was measured at `6d6122d`.\n", root) == [], "an own commit"
    assert stale_pins("The contract layer is CNS.\n\nIt is pinned at `v4.1.0`.\n", root) == [], "another paragraph"


def test_rule_1_checks_a_bare_version_next_to_a_sibling_pinned_by_tag(tmp_path):
    root = _pins(tmp_path)
    for text in ("CNS 4.1.0 signs.\n", "Built with CNS at 4.1.0.\n", "CNS is pinned at `4.1.0`.\n", "CNS is at 4.1.0.\n"):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "states CNS at `4.1.0`" in problems[0], text
    for text in (
        "CNS 4.4.0 signs, and CNS at 4.4.0 is the pin.\n",
        "The dock accepts CNS 2.x, 3.x or 4.x at or above 2.3.0.\n",
        "Enforcer 0.1.0 is still supported; the pinned Enforcer is 0.1.2.\n",
    ):
        assert stale_pins(text, root) == [], text


def test_rule_1_a_ref_before_the_name_belongs_to_the_sibling_after_it(tmp_path):
    root = _pins(tmp_path)
    for text in ("`v4.1.0` of CNS signs the contracts.\n", "The `v4.1.0` CNS tag signs the contracts.\n"):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "states CNS at `v4.1.0`" in problems[0], text
    assert stale_pins("`v4.4.0` of CNS signs the contracts.\n", root) == []
    assert stale_pins("Measured at `6d6122d` with CNS.\n", root) == [], "a commit with no pin word is an anchor"
    assert stale_pins("ZTS `v1.2.0` ships with CNS.\n", root) == [], "this repository's own tag"


def test_rule_1_has_no_distance_limit_in_a_sentence_or_a_table_row(tmp_path):
    root = _pins(tmp_path)
    for text in (
        (
            "CNS, the neutral contract layer that supplies the identity shape and the subject digest to every "
            "caller of the dock, ships as `v4.1.0`.\n"
        ),
        (
            "| Repository | Role | Ref |\n|---|---|---|\n"
            "| CNS | the neutral contract layer that supplies the identity shape and the subject digest | `v4.1.0` |\n"
        ),
        "| `v4.1.0` | CNS |\n",
        "| CNS | 4.1.0 |\n",
    ):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "states CNS at " in problems[0], text
    assert stale_pins("| `v4.4.0` | CNS |\n| CNS | 4.4.0 |\n", root) == []


def test_rule_1_and_rule_2_scan_headings(tmp_path):
    root = _pins(tmp_path)
    for text in ("### CNS `v4.1.0`\n", "## Pin history\n\n### CNS `v4.1.0`\n", "# Upgrading to CNS 4.1.0\n"):
        assert len(stale_pins(text, root)) == 1, text
    assert stale_pins("### CNS `v4.4.0`\n", root) == []
    assert undated_claims("## 1004 passed\n"), "a count in a heading needs an anchor too"


def test_rule_1_a_history_marker_covers_only_its_own_sentence(tmp_path):
    root = _pins(tmp_path)
    for text in (
        "- History (2026-11-18): run with CNS `v4.0.0`. CNS is now pinned at `v4.1.0`.\n",
        "- History (2026-11-18): run with CNS `v4.0.0`.\n  Today CNS is pinned at `v4.1.0`.\n",
        "History (2026-11-28): CNS `v4.0.0` was used. now CNS is at `v4.1.0`.\n",
        "History (2026-11-28): CNS `v4.0.0` was used. 2 jobs use CNS `v4.1.0`.\n",
    ):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "`v4.1.0`" in problems[0], text
    assert stale_pins("History (2026-11-28): CNS `v4.0.0` was used. CNS `v4.4.0` is the pin.\n", root) == []


def test_rule_1_under_a_history_heading_only_a_dated_line_is_history(tmp_path):
    root = _pins(tmp_path)
    for text in (
        "## Pin history\n\nCurrent pins: CNS `v4.1.0`.\n",
        "## Changelog\n\n| Repo | Pin |\n|---|---|\n| CNS | `v4.1.0` |\n",
        "## Pin history\n\n- 2026-11-20: CNS `v4.0.0`.\n\n**Current pins**\n\nCNS `v4.1.0`.\n",
        "## History\n\nOn 2026-11-20 the move\nto CNS `v4.1.0` was made.\n",
    ):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "`v4.1.0`" in problems[0], text
    for text in (
        "## Changelog\n\n| 2026-11-20 | CNS | `v4.1.0` |\n",
        "## History\n\n- 2026-11-20: CNS moved to `v4.1.0`.\n",
    ):
        assert stale_pins(text, root) == [], text


def test_rule_1_a_history_date_may_not_be_in_the_future(tmp_path):
    root = _pins(tmp_path)
    today = datetime.now(UTC).date()
    tomorrow = date.fromordinal(today.toordinal() + 1).isoformat()
    for text in (
        "History (2099-01-01): CNS `v4.1.0`.\n",
        f"History ({tomorrow}): CNS `v4.1.0`.\n",
        "## History\n\n- 2099-01-01: CNS `v4.1.0`.\n",
    ):
        assert len(stale_pins(text, root)) == 1, text
    assert stale_pins(f"History ({today.isoformat()}): CNS `v4.1.0`.\n", root) == []


def test_rule_2_an_at_commit_anchor_needs_a_hex_letter_or_backticks():
    assert undated_claims("1004 passed at 1000000 rps.\n"), "a plain number after 'at' is not a commit"
    for anchor in ("at cf80f1b", "at `6d6122d`", "at `1000000`"):
        assert undated_claims(f"1004 passed, measured {anchor}.\n") == [], anchor


def test_the_guard_reads_the_expected_pins_from_pyproject(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = []\n[project.optional-dependencies]\n'
        'cns = ["cns @ git+https://github.com/wking53214/CNS.git@v9.9.9"]\n'
        'other = ["requests>=2"]\n'
    )
    assert declared_pins(tmp_path) == {("cns", "v9.9.9")}
    assert actual_pins(tmp_path)["cns"] == {"v9.9.9": {"pyproject.toml"}}
    assert stale_pins("CNS `v9.9.9` signs.\n", tmp_path) == []


# Review 5: correct measurement edits that name this repository's commits, and triggers no test pinned down.


def test_rule_1_a_dated_measurement_naming_this_repositorys_commit_passes(tmp_path):
    root = _pins(tmp_path)
    for text in (
        (
            "On 2026-12-13 the full suite, with CNS `v4.4.0` from the cns extra, was re-run on Python 3.13 as root "
            "with every require flag set, and the tests directory has not changed since `a7fc9c1`.\n"
        ),
        (
            "| Date | Commit | Stack | Result |\n|---|---|---|---|\n"
            "| 2026-12-13 | `a7fc9c1` | CNS `v4.4.0`, Enforcer `e4d5688` | 2044 passed |\n"
        ),
        "| `a7fc9c1` | 2026-12-13 | with CNS | 2044 passed |\n",
    ):
        assert stale_pins(text, root) == [], text
    problems = stale_pins("Enforcer, for every release that leaves the gate, is pinned at `3ff6a56` in the extra.\n", root)
    assert len(problems) == 1 and "states Enforcer at `3ff6a56`" in problems[0], "a pin word has no distance limit"
    problems = stale_pins("| Enforcer | the authority that decides every release at the gate | `3ff6a56` |\n", root)
    assert len(problems) == 1, "a commit after the name in a row has no distance limit"


def test_rule_1_each_bare_version_trigger_works_alone(tmp_path):
    root = _pins(tmp_path)
    for text in ("The contract layer is CNS, pinned to 4.1.0 since the move.\n", "CNS ships as `4.1.0` here.\n"):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "states CNS at `4.1.0`" in problems[0], text
    assert stale_pins("CNS ships as 4.1.0 here.\n", root) == [], "no backticks, pin word or name right before it"


def test_rule_1_a_table_row_is_one_sentence_and_code_lines_are_not_a_paragraph(tmp_path):
    root = _pins(tmp_path)
    problems = stale_pins("| CNS | Signs digests. Commit `3ff6a56` is what it uses. |\n", root)
    assert len(problems) == 1 and "states CNS at `3ff6a56`" in problems[0]
    assert stale_pins("```\nCNS signs\npinned at v4.1.0\n```\n", root) == [], "no sibling on that code line"


def test_rule_1_i_e_and_e_g_do_not_end_a_history_sentence(tmp_path):
    root = _pins(tmp_path)
    for text in (
        "History (2026-11-20): the cns job ran the old pin (i.e. CNS `v4.0.0`) and passed.\n",
        "History (2026-11-28): CNS `v4.0.0` was used, e.g. with the Enforcer commit `3ff6a56` of that day.\n",
    ):
        assert stale_pins(text, root) == [], text
    problems = stale_pins("History (2026-11-20): the old pin (i.e. CNS `v4.0.0`) passed. CNS `v4.1.0` is used.\n", root)
    assert len(problems) == 1 and "`v4.1.0`" in problems[0]


def test_rule_1_etc_still_ends_a_history_sentence(tmp_path):
    root = _pins(tmp_path)
    for text in (
        "History (2026-11-20): the run covered CNS `v4.0.0`, the dock, the gate, etc. CNS is pinned at `v4.1.0`.\n",
        "- History (2026-11-20): the cns-3 job, the cns job, etc. Today CNS is pinned at `v4.1.0`.\n",
        "History (2026-11-20): the run covered CNS `v4.0.0`, the dock, etc.\nCNS is pinned at `v4.1.0`.\n",
    ):
        problems = stale_pins(text, root)
        assert len(problems) == 1 and "`v4.1.0`" in problems[0], text
