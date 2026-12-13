"""The README may not state a fact that has gone stale: sibling pins and undated test or CI claims.

Two rules, both read from the text of README.md with the standard library only (no network, no install):

Rule 1, pins. A pin is a reference to another wking53214 repository written next to its name: a 40-character
commit, a short commit (7 to 39 hex characters, in backticks or with at least one letter a-f) or a vX.Y.Z tag,
with a sibling repository's name earlier in the same sentence and at most 80 characters before it (anywhere
earlier in the sentence when "pin", "pins" or "pinned" is among the three words just before the ref). The ref
belongs to the nearest sibling name before it; this repository's own name ("ZTS", "this repository") is skipped
when looking, so "CNS, which ZTS pins at `v4.1.0`" is a claim about CNS. A ref with no sibling name in reach is
ignored (this repository's own commits are anchors, not pins). Every pin the README states as CURRENT must be
one this repository actually uses: a `github.com/wking53214/<repo>...@<ref>` in pyproject.toml,
requirements*.txt or .github/workflows/*.yml, or a workflow checkout `repository: wking53214/<repo>` with its
`ref:`. A short commit matches when a pinned full commit starts with it. A tag and its commit count as the same
pin when KNOWN_TAG_COMMITS records them (tags cannot be resolved offline).

A mention is HISTORY, and is not checked, only when it is marked as such in one of two ways:
  (a) it sits under a heading whose whole text is "Changelog", "History" or "Pin history" (any case), or
  (b) its sentence, or the list item it is in, begins with the marker "History (YYYY-MM-DD):", where the date
      is a real calendar date (HISTORY_MARKER).
Everything else is CURRENT, however it is worded: past tense, a date in the paragraph or "the pin then" does
not exempt a ref. So "History (2026-11-28): the CNS pin moved from `v4.1.0` to `v4.4.0`." is history, and
"On 2026-11-28 CNS was pinned at `v4.1.0`." is a current claim that fails while the pin is `v4.4.0`.

Rule 2, counts and CI status. A test count ("1,181 passed", "40 skip", "3 failures") or a CI status claim
("CI is green", "the build is red", "all tests pass", "passed every job") must have an anchor in the same
paragraph, list item or code block: an ISO date (as in "EXECUTED 2026-11-18" or "as of 2026-12-10"), a commit
("at `6d6122d`") or a specific CI run ("run 48590555306", at least 9 digits as GitHub Actions run ids are, or an
`actions/runs/<id>` link). A number with no anchor is true for one commit and false soon after. A fenced code
block is one unit: a date anywhere in it anchors every count line in that block, and nothing outside it.

A failure names the README line, what it states, what the repository pins, and how to fix it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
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
    "CNS": {"v4.4.0": "3c3321710eba7549bd13ee4c7e227399e4021722"},
}

MAX_TIE = 80
HEX40 = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(r"(?<![\w/.-])(?:`(?P<tick>[0-9a-f]{7,40})`|(?P<hex>[0-9a-f]{7,40})|(?P<tag>v\d+\.\d+\.\d+))(?![\w-])")
PIN_WORD = re.compile(r"\bpin(?:s|ned)?\b(?:\W+\w+){0,3}\W*$", re.IGNORECASE)
HISTORY_HEADING = re.compile(r"changelog|history|pin history", re.IGNORECASE)  # the whole heading text
HISTORY_MARKER = re.compile(r"History \((\d{4}-\d\d-\d\d)\):")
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
    r"|\bat\s+`?[0-9a-f]{7,40}`?(?![\w])"  # a commit: at `6d6122d`
    r"|actions/runs/\d+|\brun\s+\[?\d{9,}",  # a specific CI run: an Actions run id has 9 or more digits
    re.IGNORECASE,
)


@dataclass
class Unit:
    """A paragraph, list item, table row or fenced code block, with the line each character came from."""

    text: str
    lines: list[int]
    heading: str
    code: bool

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
        out.append(Unit(text, owners, heading, code))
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
        elif re.match(r"\s*(?:[-*+]|\d+\.)\s|\|", line):
            flush()
            buf.append((number, line))
        else:
            buf.append((number, line))
    flush(code=in_code)
    return out


def sentences(unit: Unit) -> list[tuple[int, int]]:
    """(start, end) offsets. Code is split by line; prose at . ! ? followed by space and a capital or symbol."""
    pattern = r"\n" if unit.code else r"(?<=[.!?])\s+(?=[A-Z`(*\[\"])"
    spans, start = [], 0
    for match in re.finditer(pattern, unit.text):
        spans.append((start, match.start()))
        start = match.end()
    spans.append((start, len(unit.text)))
    return spans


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


def marked_history(text: str) -> bool:
    """True when text (a sentence or a list item) begins with "History (YYYY-MM-DD):" and the date is real."""
    item = LIST_ITEM.match(text)
    match = HISTORY_MARKER.match(text, item.end() if item else 0)
    if not match:
        return False
    try:
        date.fromisoformat(match.group(1))
    except ValueError:
        return False
    return True


def mentions(markdown: str) -> list[Mention]:
    found = []
    for unit in units(markdown):
        under_history = bool(HISTORY_HEADING.fullmatch(unit.heading.strip()))
        item_marked = not unit.code and bool(LIST_ITEM.match(unit.text)) and marked_history(unit.text)
        for start, end in sentences(unit):
            sentence = unit.text[start:end]
            names = [n for n in NAME.finditer(sentence) if REPO_OF[n.group(0)] != HOST[0]]
            for ref in REF.finditer(sentence):
                value = ref.group("tick") or ref.group("hex") or ref.group("tag")
                if ref.group("hex") and not re.search(r"[a-f]", value):
                    continue  # a bare run of digits is a number, not a commit
                window = len(sentence) if PIN_WORD.search(sentence[: ref.start()]) else MAX_TIE
                before = [n for n in names if n.end() <= ref.start() and ref.start() - n.end() <= window]
                if not before:
                    continue  # no sibling in reach: this repository's own commit, or not a pin
                repo = REPO_OF[before[-1].group(0)]
                history = under_history or item_marked or marked_history(sentence)
                found.append(
                    Mention(unit.line_at(start + ref.start()), repo, value, history, " ".join(sentence.split()))
                )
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
    if ref.startswith("v"):
        return ref in accepted
    return any(HEX40.match(a) and a.startswith(ref) for a in accepted)


def stale_pins(markdown: str, root: Path) -> list[str]:
    pins = actual_pins(root)
    problems = []
    for m in mentions(markdown):
        if m.history:
            continue
        pinned = pins.get(m.repo.lower(), {})
        if matches(m.repo, m.ref, set(pinned)):
            continue
        where = "; ".join(f"{ref} ({', '.join(sorted(files))})" for ref, files in sorted(pinned.items()))
        uses = f"this repository pins {m.repo} at {where}" if where else f"this repository pins no {m.repo} at all"
        problems.append(
            f"README.md line {m.line}: states {m.repo} at `{m.ref}`, but {uses}.\n"
            f"    sentence: {m.sentence}\n"
            f"    fix: change `{m.ref}` to the current pin, or, if the sentence records the past, begin the sentence "
            f"or its list item with 'History (YYYY-MM-DD):', or move it under a heading named Changelog, History "
            f"or Pin history."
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


def test_the_check_sees_the_pins_this_repository_declares():
    """If the pin parsers find nothing, rule 1 would pass vacuously."""
    pins = actual_pins(ROOT)
    assert "v4.4.0" in pins["cns"] and "e4d5688e1564d91ded7d5337e93c0b734375d073" in pins["enforcer"]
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
        "- History (2026-11-18): a full run with CNS `v4.1.0`. It also used Enforcer commit `3ff6a56`.\n\n"
        "EXECUTED 2026-11-18. History (2026-11-18): the run with CNS `v4.1.0` in place of `v4.0.0`.\n\n"
        "## Changelog\n\nCNS `v2.0.0` replaces `v1.9.0`.\n\n"
        "## Pin history\n\nCNS `v4.3.0`.\n\n"
        "### history\n\nCNS `v4.2.0`.\n"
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
