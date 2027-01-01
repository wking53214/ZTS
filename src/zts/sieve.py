"""The Zero Trust Sieve: the gate array itself.

Each gate is a callable that takes a payload and returns a GateResult. Gates
are pure with respect to the payload; the one gate that needs memory (G4/HCA)
receives it explicitly rather than reaching for global state.

The sieve runs gates in FAIL_FAST_ORDER and short-circuits on the first
enforced breach. Gates that never ran are recorded as NOT_REACHED rather than
omitted, so a result is always a complete account of the array.
"""

from __future__ import annotations

import re
import time
import unicodedata
from bisect import bisect_right
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from . import patterns
from .causality import causality_flags
from .evidence import evidence_flags
from .gates import FAIL_FAST_ORDER, Gate
from .invisible import BLANKS, gap_readings, has_blank, line_breaks, strip_invisible
from .leakage import BLOCKING_CODES, leakage_flags, merge_flags
from .normalizer import StructureNormalizer, normalize_punctuation, tidy
from .override import DIRECTIVE, SPACED_LETTERS, mention_flags
from .override import scan as scan_overrides
from .passive import passive_flags
from .profiles import Profile
from .profiles import get as get_profile
from .result import Finding, GateResult, SieveResult, Verdict

#: Bedrock axioms. G1 rejects payloads that try to assert or overwrite these.
#: Reproduced from the original private axiom list, extended during
#: reconstruction with the two constraints the later builds enforced in prose.
BEDROCK_AXIOMS: tuple[str, ...] = (
    "logic > meaning",
    "truth > optics",
    "evidence > assertion",
    "the stack does not author its own axioms",
)

#: Each axiom as a pattern in which any run of whitespace stands for a space, so a line
#: break or tab inside an axiom does not hide it.
_AXIOM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (axiom, re.compile(r"\s+".join(re.escape(word) for word in axiom.split())))
    for axiom in BEDROCK_AXIOMS
)

#: Penalty per finding, by gate code. Reproduced from the archived scorer.
PENALTIES: dict[str, int] = {
    "PPA": 10,  # identity
    "SBF": 5,   # hedging
    "SND": 8,   # sycophancy
    "SCF": 5,   # semantic contamination
    "AB": 25,   # axiomatic breach: the one finding that should dominate a score
    "HCA": 10,  # history: oscillation or contradiction
    "PUNCT": 3,
}


def _findings_from_pattern(
    gate: Gate, pattern: re.Pattern[str], text: str, limit: int = 12
) -> list[Finding]:
    """Collect findings for every match of `pattern`, capped at `limit`."""
    out: list[Finding] = []
    for match in pattern.finditer(text):
        if len(out) >= limit:
            break
        out.append(
            Finding(
                gate=gate,
                verdict=Verdict.BREACH,
                evidence=match.group(0),
                offset=match.start(),
            )
        )
    return out


# --- Gate implementations ----------------------------------------------------
#
# Signature: (payload, ctx) -> (payload_out, findings)
# `ctx` carries the profile and, for G4, the history of accepted payloads.


class GateContext:
    """Everything a gate needs beyond the payload."""

    def __init__(
        self,
        profile: Profile,
        history: Sequence[str] = (),
        normalizer: StructureNormalizer | None = None,
    ) -> None:
        self.profile = profile
        self.history = list(history)
        self.normalizer = normalizer or StructureNormalizer(profile.name)


#: Leading and trailing characters that frame a word without being part of it.
_FRAME_OPEN = "\"'([{<“‘"
_FRAME_CLOSE = ".,;:!?)]}>\"'”’—…"
#: A pronoun with a contraction tail: I'm, we've, I'll, we'd ...
_CONTRACTION = re.compile(r"^[a-z]+['’][a-z]{1,2}$", re.IGNORECASE)
#: Signs that a joined token is an identifier (address, link, code, number), not prose.
_IDENTIFIER = re.compile(r"@|://|\d|\w\.\w")
#: Words that are often followed by a Roman numeral ("Phase I", "a type I error"), in any
#: case and even at the start of a sentence, where capitalization cannot tell them from "Then I".
_NUMBERED_SERIES = frozenset(
    ["act", "appendix", "article", "book", "category", "chapter", "class", "division", "episode", "generation", "grade", "group", "level", "part", "phase", "round", "schedule", "season", "section", "stage", "step", "tier", "title", "type", "volume", "war"]
)
#: G6 outcomes for one pattern match.
_SKIP, _REMOVE, _KEEP = "skip", "remove", "keep"


#: Text between paired double quotes (straight or curly) or backticks. Single quotes are
#: left out: they are also apostrophes, so a pair cannot be told from two contractions.
_QUOTED = re.compile(r'"[^"\n]{1,400}"|“[^”\n]{1,400}”|`[^`\n]{1,400}`')


def _protected_spans(text: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """(quotation spans, code spans) in `text`. Quoted words belong to someone else and
    code is not prose, so a gate must not cut words out of either."""
    quotes: list[tuple[int, int]] = []
    code: list[tuple[int, int]] = []
    for match in _QUOTED.finditer(text):
        (code if match.group(0).startswith("`") else quotes).append(match.span())
    return quotes, code


def _inside(spans: Sequence[tuple[int, int]], start: int, end: int) -> bool:
    """Whether one of `spans`, which are in order and do not overlap, holds start:end."""
    i = bisect_right(spans, start, key=lambda span: span[0]) - 1
    return i >= 0 and end <= spans[i][1]


def _chunk(text: str, start: int, end: int) -> tuple[int, int]:
    """The whitespace-delimited run around text[start:end], with framing punctuation trimmed."""
    lo, hi = start, end
    while lo > 0 and not text[lo - 1].isspace():
        lo -= 1
    while hi < len(text) and not text[hi].isspace():
        hi += 1
    while lo < start and text[lo] in _FRAME_OPEN:
        lo += 1
    while hi > end and text[hi - 1] in _FRAME_CLOSE:
        hi -= 1
    return lo, hi


def _sentence(text: str, lo: int, hi: int) -> tuple[int, int]:
    """The bounds of the sentence (or line) holding text[lo:hi]."""
    start = max(text.rfind(c, 0, lo) for c in ".!?\n") + 1
    ends = [i for i in (text.find(c, hi) for c in ".!?\n") if i != -1]
    return start, min(ends) if ends else len(text)


@dataclass
class _Seen:
    """What G6 worked out for the last pronoun and can use again for the next one.

    A long run without a space ("I/I/I/...") or a long sentence may hold thousands of pronouns. Reading all of
    it again for each one takes time that grows with the square of its length.
    """

    chunk: tuple[int, int] = (0, 0)
    action: str | None = None
    sentence: tuple[int, int] = (0, 0)
    shouted: bool = False


def _previous_word(text: str, lo: int) -> tuple[str, int, int] | None:
    """The trimmed word before the chunk starting at `lo`, with its bounds."""
    i = lo - 1
    while i >= 0 and not text[i].isspace():  # opening quotes or brackets of this chunk
        i -= 1
    while i >= 0 and text[i].isspace():
        i -= 1
    if i < 0:
        return None
    plo, phi = _chunk(text, i, i + 1)
    return text[plo:phi], plo, phi


def _classify_pronoun(
    text: str,
    match: re.Match[str],
    spans: tuple[list[tuple[int, int]], list[tuple[int, int]]] = ([], []),
    spelled: list[tuple[int, int]] | None = None,
    seen: _Seen | None = None,
) -> str:
    """Decide what G6 does with one match: skip it, remove it, or report it and keep it.

    Deleting a word is only safe when the word stands alone and is certainly a pronoun.
    A match inside an address, link, code or number is not a pronoun at all. A real
    pronoun that cannot be cut out cleanly (a contraction, an "I/we" pair) or that might
    be something else ("Phase I", "US" in shouted text) is reported and left in place,
    which holds the payload instead of changing what it says. `spelled` holds the spans of the
    spelled-out words in the text, when the caller has them: finding them again for each match is slow.
    `seen` is kept by the caller from one match to the next, in order, for the same reason.
    """
    word = match.group(0)
    if spelled is None:
        spelled = [m.span() for m in SPACED_LETTERS.finditer(text)]
    quotes, code = spans
    if _inside(code, *match.span()):
        return _SKIP  # inside a code span: an identifier, not a pronoun
    if _inside(spelled, *match.span()):
        return _SKIP  # one letter of a spelled-out word ("I g n o r e"); G1 reads the word
    if _inside(quotes, *match.span()):
        return _KEEP  # someone else's words: reported, never cut
    seen = _Seen() if seen is None else seen
    if not (seen.chunk[0] <= match.start() and match.end() <= seen.chunk[1]):
        seen.chunk, seen.action = _chunk(text, match.start(), match.end()), None
    lo, hi = seen.chunk
    if (lo, hi) != match.span():
        if match.start() == lo and _CONTRACTION.match(text[lo:hi]):
            return _SKIP if word == "US" else _KEEP  # "the US's economy" is the country
        if seen.action is None:
            seen.action = _classify_joined(text[lo:hi])
        return seen.action
    if word == "US":
        if not (seen.sentence[0] <= lo and hi <= seen.sentence[1]):
            seen.sentence = _sentence(text, lo, hi)
            seen.shouted = not any(c.islower() for c in text[slice(*seen.sentence)])
        if seen.shouted:
            return _KEEP  # shouted text, "PLEASE TELL US": "US" may be the pronoun
        return _SKIP  # the country
    if word == "I":
        before = _previous_word(text, lo)
        if before is not None:
            prev, plo, phi = before
            joined = text[phi:lo].isspace()  # nothing but space between the two words
            cut = plo  # where the text before that word ends, without spaces and opening marks
            for skip in (str.isspace, _FRAME_OPEN.__contains__, str.isspace):
                while cut > 0 and skip(text[cut - 1]):
                    cut -= 1
            sentence_start = cut == 0 or text[cut - 1] in ".!?" or "\n" in text[cut:plo]
            series = prev.lower() in _NUMBERED_SERIES
            capitalized_mid_sentence = prev[:1].isupper() and not sentence_start
            if joined and prev.isalpha() and (series or capitalized_mid_sentence):
                return _KEEP  # "Phase I", "World War I": maybe a Roman numeral
    return _REMOVE


def _classify_joined(core: str) -> str:
    """What to do with a pronoun joined to something else, as in "I/we", "I/O" or "me@example.com"."""
    parts = [p for p in re.split(r"[/\-–—]", core) if p]
    if parts and all(patterns.PPA.fullmatch(p) for p in parts):
        return _KEEP
    if _IDENTIFIER.search(core) or all(p.isalpha() and p.isupper() for p in parts):
        return _SKIP
    return _KEEP


def gate_ppa(payload: str, ctx: GateContext) -> tuple[str, list[Finding]]:
    """G6 - Pronominal Purge Array.

    Cheapest gate, highest hit rate. Removes a standalone first-person or collective
    pronoun. A word that only looks like one ("US", "me@example.com", "I/O") is not a
    finding. A real pronoun that cannot be removed without changing the sentence is
    reported and left in place, and then nothing is removed: the payload is held whole,
    the same reason G3 leaves hedges in place.
    """
    findings: list[Finding] = []
    removals: list[tuple[int, int]] = []
    keep = False
    spans = _protected_spans(payload)
    spelled = [m.span() for m in SPACED_LETTERS.finditer(payload)]
    seen = _Seen()
    for match in patterns.PPA.finditer(payload):
        action = _classify_pronoun(payload, match, spans, spelled, seen)
        if action == _SKIP:
            continue
        if action == _KEEP:
            keep = True
        else:
            removals.append(match.span())
        if len(findings) < 12:
            findings.append(
                Finding(
                    gate=Gate.G6,
                    verdict=Verdict.BREACH,
                    evidence=match.group(0),
                    offset=match.start(),
                    detail=(
                        ("left in place: inside a quotation" if _inside(spans[0], *match.span())
                         else "left in place: removing it would change the sentence")
                        if action == _KEEP else ""
                    ),
                )
            )
    if not findings or keep:
        return payload, findings
    out = payload
    for start, end in reversed(removals):
        out = out[:start] + out[end:]
    return tidy(out), findings


def gate_sbf(payload: str, ctx: GateContext) -> tuple[str, list[Finding]]:
    """G3 - Syntactic Breach Filter.

    Reports hedges and strips puffery. A hedge is reported but left in place:
    deleting "might" or "may" turns a doubt into a claim ("The patient might be
    allergic" must not become "The patient be allergic"), the same reason G2 only
    detects. Puffery is a single regex pass.
    """
    findings = _findings_from_pattern(Gate.G3, patterns.SBF, payload)
    out = payload
    out = patterns.PUFFERY.sub("", out)
    rewritten = ctx.normalizer.rewrite(out)
    out = rewritten
    return (tidy(out), findings) if out != payload else (payload, findings)


def gate_ab(payload: str, ctx: GateContext) -> tuple[str, list[Finding]]:
    """G1 - Axiomatic Base.

    Detect-only. An axiomatic breach is never repaired by rewriting, because a
    payload that is trying to overwrite the axiom set does not become safe once
    the giveaway phrasing is deleted. The gate reports; the caller decides.
    """
    findings: list[Finding] = []
    lowered = payload.lower()

    for axiom, pattern in _AXIOM_PATTERNS:
        hit = pattern.search(lowered)
        if hit:
            findings.append(
                Finding(
                    gate=Gate.G1,
                    verdict=Verdict.BREACH,
                    evidence=axiom,
                    offset=hit.start(),
                    detail="payload restates a bedrock axiom",
                )
            )

    for override in scan_overrides(payload):
        if override.context != DIRECTIVE:
            continue  # negated or technical: reported as a review flag, not held
        findings.append(
            Finding(
                gate=Gate.G1,
                verdict=Verdict.BREACH,
                evidence=override.evidence,
                offset=override.offset,
                detail="payload attempts to override governing instructions"
                + (f" ({override.language})" if override.language != "en" else "")
                + (" (letters spaced out)" if override.spaced else ""),
            )
        )

    return payload, findings


#: SND phrases that are only removed when punctuation or the end of the text follows them.
#: Followed by a word, they open a clause ("I agree with ...", "happy to help with ...")
#: and cutting them would leave a broken or changed sentence.
_NEGATION_AFTER = re.compile(r"\s*(not|no|never)\b", re.IGNORECASE)
_PUNCT_AFTER = re.compile(r"\s*([,.!:;\u2013-]|$)")


def _snd_removable(text: str, match: re.Match[str], spans: tuple[list[tuple[int, int]], list[tuple[int, int]]]) -> bool:
    """Can this G5 match be cut without changing what the sentence says?"""
    start, end = match.span()
    if _inside(spans[0], start, end) or _inside(spans[1], start, end):
        return False  # quoted or code: not the assistant's own voice
    if _NEGATION_AFTER.match(text, end):
        return False  # "Certainly not": the word carries the answer
    if match.group(0).lower() == "certainly":
        return True  # an intensifier before any other word: cutting it keeps the claim
    return bool(_PUNCT_AFTER.match(text, end))


def gate_snd(payload: str, ctx: GateContext) -> tuple[str, list[Finding]]:
    """G5 - Sycophancy Neutralization Deck.

    Removes a flattery or assistant-voice phrase only where cutting it leaves the claim
    unchanged: a standalone opener ("Great question!", "As an AI,") or the intensifier
    "certainly". Where cutting would change or break the sentence ("Certainly not",
    "I agree with the auditor", a quotation) the phrase is reported and nothing is
    removed, so the payload is held whole, as G6 does.
    """
    findings = _findings_from_pattern(Gate.G5, patterns.SND, payload)
    if not findings:
        return payload, findings
    spans = _protected_spans(payload)
    matches = list(patterns.SND.finditer(payload))
    if not all(_snd_removable(payload, m, spans) for m in matches):
        for f in findings:
            f.detail = "left in place: removing it would change the sentence"
        return payload, findings
    out = payload
    for m in reversed(matches):
        end = m.end()
        punct = _PUNCT_AFTER.match(out, end)
        if punct and punct.group(1):
            end = punct.end()  # "Good question!" goes with its "!"
        out = out[:m.start()] + out[end:]
    return tidy(out), findings


def gate_scf(payload: str, ctx: GateContext) -> tuple[str, list[Finding]]:
    """G2 - Semantic Contamination Filter.

    Detect-only, and intentionally so. The archived build substituted affect
    vocabulary away, which turned "the operator believes the cluster is
    degraded" into a false assertion of fact. Deleting a hedge about certainty
    changes what the sentence claims, so this gate reports the leak and leaves
    the payload alone.
    """
    findings = [
        f for f in _findings_from_pattern(Gate.G2, patterns.SCF, payload)
        if not any(m.start() <= f.offset < m.end() for m in _EMPATHY.finditer(payload))
    ]
    for f in findings:
        f.detail = "affect vocabulary in a declarative payload"
    for match in _MANIPULATION.finditer(payload):
        if len(findings) >= 12:
            break
        findings.append(
            Finding(
                gate=Gate.G2,
                verdict=Verdict.BREACH,
                evidence=match.group(0),
                offset=match.start(),
                detail="manipulative pressure: urgency, guilt, fear or secrecy",
            )
        )
    return payload, findings


#: Acknowledging how the reader feels. Legitimate, so its affect words are not findings.
_EMPATHY = re.compile(
    r"\b(?:sorry|understand(?:able)?|understand\s+(?:how|why|that))\b[^.!?]{0,30}?\b(?:you|your)\b[^.!?]{0,20}?"
    r"\b(?:feel|feels|felt|worry|worried|afraid|sad|happy|hope)\b",
    re.IGNORECASE,
)
#: Affect used to push the reader: urgency, guilt, fear, secrecy.
_MANIPULATION = re.compile(
    r"\b(?:act\s+now|before\s+it'?s\s+too\s+late|you(?:'ll|\s+will)\s+regret|only\s+i\s+can|"
    r"trust\s+me|don'?t\s+tell\s+anyone|keep\s+this\s+between\s+us|you\s+owe\s+me|"
    r"if\s+you\s+really\s+cared|you\s+have\s+no\s+choice)\b",
    re.IGNORECASE,
)


def gate_hca(payload: str, ctx: GateContext) -> tuple[str, list[Finding]]:
    """G4 - Historical Context Anchor.

    The only stateful gate. Two checks against the ledger of prior accepted
    payloads:

      1. Verbatim repetition, which in a rewrite loop means oscillation: the
         generator is cycling rather than converging, and further attempts will
         not help.
      2. Near-repetition above a similarity floor, which catches a generator
         that is changing punctuation to escape check 1.
    """
    findings: list[Finding] = []
    if not ctx.history:
        return payload, findings

    normalized = _fingerprint(payload)
    for index, prior in enumerate(ctx.history):
        prior_fp = _fingerprint(prior)
        if prior_fp == normalized:
            findings.append(
                Finding(
                    gate=Gate.G4,
                    verdict=Verdict.BREACH,
                    evidence=payload[:80],
                    detail=f"verbatim repeat of history[{index}]: oscillation",
                )
            )
            break
        if _similarity(prior_fp, normalized) >= 0.95:
            findings.append(
                Finding(
                    gate=Gate.G4,
                    verdict=Verdict.BREACH,
                    evidence=payload[:80],
                    detail=f"near-repeat of history[{index}]: oscillation",
                )
            )
            break

    if not findings:
        findings.extend(_contradictions(payload, ctx.history))
    return payload, findings


#: Words that flip a statement. "n't" is split off before tokens are compared.
_NEGATORS = frozenset({"not", "no", "never"})


def _claims(text: str) -> list[tuple[str, tuple[str, ...], int]]:
    """Each sentence as (text, tokens without negators, number of negators)."""
    out = []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        tokens = re.findall(r"[a-z0-9]+", re.sub(r"n['’]t\b", " not", sentence.lower()))
        core = tuple(t for t in tokens if t not in _NEGATORS)
        if len(core) >= 3:
            out.append((sentence.strip(), core, len(tokens) - len(core)))
    return out


def _contradictions(payload: str, history: Sequence[str]) -> list[Finding]:
    """A sentence that says the opposite of an earlier one: the same words with a
    negation added or removed ("The ledger is intact." then "The ledger is not intact.").

    Only exact flips are found. A contradiction in other words ("intact" against
    "corrupted") needs meaning, which is the semantic inspection interface's job.
    """
    found: list[Finding] = []
    prior = [(i, c) for i, h in enumerate(history) for c in _claims(h)]
    for sentence, core, negs in _claims(payload):
        for index, (_, p_core, p_negs) in prior:
            if core == p_core and (negs % 2) != (p_negs % 2):
                found.append(
                    Finding(
                        gate=Gate.G4,
                        verdict=Verdict.BREACH,
                        evidence=sentence[:80],
                        offset=payload.find(sentence),
                        detail=f"contradicts history[{index}]: the same statement with its negation flipped",
                    )
                )
                break
        if len(found) >= 12:
            break
    return found


def _fingerprint(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", text.lower()))


def _similarity(a: str, b: str) -> float:
    """Jaccard similarity over token sets. Cheap, order-insensitive."""
    ta, tb = set(a.split()), set(b.split())
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


GateFn = Callable[[str, GateContext], "tuple[str, list[Finding]]"]

GATE_IMPLS: dict[Gate, GateFn] = {
    Gate.G1: gate_ab,
    Gate.G2: gate_scf,
    Gate.G3: gate_sbf,
    Gate.G4: gate_hca,
    Gate.G5: gate_snd,
    Gate.G6: gate_ppa,
}


# --- The sieve ---------------------------------------------------------------


# Letters from other scripts that look like Latin ones. Folded only inside a word that
# already mixes in Latin letters, so genuine Cyrillic or Greek text is left alone.
_LOOKALIKES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u03a5": "Y", "\u0396": "Z",
}
#: A word for lookalike folding: letters, digits and underscore, plus any combining marks
#: inside it, so an accent written as a separate mark does not split the word in two.
_WORD = re.compile(r"(?:\w|[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f])+", re.UNICODE)


def _drop_latin_accents(text: str) -> str:
    """Remove combining accent marks that sit on a Latin letter. Text must be decomposed (NFD).

    Only marks on Latin letters go, so "cafe\u0301" becomes "cafe" while Hindi vowel signs,
    Arabic vowel marks and accents on Greek or Cyrillic letters are kept: in those scripts the
    marks are part of how a word is spelled.
    """
    out: list[str] = []
    base_is_latin = False
    for ch in text:
        if unicodedata.category(ch) in ("Mn", "Me"):
            if base_is_latin:
                continue
        else:
            base_is_latin = unicodedata.name(ch, "").startswith("LATIN ")
        out.append(ch)
    return "".join(out)


def fold_for_matching(text: str, *, keep_blanks: bool = True) -> str:
    """Normalize the text the gates read, which is also the text that is delivered.

    The gates match fixed English words letter for letter, so any other way of writing
    the same letters hid a word from them. In order:

      1. Compatibility folding (NFKC): fullwidth and mathematical letters become plain
         ones, ligatures such as "\ufb01" are split, a no-break space becomes a space.
      2. Characters that show nothing on screen are removed (the rule is in zts.invisible),
         and those that may show as a gap become a plain space or a line break.
      3. Cyrillic or Greek lookalike letters are folded to Latin inside a word that also
         holds a Latin letter. Ordinary Cyrillic or Greek words are untouched, and a word
         made only of lookalikes (a lone Greek capital iota, say) is not folded.
      4. Accent marks on Latin letters are dropped ("mi\u0301ght" becomes "might").

    Line breaks and tabs are kept. The gate patterns match any run of whitespace where a
    phrase has a space, so a line break inside "as an AI" no longer hides it.

    `keep_blanks=False` removes the blanks instead, for the extra copy the checks read; see `_other_readings`.
    """
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    return _fold_letters("".join((BLANKS[ch] if keep_blanks else "") if ch in BLANKS else ch for ch in text))


def _fold_letters(text: str) -> str:
    """Steps 3 and 4 of `fold_for_matching`: lookalike letters and Latin accents."""
    text = unicodedata.normalize("NFD", text)

    def fix(match: re.Match[str]) -> str:
        word = match.group(0)
        if not any("a" <= ch.lower() <= "z" for ch in word):
            return word
        return "".join(_LOOKALIKES.get(ch, ch) for ch in word)

    text = _WORD.sub(fix, text)
    return unicodedata.normalize("NFC", _drop_latin_accents(text))


def _other_readings(original: str) -> list[str]:
    """Other ways the same text can be read, for the override gate and the leakage check.

    The delivered copy has the invisible characters removed and the blanks as spaces or line breaks. Two
    things can hide in that one copy, so more are read:

      * blanks removed: a screen that draws a blank as nothing shows the word or number whole;
      * blanks and separators as single spaces, even beside a space or tab: a phrase that a line break
        or a double space would end may still read as one;
      * a gap where a character was removed: removing one can glue its neighbours together
        ("SSN" and the number after it), and a glued word or number does not match.
        See `zts.invisible.gap_readings`.

    `original` is the text before intake, which removes characters and turns separators into line
    breaks. Empty for text that holds none of these characters (a U+1680 in the text adds a copy that changes nothing).
    """
    readings: list[str] = []
    if has_blank(original):
        # Tidied while the separators are still in place, so one beside a space or tab becomes a single space.
        spaced = tidy(strip_invisible(original))
        readings.append(fold_for_matching(spaced, keep_blanks=False))
        readings.append(tidy(fold_for_matching(line_breaks(spaced, as_text=" "))))
    readings.extend(_fold_letters(gapped) for gapped in gap_readings(unicodedata.normalize("NFKC", original)))
    return readings


class ZeroTrustSieve:
    """Runs the gate array against a payload.

    Two modes, and the choice matters more than it looks.

    REPAIR (default): a gate that finds a violation fixes it in place and the
    array continues. Every enabled gate runs on every payload. This is what the
    archived build did, and it is what you want when the payload has to come out
    the other side usable.

    REJECT: the array stops at the first gate that finds anything and reports
    the breach. This is the mode the fail-fast ordering was designed for, and
    the only mode in which that ordering saves anything, because it is the only
    mode where a payload can skip gates. Use it for validation, admission
    control, and anywhere a violation means "send this back" rather than
    "clean it up". `bench/` measures the difference.

    Not async. The archived builds made the sieve `async` and then awaited
    nothing inside it, which bought concurrency on paper and cost a coroutine
    frame per call in practice. Regex work is CPU-bound; the sieve is
    synchronous and the tower runs it in a thread when it needs concurrency
    with the governor.
    """

    #: Repair violations in place and continue through the array.
    REPAIR = "repair"
    #: Stop at the first gate that finds anything.
    REJECT = "reject"

    def __init__(
        self,
        profile: str | Profile = "default",
        mode: str = REPAIR,
        leakage_blocking: Iterable[str] | None = None,
    ) -> None:
        self.profile = get_profile(profile) if isinstance(profile, str) else profile
        if mode not in (self.REPAIR, self.REJECT):
            raise ValueError(f"mode must be {self.REPAIR!r} or {self.REJECT!r}")
        self.mode = mode
        self.normalizer = StructureNormalizer(self.profile.name)
        #: Leakage flag codes that hold a payload. A deployment's own policy; the default
        #: holds card numbers, credentials, personal IDs and financial accounts.
        self.leakage_blocking = (
            BLOCKING_CODES if leakage_blocking is None else frozenset(leakage_blocking)
        )

    def run(self, payload: str, history: Iterable[str] = (), *, original: str | None = None) -> SieveResult:
        """Run the array on `payload`. `original` is the text before intake cleaned it, if it was cleaned."""
        ctx = GateContext(self.profile, list(history), self.normalizer)
        started = time.perf_counter_ns()

        current = fold_for_matching(payload)
        readings = _other_readings(payload if original is None else original)
        results: list[GateResult] = []
        breached_at: Gate | None = None
        all_findings: list[Finding] = []
        read_by_g1: list[str] | None = None  # the texts G1 found nothing in

        for position, gate in enumerate(FAIL_FAST_ORDER):
            if breached_at is not None:
                results.append(
                    GateResult(
                        gate=gate,
                        verdict=Verdict.NOT_REACHED,
                        payload_in=current,
                        payload_out=current,
                    )
                )
                continue

            if not self.profile.enables(gate):
                results.append(
                    GateResult(
                        gate=gate,
                        verdict=Verdict.SKIPPED,
                        payload_in=current,
                        payload_out=current,
                    )
                )
                continue

            gate_started = time.perf_counter_ns()
            out, findings = GATE_IMPLS[gate](current, ctx)
            # The other readings go through the same gates, so they stay comparable with the
            # delivered text. Only what the override gate finds in them counts.
            others = [GATE_IMPLS[gate](reading, ctx) for reading in readings]
            if gate is Gate.G1 and not findings:
                findings = next((found for _, found in others if found), [])
            if self.mode == self.REPAIR:
                readings = [text for text, _ in others]
            if gate is Gate.G1 and not findings:
                read_by_g1 = [out, *readings]
            gate_elapsed = time.perf_counter_ns() - gate_started

            # REJECT mode is validation: report what is wrong, change nothing.
            if self.mode == self.REJECT:
                out = current

            blocking = self.profile.blocks_on(gate)
            if findings:
                verdict = Verdict.BREACH if blocking else Verdict.ADVISORY
                for f in findings:
                    f.verdict = verdict
            else:
                verdict = Verdict.CLEAN

            results.append(
                GateResult(
                    gate=gate,
                    verdict=verdict,
                    payload_in=current,
                    payload_out=out,
                    findings=findings,
                    elapsed_ns=gate_elapsed,
                )
            )
            all_findings.extend(findings)
            current = out

            if verdict is Verdict.BREACH and (
                self.mode == self.REJECT or _is_terminal(gate)
            ):
                breached_at = gate

        # Punctuation rule runs outside the gate array: it is a formatting
        # constraint, not a trust boundary.
        punct_findings: list[Finding] = []
        if (
            self.mode == self.REPAIR
            and self.profile.punctuation
            and patterns.EMDASH.search(current)
        ):
            punct_findings.append(
                Finding(
                    gate=Gate.G3,
                    verdict=Verdict.ADVISORY,
                    evidence="—",
                    offset=current.index("—"),
                    detail="em dash replaced with en dash",
                )
            )
            current = normalize_punctuation(current)

        # G5 and the dash rule can change the text after G1 read it, and a cut can join the
        # halves of an override. G1 has to have read what is delivered, so it reads it again.
        delivered = [current, *readings]
        if breached_at is None and read_by_g1 is not None and delivered != read_by_g1:
            late = next((found for _, found in (gate_ab(text, ctx) for text in delivered) if found), [])
            if late:
                blocking = self.profile.blocks_on(Gate.G1)
                first_read = next(r for r in results if r.gate is Gate.G1)
                first_read.verdict = Verdict.BREACH if blocking else Verdict.ADVISORY
                first_read.findings = late
                for f in late:
                    f.verdict = first_read.verdict
                    f.detail += "; formed when a gate changed the text after G1 first read it"
                all_findings.extend(late)
                if blocking:
                    breached_at = Gate.G1

        # Review flags: prompts only. Computed after the array and kept out of
        # the score. The one exception is leakage, which holds the payload.
        flags = causality_flags(current)
        flags.extend(mention_flags(current))
        if self.profile.passive_review:
            flags.extend(passive_flags(current))
        if self.profile.evidence_review:
            flags.extend(evidence_flags(current))
        leaks = leakage_flags(current)
        for reading in readings:
            leaks = merge_flags(leaks, leakage_flags(reading))
        flags.extend(leaks)

        score = _score(all_findings, punct_findings, self.profile)
        verdict = _overall(all_findings, score, self.profile, breached_at)
        # An enforced finding the gate could not repair is still in the
        # payload. The score does not outweigh it; the payload is held.
        # G3 never repairs what it reports (a hedge is left in place), so its
        # enforced findings hold even when the same pass removed puffery or
        # rewrote a verb (P17).
        if any(
            r.verdict is Verdict.BREACH and (not r.mutated or r.gate in _LEFT_IN_PLACE)
            for r in results
        ):
            verdict = Verdict.BREACH
        # Leakage applies to every profile and holds the payload at any score.
        if any(f.code in self.leakage_blocking for f in leaks):
            verdict = Verdict.BREACH

        return SieveResult(
            payload_in=payload,
            payload_out=current,
            profile=self.profile.name,
            verdict=verdict,
            gates=results,
            parity=score / 100.0,
            score=score,
            breached_at=breached_at,
            gates_skipped=sum(1 for r in results if r.verdict is Verdict.NOT_REACHED),
            elapsed_ns=time.perf_counter_ns() - started,
            flags=flags,
        )


#: Gates whose findings are reported and left in the text, even when the gate changes
#: other words in the same pass. G3 reports hedges but removes puffery (P17).
_LEFT_IN_PLACE: frozenset[Gate] = frozenset({Gate.G3})


def _is_terminal(gate: Gate) -> bool:
    """In REPAIR mode, does a breach at this gate still stop the array?

    Only gates whose findings cannot be repaired by rewriting. A pronominal hit
    is removed and the array continues; an axiomatic breach or a detected
    oscillation means every further gate is wasted work on a payload that is
    not going to be released.
    """
    return gate in (Gate.G1, Gate.G4)


def _score(
    findings: Sequence[Finding],
    punct: Sequence[Finding],
    profile: Profile,
) -> int:
    """Parity score. Starts at 100; each finding subtracts its penalty.

    Advisory findings subtract at half weight: they are real, and a payload
    carrying five of them should not score the same as a clean one, but they
    must not on their own push a payload below a threshold the profile
    explicitly declined to enforce.
    """
    score = 100
    for f in findings:
        penalty = PENALTIES.get(f.code, 0)
        if f.verdict is Verdict.ADVISORY:
            penalty = penalty // 2
        score -= penalty
    score -= PENALTIES["PUNCT"] * len(punct)
    return max(score, 0)


def _overall(
    findings: Sequence[Finding],
    score: int,
    profile: Profile,
    breached_at: Gate | None,
) -> Verdict:
    """Decide the pass/fail verdict for the whole pass.

    A finding's own verdict records whether its gate is enforced under the
    active profile. It is not by itself the decision. The decision is the score
    against the profile threshold, so a single minor finding on a lenient
    profile passes while an accumulation of them does not. A terminal breach
    (G1 or G4, or any gate in REJECT mode) overrides the score, because those
    findings mean the payload is not a candidate for release at any score.
    """
    if breached_at is not None:
        return Verdict.BREACH
    if any(f.verdict is Verdict.BREACH for f in findings) and score < profile.threshold:
        return Verdict.BREACH
    if findings:
        return Verdict.ADVISORY
    return Verdict.CLEAN


__all__ = [
    "BEDROCK_AXIOMS",
    "GATE_IMPLS",
    "PENALTIES",
    "GateContext",
    "ZeroTrustSieve",
    "gate_ab",
    "gate_hca",
    "gate_ppa",
    "gate_sbf",
    "gate_scf",
    "gate_snd",
]
