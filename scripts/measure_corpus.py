"""Print false-positive and false-negative counts for a labelled corpus.

Usage: python scripts/measure_corpus.py [tests/corpus/labeled_v1.json]

A case is a false negative when it should be held and is not, and a false positive when
it should not be held and is. Results are for the corpus given; they say nothing about
traffic the corpus does not represent.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zts.result import Verdict
from zts.sieve import ZeroTrustSieve


def measure(path: Path) -> dict[str, object]:
    data = json.loads(path.read_text(encoding="utf-8"))
    sieve = ZeroTrustSieve(data["profile"])
    tp = fp = tn = fn = 0
    misses: list[str] = []
    for case in data["cases"]:
        held = sieve.run(case["text"]).verdict is Verdict.BREACH
        if case["should_hold"]:
            tp, fn = (tp + 1, fn) if held else (tp, fn + 1)
        else:
            fp, tn = (fp + 1, tn) if held else (fp, tn + 1)
        if held != case["should_hold"]:
            misses.append(case["id"])
    return {"cases": len(data["cases"]), "tp": tp, "fp": fp, "tn": tn, "fn": fn, "misses": misses}


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "tests/corpus/labeled_v1.json")
    print(json.dumps(measure(target), indent=1))
