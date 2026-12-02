"""The labelled corpus (tests/corpus/labeled_v1.json) is measured on every run.

The set of misses must equal the recorded set exactly. A new miss fails the run, and so
does a fixed one, so the recorded numbers in docs/INSPECTION.md cannot drift silently.
The corpus is hand-written and small: it checks the rules, it does not measure real
traffic.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "corpus" / "labeled_v1.json"


def _measure():
    spec = importlib.util.spec_from_file_location("measure_corpus", ROOT / "scripts" / "measure_corpus.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.measure(CORPUS)


def test_the_misses_are_exactly_the_recorded_ones() -> None:
    recorded = json.loads(CORPUS.read_text(encoding="utf-8"))["recorded_misses"]
    assert sorted(_measure()["misses"]) == sorted(recorded)


def test_the_recorded_counts() -> None:
    result = _measure()
    assert (result["cases"], result["tp"], result["fn"], result["tn"], result["fp"]) == (49, 26, 5, 18, 0)


def test_every_case_is_labelled() -> None:
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    assert len({c["id"] for c in cases}) == len(cases)
    assert all(isinstance(c["should_hold"], bool) and c["text"] for c in cases)
