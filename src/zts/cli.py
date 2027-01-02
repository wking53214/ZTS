"""Command-line interface.

    zts scrub "text"              filter text, print the result
    zts audit "text" --json       full findings as JSON
    zts gates                     print the gate array
    zts bench                     measure fail-fast on this machine
    zts compare-receipts ...      compare a ledger with the receipts kept off the host
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import audit as audit_text
from .gates import CANONICAL_ORDER, FAIL_FAST_ORDER
from .profiles import PROFILES
from .result import SieveResult, Verdict


def _result_dict(result: SieveResult) -> dict:
    return {
        "verdict": result.verdict.value,
        "profile": result.profile,
        "score": result.score,
        "parity": round(result.parity, 4),
        "elapsed_ms": round(result.elapsed_ms, 4),
        "breached_at": result.breached_at.value.gate_id if result.breached_at else None,
        "gates_not_reached": result.gates_skipped,
        "payload_in": result.payload_in,
        "payload_out": result.payload_out,
        "findings": [
            {
                "gate": f.gate_id,
                "code": f.code,
                "verdict": f.verdict.value,
                "evidence": f.evidence,
                "offset": f.offset,
                "detail": f.detail,
            }
            for f in result.findings
        ],
        "gates": [
            {
                "gate": g.gate.value.gate_id,
                "code": g.gate.code,
                "verdict": g.verdict.value,
                "findings": len(g.findings),
                "mutated": g.mutated,
                "elapsed_us": round(g.elapsed_ns / 1000, 2),
            }
            for g in result.gates
        ],
    }


def _read_text(args: argparse.Namespace) -> str:
    if args.text:
        return " ".join(args.text)
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise SystemExit("zts: no input. Pass text as an argument or on stdin.")


def cmd_scrub(args: argparse.Namespace) -> int:
    result = audit_text(_read_text(args), args.profile)
    print(result.payload_out)
    if args.strict and result.verdict is Verdict.BREACH:
        print(f"zts: {result.summary()}", file=sys.stderr)
        return 1
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    result = audit_text(_read_text(args), args.profile)
    if args.json:
        print(json.dumps(_result_dict(result), indent=2))
    else:
        print(result.summary())
        print()
        for gate_result in result.gates:
            mark = {
                Verdict.CLEAN: "  ok  ",
                Verdict.ADVISORY: " note ",
                Verdict.BREACH: "BREACH",
                Verdict.SKIPPED: " skip ",
                Verdict.NOT_REACHED: "  --  ",
            }[gate_result.verdict]
            spec = gate_result.gate.value
            print(f"[{mark}] {spec.gate_id}/{spec.code:<4} {spec.name}")
            for f in gate_result.findings:
                detail = f" ({f.detail})" if f.detail else ""
                print(f"           -> {f.evidence!r}{detail}")
        print()
        print("payload:", result.payload_out)
    if args.strict and result.verdict is Verdict.BREACH:
        return 1
    return 0


def cmd_gates(args: argparse.Namespace) -> int:
    order = FAIL_FAST_ORDER if args.order == "fail-fast" else CANONICAL_ORDER
    print(f"Gate array ({args.order} order)\n")
    for position, gate in enumerate(order, 1):
        spec = gate.value
        print(f"{position}. {spec.gate_id}/{spec.code} - {spec.name}  [{spec.cost.name}]")
        for line in _wrap(spec.summary, 72):
            print(f"     {line}")
        print()
    if args.order == "fail-fast":
        print("G7/TAP is excluded: it is the manual capstone and never runs automatically.")
    return 0


def cmd_profiles(args: argparse.Namespace) -> int:
    for name, profile in sorted(PROFILES.items()):
        enforced = ", ".join(sorted(g.value.gate_id for g in profile.enforced)) or "none"
        advisory = ", ".join(sorted(g.value.gate_id for g in profile.advisory)) or "none"
        print(f"{name:<8} threshold={profile.threshold:<3} retries={profile.max_retries}")
        print(f"         enforced: {enforced}")
        print(f"         advisory: {advisory}")
        print()
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    from .bench import format_bench, run_bench

    print(format_bench(run_bench(iterations=args.iterations)))
    return 0


def cmd_compare_receipts(args: argparse.Namespace) -> int:
    """Exit 0 for MATCH, 1 for MISMATCH, 2 for NOT_PROVEN or when the comparison could not be made."""
    try:
        from .receipt_check import MATCH, MISMATCH, compare

        explained = dict(args.explained)
        if len(explained) != len(args.explained):
            raise ValueError("--explained names the same entry twice")
        found = compare(args.ledger, args.receipts, [Path(c).read_bytes() for c in args.tsa_cert],
                        max_delay=args.max_delay, max_uncovered=args.max_uncovered, explained=explained,
                        explained_late=args.explained_late)
        if args.json:
            print(json.dumps(found.as_dict(), indent=2))
        else:
            print(found.verdict)
            print(f"ledger:   {found.entries} entries")
            print(f"receipts: {found.receipts}, of which {found.agreeing} agree and verify")
            print(f"proven:   entries 0 to {found.proven_through} are as they were at {found.proven_at}"
                  if found.proven_at else "proven:   nothing")
            for line in found.problems:
                print(f"PROBLEM   {_printable(line)}")
            for line in found.notes:
                print(f"note      {_printable(line)}")
        sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 - a crash would exit with 1, which means MISMATCH
        print(f"zts: the comparison was not made: {type(exc).__name__}: {_printable(str(exc))}", file=sys.stderr)
        return 2
    return 0 if found.verdict == MATCH else 1 if found.verdict == MISMATCH else 2


def _printable(text: str) -> str:
    """The files compared may come from a host that was taken over: nothing in them may steer the terminal."""
    return "".join(c if c.isascii() and c.isprintable() else ascii(c)[1:-1] for c in text)


def _explained(value: str) -> tuple[int, str]:
    sequence, _, head = value.partition(":")
    if not (sequence.isascii() and sequence.isdigit()) or len(head) != 64:
        raise argparse.ArgumentTypeError("give it as ENTRY:HEAD, with the receipt's full 64-character head")
    return int(sequence), head.lower()


def _explained_late(value: str) -> tuple[int, int]:
    first, dash, last = value.partition("-")
    if not all(part.isascii() and part.isdigit() for part in ([first, last] if dash else [first])):
        raise argparse.ArgumentTypeError("give it as FIRST-LAST, as the problem lists them")
    return int(first), int(last if dash else first)


def _wrap(text: str, width: int) -> list[str]:
    words, lines, current = text.split(), [], ""
    for word in words:
        if len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zts", description="Zero Trust Stack")
    parser.add_argument("--version", action="version", version=f"zts {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, handler, helptext in (
        ("scrub", cmd_scrub, "filter text and print the cleaned payload"),
        ("audit", cmd_audit, "filter text and report every gate decision"),
    ):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("text", nargs="*", help="text to filter (or pipe on stdin)")
        p.add_argument(
            "-p", "--profile", default="default", choices=sorted(PROFILES), help="enforcement profile"
        )
        p.add_argument("--strict", action="store_true", help="exit 1 on breach")
        if name == "audit":
            p.add_argument("--json", action="store_true", help="machine-readable output")
        p.set_defaults(func=handler)

    p = sub.add_parser("gates", help="print the gate array")
    p.add_argument(
        "--order", default="fail-fast", choices=["fail-fast", "canonical"]
    )
    p.set_defaults(func=cmd_gates)

    p = sub.add_parser("profiles", help="print the enforcement profiles")
    p.set_defaults(func=cmd_profiles)

    p = sub.add_parser("bench", help="measure fail-fast ordering on this machine")
    p.add_argument("-n", "--iterations", type=int, default=20000)
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser(
        "compare-receipts", help="compare a ledger with the timestamp receipts kept off the releasing host",
        description="Run this away from the releasing host. Fetch the receipts first, wait ten seconds, then the ledger. Exit code: 0 "
                    "MATCH, 1 MISMATCH, 2 NOT_PROVEN or not compared. Anything but 0 needs a person.")
    p.add_argument("--ledger", required=True, help="a copy of the ledger file (it is only read)")
    p.add_argument("--receipts", required=True, help="the folder of receipts from the destination, or a .jsonl file")
    p.add_argument("--tsa-cert", required=True, action="append", metavar="PEM",
                   help="the timestamp authority's signing certificate; repeat it for retired ones")
    p.add_argument("--max-delay", type=float, default=3600.0, metavar="SECONDS",
                   help="how long an entry may have waited for its stamp (default 3600)")
    p.add_argument("--max-uncovered", type=int, default=500, metavar="N",
                   help="how many of the newest entries may have no receipt yet (default 500)")
    p.add_argument("--explained", type=_explained, action="append", default=[], metavar="ENTRY:HEAD",
                   help="a disagreeing receipt that a person traced to an interrupted write")
    p.add_argument("--explained-late", type=_explained_late, action="append", default=[], metavar="FIRST-LAST",
                   help="entries stamped late for a reason a person has established, as listed")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_compare_receipts)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
