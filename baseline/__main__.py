"""Usage: python3 -m baseline <command> --project <path> --job <job> [--card <card>]"""

from __future__ import annotations

import argparse
import sys

from .cycle import Cycle, Stop


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="baseline", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str, card: bool = True) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--project", required=True, help="path of the project on the Mac")
        p.add_argument("--job", required=True, help="name of the job")
        if card:
            p.add_argument("--card", required=True, help="card, for example K1")
        return p

    add("init", "add the job's cards to the log", card=False)
    p = add("release", "human decision: release the card from decomposition")
    p.add_argument("--reason", required=True)
    p = add("run", "take the card through implementation, verification and gate to approval")
    p.add_argument("--inject-fault", action="store_true",
                   help="dry run: inject the fault named in the card")
    add("resume", "resume a halted card at the step the halt names")
    p = add("decide", "record a human decision: in approval or at a halted card")
    p.add_argument("--verdict", required=True, choices=["approved", "rejected"])
    p.add_argument("--reason", required=True)
    add("merge", "merge an approved card and run the tests on the Mac")
    add("cleanup", "delete the card's check and scan sandboxes (not the work sandbox)")
    add("status", "show the state of the cards", card=False)

    args = parser.parse_args(argv)
    cycle = Cycle(args.project, args.job)
    try:
        if args.command == "init":
            cycle.init()
        elif args.command == "release":
            cycle._init_cards()  # gaps in other cards are recorded in the log and do not hold up this one
            cycle.decide(args.card, "decomposition", "approved", args.reason)
        elif args.command == "run":
            cycle.run(args.card, inject_fault=args.inject_fault)
        elif args.command == "resume":
            cycle.resume(args.card)
        elif args.command == "decide":
            cycle.decide(args.card, None, args.verdict, args.reason)  # applies to the column the card is in
        elif args.command == "merge":
            cycle.merge(args.card)
        elif args.command == "cleanup":
            for name in cycle.cleanup(args.card):
                print(f"deleted: {name}")
        if args.command in ("init", "release", "run", "resume", "decide", "merge", "status"):
            print("\n".join(cycle.status()))
    except Stop as stop:
        print(f"HALTED: {stop}", file=sys.stderr)
        print("\n".join(cycle.status()))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
