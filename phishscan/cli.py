"""Command-line entry point: ``phishscan suspicious.eml``."""

from __future__ import annotations

import argparse
import sys

from phishscan.analyzer import analyze
from phishscan.parser import parse_file
from phishscan.report import to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishscan",
        description="Analyse a .eml email file for phishing indicators.",
    )
    parser.add_argument("eml", help="path to the .eml file to analyse")
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument(
        "--fail-score", type=int, metavar="N", default=None,
        help="exit with code 1 if the risk score is at least N (useful in scripts)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        email = parse_file(args.eml)
    except FileNotFoundError:
        print(f"error: no such file: {args.eml}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: could not read {args.eml}: {exc}", file=sys.stderr)
        return 2

    report = analyze(email)
    print(to_json(report) if args.json else to_text(report, colour=not args.no_color and sys.stdout.isatty()))

    if args.fail_score is not None and report.score >= args.fail_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
