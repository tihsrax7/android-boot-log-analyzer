"""Command-line entry point."""
import argparse
import json
import math
import sys
from pathlib import Path

from .analyzer import analyze
from .report import render_html


def nonnegative(value):
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a numeric threshold") from error
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("expected a finite, nonnegative threshold")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Diagnose Android boot logs offline.")
    parser.add_argument("logs", nargs="+", type=Path, help="dmesg or logcat text files from a single boot")
    parser.add_argument("-o", "--output", type=Path, default=Path("boot-report"))
    parser.add_argument("--slow-stage", type=nonnegative, default=8, metavar="SECONDS")
    parser.add_argument("--slow-operation", type=nonnegative, default=1, metavar="SECONDS")
    parser.add_argument("--numeric-logcat", choices=["monotonic", "epoch"], default="monotonic",
                        help="clock used by numeric logcat timestamps (default: monotonic)")
    args = parser.parse_args(argv)
    try:
        destinations = [args.output / name for name in ("boot_diagnostic.json", "boot_diagnostic.html")]
        if {path.resolve() for path in args.logs} & {path.resolve() for path in destinations}:
            parser.error("report destinations must differ from input files")
        report = analyze(args.logs, args.slow_stage, args.slow_operation, args.numeric_logcat)
        args.output.mkdir(parents=True, exist_ok=True)
        destinations[0].write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                                   encoding="utf-8")
        destinations[1].write_text(render_html(report), encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"BootLens: {error}", file=sys.stderr)
        return 1
    print(f"{report['summary']['issue_count']} distinct findings across {len(report['sources'])} log file(s).")
    for destination in destinations:
        print(destination)
    return 0


if __name__ == "__main__":
    sys.exit(main())
