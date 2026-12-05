"""Command line entry point.

    esp32-crash-decoder log.txt          # explain one log
    esp32-crash-decoder log.txt --json   # machine-readable
    esp32-crash-decoder - < log.txt      # read stdin
    esp32-crash-decoder web              # local web page
    esp32-crash-decoder samples          # list the bundled examples
"""

import argparse
import sys
from typing import List, Optional

from . import __version__
from .engine import analyze
from .model import SEVERITY_ORDER
from .parser import parse_log
from .report import render_json, render_text

COMMANDS = ("diagnose", "web", "samples")

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="esp32-crash-decoder",
        description="Read an ESP32 serial log and explain the crash in plain English. Runs offline.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    subparsers = parser.add_subparsers(dest="command")

    diagnose = subparsers.add_parser("diagnose", help="explain one serial log")
    diagnose.add_argument("log", help="path to the log file, or - to read standard input")
    diagnose.add_argument("--json", action="store_true", help="print the report as JSON")
    diagnose.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    diagnose.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "never"],
        default="high",
        help="exit 1 if a finding at this severity or worse exists (default: high)",
    )

    web = subparsers.add_parser("web", help="open a local page to paste a log into")
    web.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    web.add_argument("--port", type=int, default=8321, help="port (default: 8321)")
    web.add_argument("--open", action="store_true", help="open the page in a browser")

    samples = subparsers.add_parser("samples", help="list the bundled example logs")
    samples.add_argument("--show", metavar="NAME", help="print one sample log")
    return parser


def _read_log(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _worst_index(report) -> Optional[int]:
    if not report.findings:
        return None
    return min(SEVERITY_ORDER.get(finding.severity, 9) for finding in report.findings)


def _diagnose(args) -> int:
    try:
        text = _read_log(args.log)
    except OSError as error:
        sys.stderr.write("cannot read %s: %s\n" % (args.log, error))
        return EXIT_USAGE
    source = "<stdin>" if args.log == "-" else args.log
    report = analyze(parse_log(text, source=source), source=source)
    if args.json:
        sys.stdout.write(render_json(report) + "\n")
    else:
        sys.stdout.write(render_text(report, color=False if args.no_color else None))
    if args.fail_on == "never":
        return EXIT_OK
    worst = _worst_index(report)
    if worst is None:
        return EXIT_OK
    return EXIT_FINDINGS if worst <= SEVERITY_ORDER[args.fail_on] else EXIT_OK


def _samples(args) -> int:
    from .web import list_samples, load_sample

    names = list_samples()
    if not names:
        sys.stderr.write("no sample logs are bundled with this install\n")
        return EXIT_USAGE
    if args.show:
        try:
            sys.stdout.write(load_sample(args.show))
        except KeyError:
            sys.stderr.write("unknown sample %r; try one of: %s\n" % (args.show, ", ".join(names)))
            return EXIT_USAGE
        return EXIT_OK
    for name in names:
        sys.stdout.write(name + "\n")
    return EXIT_OK


def _web(args) -> int:
    from .web import serve

    try:
        serve(host=args.host, port=args.port, open_browser=args.open)
    except OSError as error:
        sys.stderr.write("cannot start the server: %s\n" % error)
        return EXIT_USAGE
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "diagnose")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "diagnose":
        return _diagnose(args)
    if args.command == "web":
        return _web(args)
    if args.command == "samples":
        return _samples(args)
    parser.print_help()
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
