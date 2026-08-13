# Author: RawNuke
# Copyright (c) 2026 RawNuke. All rights reserved.

"""Command line entry point for pemlint."""

import argparse
import json
import sys

from .lint import scan_text

HELP_EPILOG = """\
rule codes:
  errors: unmatched-begin, unmatched-end, label-mismatch, empty-block,
          invalid-base64
  warnings: unknown-label, data-outside-block, no-blocks

exit codes:
  0  no errors (warnings are allowed without --strict)
  1  at least one error, or with --strict at least one warning
  2  usage error or input error (the file does not exist or cannot be read)
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m pemlint",
        description=(
            "Check the block structure and the base64 of a PEM file. "
            "The tool does not verify the cryptographic content."
        ),
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "file",
        nargs="?",
        default="-",
        metavar="FILE",
        help=(
            "the PEM file to check; read from standard input when omitted "
            "or set to '-'"
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as errors, so any warning makes the exit code 1",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format; 'text' prints one issue per line (default), "
        "'json' prints one deterministic JSON object",
    )
    return parser


def read_input(file_name):
    if file_name == "-":
        return sys.stdin.read()
    with open(file_name, "r") as handle:
        return handle.read()


def compute_exit_code(summary, strict):
    if summary["error_count"] > 0:
        return 1
    if strict and summary["warning_count"] > 0:
        return 1
    return 0


def print_text(summary, issues, strict):
    for issue in issues:
        print(
            "line {0}: {1}: {2}: {3}".format(
                issue["line"],
                issue["severity"],
                issue["code"],
                issue["message"],
            )
        )
    if compute_exit_code(summary, strict) == 0:
        print("OK: the PEM file is valid")


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        text = read_input(args.file)
    except OSError as error:
        print(
            "pemlint: cannot read {0}: {1}".format(args.file, error),
            file=sys.stderr,
        )
        return 2

    summary, issues = scan_text(text)

    if args.format == "json":
        print(json.dumps({"summary": summary, "issues": issues}, indent=2))
    else:
        print_text(summary, issues, args.strict)

    return compute_exit_code(summary, args.strict)


if __name__ == "__main__":
    sys.exit(main())
