"""Command-line interface for the OTLP Profiles conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .attribution import EMAIL, LAB, TOOL_URI, VERSION_TEXT
from .canon import ValidationResult, validate
from .model import Finding
from .reports import (
    render_json,
    render_rules_json,
    render_rules_text,
    render_sarif,
    render_text,
)
from .wire import MAX_INPUT_BYTES, DecodeError, load_document, sniff_format


class UserError(ValueError):
    """A recoverable CLI input error."""


def main(argv: list[str] | None = None) -> int:
    """Entry point used by both console scripts."""

    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        if args.output_format == "json":
            print(render_rules_json())
        else:
            print(render_rules_text())
        return 0
    if args.command == "version":
        print(VERSION_TEXT)
        return 0
    try:
        raw = _read_bytes(args.input, args.max_bytes)
    except UserError as exc:
        print(f"profilecanon: {exc}", file=sys.stderr)
        return 2
    try:
        document, structural = load_document(raw, args.input_format)
    except DecodeError as exc:
        print(f"profilecanon: decode error: {exc}", file=sys.stderr)
        return 2
    result = validate(document)
    result = _merge(result, structural)
    input_format = sniff_format(raw) if args.input_format == "auto" else args.input_format
    source = "<stdin>" if args.input == "-" else args.input
    if args.output_format == "json":
        print(render_json(result, source, input_format, len(raw), strict=args.strict))
    elif args.output_format == "sarif":
        print(render_sarif(result, source, strict=args.strict))
    else:
        print(
            render_text(
                result,
                source,
                input_format,
                len(raw),
                strict=args.strict,
            )
        )
    if result.error_count:
        return 1
    if args.strict and result.warning_count:
        return 1
    return 0


def _build_parser() -> argparse.ArgumentParser:
    epilog = f"{LAB} <{EMAIL}> | MIT License | {TOOL_URI}"
    parser = argparse.ArgumentParser(
        prog="profilecanon",
        description=(
            "Deterministic offline OTLP Profiles conformance oracle: dictionary "
            "integrity, sample invariants, schema drift and SARIF CI gates."
        ),
        epilog=epilog,
    )
    parser.add_argument("--version", action="version", version=VERSION_TEXT)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check",
        help="validate an OTLP Profiles JSON or protobuf document",
        description="Validate one OTLP Profiles JSON/protobuf document.",
        epilog=epilog,
    )
    check.add_argument("input", help="input path, or - to read from stdin")
    check.add_argument(
        "--format",
        "--output-format",
        dest="output_format",
        choices=("text", "json", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    check.add_argument(
        "--input-format",
        choices=("auto", "json", "protobuf"),
        default="auto",
        help="decode as JSON or protobuf (default: auto)",
    )
    check.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as a failing verdict",
    )
    check.add_argument(
        "--max-bytes",
        type=_positive_int,
        default=MAX_INPUT_BYTES,
        metavar="BYTES",
        help=f"maximum input size (default: {MAX_INPUT_BYTES})",
    )

    rules = subparsers.add_parser(
        "rules",
        help="list the deterministic rule catalog",
        description="List every conformance rule, severity and rationale.",
        epilog=epilog,
    )
    rules.add_argument(
        "--format",
        "--output-format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="catalog format (default: text)",
    )

    subparsers.add_parser(
        "version",
        help="print version and vendor attribution",
        description="Print version and vendor attribution.",
        epilog=epilog,
    )
    return parser


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def _read_bytes(source: str, max_bytes: int) -> bytes:
    if source == "-":
        data = sys.stdin.buffer.read(max_bytes + 1)
    else:
        path = Path(source)
        try:
            if not path.is_file():
                raise UserError(f"input is not a regular file: {source}")
            if path.stat().st_size > max_bytes:
                raise UserError(f"input exceeds the {max_bytes} byte safety limit")
            data = path.read_bytes()
        except OSError as exc:
            raise UserError(f"cannot read {source}: {exc}") from exc
    if len(data) > max_bytes:
        raise UserError(f"input exceeds the {max_bytes} byte safety limit")
    return data


def _merge(result: ValidationResult, structural: list[Finding]) -> ValidationResult:
    findings = tuple(
        sorted(
            (*structural, *result.findings),
            key=lambda finding: (finding.path, finding.rule_id, finding.message),
        )
    )
    return ValidationResult(findings, result.profile_count, result.sample_count)
