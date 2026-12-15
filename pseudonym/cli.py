"""Explicit UTF-8 file export; no logging, temporary files, or network use."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

from .engine import SanitizationError, Sanitizer
from .local_io import key_from_hex, load_template, read_input, write_output
from .templates import BUILTIN_TEMPLATES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pyudonim: local pseudonymization. Output still requires human review.",
        epilog="Do not put customer values or keys in command-line arguments.",
    )
    parser.add_argument("--input", type=Path, help="Existing UTF-8 or UTF-16 input; otherwise read stdin.")
    parser.add_argument("--output", type=Path, required=True, help="New sanitized file; never overwritten.")
    parser.add_argument("--format", choices=("txt", "log", "json", "csv", "xml"), required=True)
    parser.add_argument(
        "--output-format", choices=("txt", "log", "json", "csv", "xml"),
        help="Default: preserve input format. CSV input can optionally be converted to txt.",
    )
    parser.add_argument("--scope", default="default", help="Stable non-customer scope identifier.")
    templates = parser.add_mutually_exclusive_group()
    templates.add_argument("--template", choices=tuple(BUILTIN_TEMPLATES), help="Default: ExchangeOnline.")
    templates.add_argument("--template-file", type=Path, help="Validated metadata-only template JSON.")
    args = parser.parse_args(argv)
    try:
        key_hex = os.environ.get("PSEUDONYM_KEY", "")
        if not key_hex:
            raise SanitizationError("PSEUDONYM_KEY must contain a random 64-hex-character key.")
        template = (
            load_template(args.template_file)
            if args.template_file else BUILTIN_TEMPLATES[args.template or "ExchangeOnline"]
        )
        engine = Sanitizer(key_from_hex(key_hex), scope=args.scope, template=template)
        content = read_input(args.input)
        sanitized = engine.sanitize(content, format=args.format, output_format=args.output_format)
        # Complete processing before opening the destination; never stage raw input.
        write_output(args.output, sanitized)
    except SanitizationError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, RecursionError):
        print(
            "Error: input or output could not be processed; check access, encoding, "
            "and that the destination does not already exist.",
            file=sys.stderr,
        )
        return 2
    print("Sanitized copy exported. Human review is required before sharing.", file=sys.stderr)
    return 0
