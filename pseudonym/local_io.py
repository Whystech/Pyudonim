"""Shared, bounded local I/O; no logging or temporary-file staging."""

from pathlib import Path
import re
import sys

from .errors import SanitizationError
from .templates import Template

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_TEMPLATE_BYTES = 128 * 1024


def key_from_hex(value: str) -> bytes:
    if re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise SanitizationError("Provide a random 64-hex-character key.")
    return bytes.fromhex(value)


def read_input(path: Path | None) -> str:
    if path is None:
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        with path.open("rb") as source:
            data = source.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise SanitizationError("Input exceeds the 16 MiB limit.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeError:
        raise SanitizationError("Input must be valid UTF-8.") from None


def write_output(path: Path, content: str) -> None:
    """Create only an explicitly requested new output file."""
    with path.open("x", encoding="utf-8", newline="") as destination:
        destination.write(content)


def load_template(path: Path) -> Template:
    with path.open("rb") as source:
        data = source.read(MAX_TEMPLATE_BYTES + 1)
    if len(data) > MAX_TEMPLATE_BYTES:
        raise SanitizationError("Template exceeds the 128 KiB limit.")
    try:
        return Template.from_json(data.decode("utf-8-sig"))
    except UnicodeError:
        raise SanitizationError("Template must be valid UTF-8.") from None


def save_template(path: Path, template: Template) -> None:
    content = template.to_json()
    if len(content.encode("utf-8")) > MAX_TEMPLATE_BYTES:
        raise SanitizationError("Template exceeds the 128 KiB limit.")
    write_output(path, content)
