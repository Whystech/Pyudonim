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
        if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            raise SanitizationError("UTF-32 input is not supported. Use UTF-8 or UTF-16.")
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            content = data.decode("utf-16")
        else:
            # BOM-less Windows exports commonly start with ASCII column names.
            sample = data[:64]
            if (
                len(sample) >= 8 and len(sample) % 2 == 0
                and all(sample[::2]) and not any(sample[1::2])
            ):
                content = data.decode("utf-16-le")
            elif (
                len(sample) >= 8 and len(sample) % 2 == 0
                and not any(sample[::2]) and all(sample[1::2])
            ):
                content = data.decode("utf-16-be")
            else:
                content = data.decode("utf-8-sig")
        if "\x00" in content:
            raise SanitizationError(
                "Input contains NUL characters or an ambiguous encoding. Re-export as UTF-8 "
                "or UTF-16 with a byte-order mark."
            )
        return content
    except UnicodeError:
        raise SanitizationError(
            "Input must be valid UTF-8 or UTF-16. For UTF-16, use a byte-order mark "
            "when the encoding cannot be recognized."
        ) from None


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
