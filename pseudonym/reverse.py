"""Session-only lookup; no persistence or command execution."""

from __future__ import annotations

import re

from .errors import SanitizationError


class ReverseLookup:
    def __init__(self) -> None:
        self._values: dict[str, set[str]] = {}

    def remember(self, original: str, replacement: str) -> None:
        if original != replacement and replacement and "[REDACTED]" not in replacement:
            self._values.setdefault(replacement, set()).add(original)

    def merge(self, other: ReverseLookup) -> None:
        for replacement, originals in other._values.items():
            self._values.setdefault(replacement, set()).update(originals)

    def clear(self) -> None:
        self._values.clear()

    def restore(self, content: str) -> tuple[str, int]:
        if not self._values:
            raise SanitizationError("No session mappings are available. Sanitize input first.")
        pattern = re.compile(
            r"(?<![\w-])(?:"
            + "|".join(re.escape(value) for value in sorted(self._values, key=lambda v: (-len(v), v)))
            + r")(?![\w-])"
        )
        count = 0

        def replace(match: re.Match[str]) -> str:
            nonlocal count
            originals = self._values[match.group()]
            if len(originals) != 1:
                raise SanitizationError(
                    "A matched pseudonym has multiple originals. Reverse lookup was blocked; "
                    "clear content and sanitize a single unambiguous dataset."
                )
            count += 1
            return next(iter(originals))

        return pattern.sub(replace, content), count
