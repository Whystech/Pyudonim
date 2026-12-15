"""Versioned transformations; no file, logging, or network operations."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import ipaddress
import json
import re
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

from .errors import SanitizationError
from .reverse import ReverseLookup
from .templates import EXCHANGE_ONLINE, FieldRule, FieldType, Template


_SECRET_NAME = re.compile(
    r"(?:password|passwd|pwd|secret|clientsecret|client_secret|"
    r"access_token|refresh_token|id_token|token|authorization|"
    r"api_key|apikey|accountkey|sharedaccesssignature|sig)",
    re.IGNORECASE,
)
_VERSION_VALUE = re.compile(
    r"(?:Version[ \t]+)?[0-9]+(?:\.[0-9]+)+"
    r"(?:[ \t]+\((?:Build[ \t]+)?[0-9]+(?:\.[0-9]+)+\))?",
    re.IGNORECASE,
)
_RECIPIENT_DN = re.compile(
    r"(?P<prefix>(?:x500:)?/(?:[^/\r\n]+/)*cn=(?P<kind>Recipients|Servers)/cn=)"
    r"(?P<recipient>[^/\r\n]+)",
    re.IGNORECASE,
)
_DOMAIN = r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}"
_EMAIL = rf"[a-zA-Z0-9.!#$%&'*+/=?^_`{{|}}~-]+@{_DOMAIN}"
_PATTERNS = [
    (
        "private_key",
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
        r"[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z)",
    ),
    ("userinfo", r"(?<=://)[^/\s@]+@"),
    ("authorization", r"\bAuthorization[ \t]*:[ \t]*[^\r\n]+"),
    ("bearer", r"\b(?:Bearer|Basic)[ \t]+[^\s,;\"'<>]+"),
    (
        "assignment",
        rf"\b{_SECRET_NAME.pattern}\b[ \t]*[:=][ \t]*"
        r"""(?:"(?:\\.|[^"\\\r\n])*(?:"|(?=\r?\n|\Z))"""
        r"""|'(?:\\.|[^'\\\r\n])*(?:'|(?=\r?\n|\Z))|[^\s&;,<>"']+)""",
    ),
    ("jwt", r"\beyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b"),
    ("email", rf"(?<![a-zA-Z0-9.!#$%&'*+/=?^_`{{|}}~@-]){_EMAIL}(?![a-zA-Z0-9_@-])"),
    (
        "mac",
        r"(?<![a-zA-Z0-9:.-])(?:"
        r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|"
        r"(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|"
        r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4})(?![a-zA-Z0-9:.-])",
    ),
    (
        "guid",
        r"(?<![a-zA-Z0-9])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{12}(?![a-zA-Z0-9])",
    ),
    (
        "ipv6",
        r"(?<![a-zA-Z0-9_:])"
        r"(?=[0-9a-f:]*::|(?:[0-9a-f]{1,4}:){3})"
        r"(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*(?:%[a-zA-Z0-9_.-]+)?"
        r"(?![a-zA-Z0-9_:])",
    ),
    ("ipv4", r"(?<![a-zA-Z0-9_.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![a-zA-Z0-9_.])"),
    ("domain", rf"(?<![a-zA-Z0-9_@.-]){_DOMAIN}\.?(?![a-zA-Z0-9_.-])"),
]
_DETECTOR_TYPE = {
    "email": FieldType.EMAIL, "guid": FieldType.GUID, "mac": FieldType.MAC,
    "ipv4": FieldType.IP, "ipv6": FieldType.IP, "domain": FieldType.DOMAIN,
}
_REVERSE_UNSAFE = re.compile(
    "|".join(f"(?:{pattern})" for name, pattern in _PATTERNS if name not in _DETECTOR_TYPE),
    re.IGNORECASE,
)


def _secret_name(name: str) -> bool:
    return _SECRET_NAME.fullmatch(name) is not None


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SanitizationError("Duplicate JSON keys are not supported.")
        result[key] = value
    return result


def _reject_json_constant(_: str) -> None:
    raise SanitizationError("Non-standard JSON numbers are not supported.")


class Sanitizer:
    """Deterministic v1 engine with a caller-provided key and scope.

    The key and optional sensitive terms are held only in process memory.
    No assertion is made that arbitrary free text is fully de-identified.
    """

    VERSION = "local-pseudonym-v1"

    def __init__(
        self,
        key: bytes,
        *,
        scope: str = "default",
        sensitive_terms: Iterable[str] = (),
        sensitive_fields: Iterable[str] = (),
        manual_replacements: Mapping[str, str] | None = None,
        template: Template = EXCHANGE_ONLINE,
        collect_reverse: bool = False,
    ) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise SanitizationError("A 32-byte key is required.")
        if not scope:
            raise SanitizationError("A nonempty scope is required.")
        if not isinstance(template, Template):
            raise SanitizationError("A valid template is required.")
        self._key = key
        self._scope = scope
        self.template = template
        self.reverse_lookup = ReverseLookup() if collect_reverse else None
        self._manual_values: dict[str, str] = {}
        originals = []
        for original, replacement in (manual_replacements or {}).items():
            if (
                not original.strip()
                or not replacement.strip()
                or not original.isprintable()
                or not replacement.isprintable()
            ):
                raise SanitizationError("Manual rules require nonempty, single-line original and replacement text.")
            canonical = original.casefold()
            if canonical in self._manual_values and self._manual_values[canonical] != replacement:
                raise SanitizationError("Conflicting manual replacements for equivalent originals.")
            self._manual_values[canonical] = replacement
            originals.append(original)
        originals.sort(key=lambda original: (-len(original), original))
        self._manual_outputs = {
            f"manual{index}": self._manual_values[original.casefold()]
            for index, original in enumerate(originals)
        }
        self._manual_pattern = (
            re.compile(
                "|".join(
                    f"(?P<manual{index}>{re.escape(original)})"
                    for index, original in enumerate(originals)
                ),
                re.IGNORECASE,
            )
            if originals else None
        )
        terms = sorted(set(sensitive_terms), key=lambda term: (-len(term), term))
        if any(not term.strip() for term in terms):
            raise SanitizationError("Sensitive terms must not be empty.")
        self._field_rules = {rule.name.casefold(): rule.type for rule in template.fields}
        for field in sensitive_fields:
            rule = FieldRule(field.strip(), FieldType.OTHER)
            if self._field_rules.get(rule.name.casefold()) != FieldType.SECRET:
                self._field_rules[rule.name.casefold()] = rule.type
        self._whole_fields = frozenset(
            name for name, kind in self._field_rules.items() if kind == FieldType.OTHER
        )
        context = "|".join(re.escape(name) for name in self._field_rules) or r"(?!)"
        self._context_name = re.compile(rf"(?:{context})", re.IGNORECASE)
        patterns = []
        for name, pattern in _PATTERNS:
            if name in _DETECTOR_TYPE and _DETECTOR_TYPE[name] not in template.detect:
                continue
            patterns.append((name, pattern))
            if name == "jwt":
                patterns.append((
                    "context_field",
                    rf"(?m:^[ \t]*{self._context_name.pattern}[ \t]*:[ \t]*[^\r\n]*)",
                ))
                if terms:
                    patterns.append(("term", "|".join(re.escape(term) for term in terms)))
        self._pattern = re.compile(
            "|".join(f"(?P<{name}>{pattern})" for name, pattern in patterns),
            re.IGNORECASE,
        )

    def _digest(self, category: str, canonical: str) -> bytes:
        message = bytearray()
        for component in (self.VERSION, self._scope, category, canonical):
            encoded = component.encode("utf-8")
            message.extend(len(encoded).to_bytes(4, "big"))
            message.extend(encoded)
        return hmac.digest(self._key, message, hashlib.sha256)

    def _token(self, category: str, canonical: str) -> str:
        return self._digest(category, canonical).hex()[:24]

    def _domain(self, value: str) -> str:
        manual = self._manual_sensitive(value, "domain")
        if manual is not None:
            return manual
        replacement = f"domain-{self._token('domain', value.rstrip('.').lower())}.example"
        self._remember(value, replacement)
        return replacement

    def _remember(self, original: str, replacement: str) -> None:
        if self.reverse_lookup is not None and _REVERSE_UNSAFE.search(original) is None:
            self.reverse_lookup.remember(original, replacement)

    def _manual_sensitive(self, value: str, category: str) -> str | None:
        if self._manual_pattern is None:
            return None
        matches = list(self._manual_pattern.finditer(value))
        if not matches:
            return None
        result = []
        position = 0
        for start, end, replacement in [
            (match.start(), match.end(), self._manual_output(match))
            for match in matches
        ] + [(len(value), len(value), "")]:
            fragment = value[position:start]
            canonical = fragment.strip()
            if canonical:
                leading = fragment[: len(fragment) - len(fragment.lstrip())]
                trailing = fragment[len(fragment.rstrip()) :]
                token = f"part-{self._token('manual-part:' + category, canonical)}"
                result.append(leading + token + trailing)
            else:
                result.append(fragment)
            result.append(replacement)
            position = end
        replacement = "".join(result)
        self._remember(value, replacement)
        return replacement

    def _manual_output(self, match: re.Match[str]) -> str:
        assert match.lastgroup is not None
        replacement = self._manual_outputs[match.lastgroup]
        self._remember(match.group(), replacement)
        return replacement

    def _field_text(self, name: str, value: str) -> str:
        kind = self._field_rules.get(name.casefold())
        if _secret_name(name) or kind == FieldType.SECRET:
            leading = value[: len(value) - len(value.lstrip())]
            trailing = value[len(value.rstrip()) :]
            return leading + "[REDACTED]" + trailing
        if kind is None:
            return self.text(value)
        canonical = value.strip()
        if not canonical:
            return value
        manual = (
            None if kind in {FieldType.JSON_DATA, FieldType.METADATA}
            else self._manual_sensitive(canonical, "field:" + name.casefold())
        )
        if manual is not None:
            replacement = manual
        else:
            replacement = self._typed_value(kind, canonical, name)
        leading = value[: len(value) - len(value.lstrip())]
        trailing = value[len(value.rstrip()) :]
        return leading + replacement + trailing

    def _typed_value(self, kind: FieldType, value: str, field: str = "") -> str:
        replacement = self._transform_value(kind, value, field)
        if kind not in {
            FieldType.SECRET, FieldType.PRESERVE, FieldType.VERSION, FieldType.URL,
            FieldType.JSON_DATA, FieldType.METADATA,
        }:
            self._remember(value, replacement)
        return replacement

    def _transform_value(self, kind: FieldType, value: str, field: str = "") -> str:
        if kind == FieldType.SECRET:
            return "[REDACTED]"
        if kind == FieldType.JSON_DATA:
            try:
                parsed = json.loads(
                    value, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant,
                )
                return json.dumps(self._metadata_json(parsed), ensure_ascii=True)
            except (ValueError, RecursionError):
                raise SanitizationError("A JSON_DATA field could not be processed safely.") from None
        if kind == FieldType.METADATA:
            return self._metadata_text(value, field)
        exact = self._manual_pattern.fullmatch(value) if self._manual_pattern is not None else None
        if exact is not None:
            return self._manual_output(exact)
        manual = self._manual_sensitive(value, kind.value) if kind != FieldType.EMAIL else None
        if manual is not None:
            return manual
        if kind == FieldType.OTHER:
            return f"field-{self._token('field:' + field.casefold(), value)}"
        if kind == FieldType.PRESERVE:
            return value
        if kind == FieldType.VERSION:
            if _VERSION_VALUE.fullmatch(value):
                return value
            if not field:
                raise SanitizationError("A VERSION term requires a supported version string.")
            return self.text(value)
        if value == "{}":
            return value
        collection_types = {
            FieldType.GUID, FieldType.EMAIL, FieldType.IP, FieldType.MAC, FieldType.DOMAIN,
            FieldType.HOSTNAME, FieldType.MESSAGE_ID, FieldType.IDENTIFIER, FieldType.NET_ID,
        }
        if (
            kind in collection_types and value.startswith("{") and value.endswith("}")
            and (kind != FieldType.GUID or "," in value)
        ):
            return "{" + ", ".join(
                self._typed_value(kind, item.strip(), field) for item in value[1:-1].split(",")
            ) + "}"
        if kind == FieldType.NET_ID:
            return f"netid-{self._token('netid', value.casefold())}"
        if kind == FieldType.IDENTIFIER:
            return f"id-{self._token('identifier', value)}"
        if kind == FieldType.LEGACY_DN:
            canonical = value
            dn = _RECIPIENT_DN.fullmatch(canonical)
            if dn is None:
                raise SanitizationError("Recipient legacy DN could not be processed safely.")
            recipient = dn.group("recipient")
            if dn.group("kind").lower() == "servers":
                replacement = self._typed_value(FieldType.HOSTNAME, recipient)
            else:
                try:
                    uuid.UUID(recipient)
                except ValueError:
                    replacement = f"recipient-{self._token('recipient', recipient.casefold())}"
                else:
                    replacement = self._typed_value(FieldType.GUID, recipient)
            return self.text(dn.group("prefix")) + replacement
        if kind == FieldType.NAME:
            match = self._pattern.fullmatch(value)
            if match is not None and match.lastgroup not in {"context_field", "term"}:
                return self._replace(match)
            return f"name-{self._token('name', value.casefold())}"
        if kind == FieldType.EMAIL:
            if value == "<>":
                return value
            prefix = re.match(r"(?i)^(smtp|sip|x500):", value)
            if prefix:
                subtype = FieldType.LEGACY_DN if prefix[1].lower() == "x500" else kind
                return prefix[0] + self._typed_value(subtype, value[prefix.end():], field)
            if re.fullmatch(_EMAIL, value, re.IGNORECASE) is None:
                raise SanitizationError("An EMAIL field contains an unsupported address.")
            local, domain = value.rsplit("@", 1)
            canonical = local + "@" + domain.lower()
            manual_local = self._manual_sensitive(local, "email-local")
            username = manual_local if manual_local is not None else f"user-{self._token('email', canonical)}"
            self._remember(local, username)
            return f"{username}@{self._domain(domain)}"
        if kind == FieldType.EMAIL_LIST:
            parts = re.split(r'([;,])(?=(?:[^"]*"[^"]*")*[^"]*$)', value)
            if any(not part.strip() for part in parts[::2]):
                raise SanitizationError("An EMAIL_LIST field contains an empty address.")
            return "".join(
                self._field_email_part(part) if i % 2 == 0 else part
                for i, part in enumerate(parts)
            )
        if kind in {FieldType.DOMAIN, FieldType.HOSTNAME}:
            if kind == FieldType.HOSTNAME:
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    pass
                else:
                    return self._typed_value(FieldType.IP, value)
            if re.fullmatch(_DOMAIN + r"\.?", value, re.IGNORECASE):
                return self._domain(value)
            if kind == FieldType.HOSTNAME and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*", value):
                return f"host-{self._token('hostname', value.casefold())}"
            raise SanitizationError("A domain or hostname field contains an unsupported value.")
        if kind == FieldType.GUID:
            try:
                identifier = uuid.UUID(value)
            except ValueError:
                raise SanitizationError("A GUID field contains an unsupported identifier.") from None
            if identifier.int == 0:
                return value
            replacement = str(uuid.UUID(bytes=self._digest("guid", str(identifier))[:16], version=4))
            return "{" + replacement + "}" if value.startswith("{") else replacement
        if kind == FieldType.IP:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                raise SanitizationError("An ambiguous IP-like value needs review.") from None
            return f"ip-{self._token('ip', str(address))}"
        if kind == FieldType.MAC:
            if re.fullmatch(
                r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|"
                r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}", value, re.IGNORECASE,
            ) is None:
                raise SanitizationError("A MAC field contains an unsupported address.")
            canonical = re.sub(r"[:.-]", "", value).lower()
            octets = bytearray(self._digest("mac", canonical)[:6])
            octets[0] = (octets[0] & 0xFC) | 0x02
            encoded = octets.hex()
            if "." in value:
                return ".".join(encoded[i:i + 4] for i in range(0, 12, 4))
            separator = "-" if "-" in value else ":"
            return separator.join(encoded[i:i + 2] for i in range(0, 12, 2))
        if kind == FieldType.MESSAGE_ID:
            bracketed = value.startswith("<") and value.endswith(">")
            canonical = value[1:-1] if bracketed else value
            if "@" in canonical and not re.search(r"\s", canonical):
                local, domain = canonical.rsplit("@", 1)
                canonical = local + "@" + domain.lower()
                domain = self._typed_value(FieldType.HOSTNAME, domain)
                replacement = f"message-{self._token('message-id', canonical)}@{domain}"
            else:
                replacement = f"message-{self._token('message-id', canonical)}"
            return "<" + replacement + ">" if bracketed else replacement
        if kind == FieldType.PHONE:
            if (
                re.fullmatch(r"\+?[0-9() .-]+(?:[xX][0-9]+)?", value) is None
                or sum(character.isdigit() for character in value) < 3
            ):
                raise SanitizationError("A PHONE field contains an unsupported number.")
            canonical = re.sub(r"[^0-9x]", "", value.lower())
            return f"phone-{self._token('phone', canonical)}"
        if kind == FieldType.URL:
            try:
                parsed = urlsplit(value)
                if parsed.scheme not in {"http", "https", "ftp", "ftps", "ws", "wss"} or not parsed.hostname:
                    raise ValueError
                try:
                    ipaddress.ip_address(parsed.hostname)
                except ValueError:
                    host = self._typed_value(FieldType.HOSTNAME, parsed.hostname)
                else:
                    host = self._typed_value(FieldType.IP, parsed.hostname) + ".example"
                port = f":{parsed.port}" if parsed.port is not None else ""
            except ValueError:
                raise SanitizationError("A URL field contains an unsupported URL.") from None
            return f"{parsed.scheme}://{host}{port}/resource-{self._token('url', value)}"
        raise SanitizationError("Unsupported field type.")

    def _field_email_part(self, value: str) -> str:
        leading = value[:len(value) - len(value.lstrip())]
        trailing = value[len(value.rstrip()):]
        canonical = value.strip()
        display = re.fullmatch(rf'(?P<name>"[^"]*"|[^"<>]+?)\s*<(?P<address>{_EMAIL})>', canonical)
        if display:
            name = self._typed_value(FieldType.NAME, display["name"].strip('"').strip())
            replacement = name + " <" + self._typed_value(FieldType.EMAIL, display["address"]) + ">"
        else:
            replacement = self._typed_value(FieldType.EMAIL, canonical)
        return leading + replacement + trailing

    def _metadata_json(self, value: object, field: str = "") -> object:
        if _secret_name(field) or self._field_rules.get(field.casefold()) == FieldType.SECRET:
            return "[REDACTED]"
        if isinstance(value, dict):
            result: dict[str, object] = {}
            labels = [
                item for name, item in value.items() if name.casefold() in {"name", "key"}
            ]
            has_parameter_value = any(
                name.casefold() in {"value", "oldvalue", "newvalue"} for name in value
            )
            if has_parameter_value and len(labels) > 1 and labels[0] != labels[1]:
                raise SanitizationError("Metadata parameter labels are ambiguous.")
            descriptor = labels[0] if labels and has_parameter_value else None
            for name, item in value.items():
                key = name if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,127}", name) else (
                    self._typed_value(FieldType.OTHER, name, "metadata-key")
                )
                if key in result:
                    raise SanitizationError("Sanitized metadata keys would collide.")
                if name.casefold() in {"name", "key"} and isinstance(item, str):
                    # Preserve known parameter labels, never arbitrary user-supplied names.
                    result[key] = item if item.casefold() in self._field_rules else (
                        self._typed_value(FieldType.OTHER, item, "metadata-label")
                    )
                else:
                    target = descriptor if name.casefold() in {"value", "oldvalue", "newvalue"} and (
                        isinstance(descriptor, str)
                    ) else name
                    result[key] = self._metadata_json(item, target)
            return result
        if isinstance(value, list):
            return [self._metadata_json(item, field) for item in value]
        if value is None:
            return None
        kind = self._field_rules.get(field.casefold())
        if _secret_name(field) or kind == FieldType.SECRET:
            return "[REDACTED]"
        if kind == FieldType.PRESERVE:
            return self.text(value) if isinstance(value, str) else value
        if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
            try:
                nested = json.loads(
                    value, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant,
                )
            except json.JSONDecodeError:
                pass
            else:
                return json.dumps(self._metadata_json(nested), ensure_ascii=True)
        if isinstance(value, str) and kind not in {
            None, FieldType.JSON_DATA, FieldType.METADATA,
        }:
            return self._field_text(field, value)
        if isinstance(value, str) and not value.strip():
            return value
        return self._typed_value(
            FieldType.OTHER,
            value if isinstance(value, str) else json.dumps(value, ensure_ascii=True),
            field or "metadata-value",
        )

    def _metadata_text(self, value: str, field: str) -> str:
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(
                    value, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant,
                )
            except json.JSONDecodeError:
                pass
            else:
                return json.dumps(self._metadata_json(parsed), ensure_ascii=True)
        parts = re.split(r"(;)", value)
        output = []
        for part in parts:
            if part == ";" or not part.strip():
                output.append(part)
                continue
            assignment = re.fullmatch(
                r"(?P<prefix>\s*(?:[A-Za-z]:)?)(?P<key>[A-Za-z][A-Za-z0-9_.-]*)="
                r"(?P<value>[\s\S]*)", part,
            )
            if assignment:
                key, raw = assignment["key"], assignment["value"]
                kind = self._field_rules.get(key.casefold())
                if _secret_name(key) or kind == FieldType.SECRET:
                    replacement = "[REDACTED]"
                elif key.casefold() in {
                    "msgrecipcount", "extrecipcount", "subrecipcount", "attachcount", "mimeparts",
                    "e2elatency", "deliverylatency", "compcost", "bcl",
                } and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", raw):
                    replacement = raw
                elif key.casefold() in {
                    "deliverypriority", "directionality", "includeinsla", "deliveredviahttps",
                } and raw.casefold() in {
                    "normal", "low", "high", "true", "false", "originating", "incoming", "undefined",
                }:
                    replacement = raw
                else:
                    replacement = self._typed_value(FieldType.OTHER, raw, key) if raw else raw
                output.append(assignment["prefix"] + key + "=" + replacement)
            else:
                status = re.match(r"^(\s*[245][0-9]{2}(?:[ -][245]\.[0-9]\.[0-9]{1,3})?\s+)", part)
                prefix = status[0] if status else ""
                rest = part[len(prefix):]
                output.append(prefix + self._typed_value(FieldType.OTHER, rest, field))
        return "".join(output)

    def _replace(self, match: re.Match[str]) -> str:
        replacement = self._replace_match(match)
        if match.lastgroup in _DETECTOR_TYPE or (
            match.lastgroup == "term" and self.template.term_type not in {
                FieldType.URL, FieldType.JSON_DATA, FieldType.METADATA,
            }
        ):
            self._remember(match.group(), replacement)
        return replacement

    def _replace_match(self, match: re.Match[str]) -> str:
        category = match.lastgroup
        value = match.group()
        if category in {"private_key", "jwt"}:
            return "[REDACTED]"
        if category == "authorization":
            return "Authorization: [REDACTED]"
        if category == "bearer":
            return value.split(maxsplit=1)[0] + " [REDACTED]"
        if category == "userinfo":
            return "[REDACTED]@"
        if category == "assignment":
            separator = re.search(r"[:=]", value)
            assert separator is not None
            return value[: separator.end()] + "[REDACTED]"
        if category == "context_field":
            label, separator, field_value = value.partition(":")
            return label + separator + self._field_text(label.strip(), field_value)
        if category == "term" and self.template.term_type == FieldType.SECRET:
            return "[REDACTED]"
        exact = self._manual_pattern.fullmatch(value) if self._manual_pattern is not None else None
        if exact is not None:
            return self._manual_output(exact)
        if category == "email":
            return self._typed_value(FieldType.EMAIL, value)
        manual = self._manual_sensitive(value, category or "")
        if manual is not None:
            return manual
        if category in _DETECTOR_TYPE:
            return self._typed_value(_DETECTOR_TYPE[category], value)
        if category == "term":
            if self.template.term_type == FieldType.OTHER:
                return f"entity-{self._token('term', value.casefold())}"
            return self._typed_value(self.template.term_type, value)
        raise SanitizationError("An unsupported detection category was encountered.")

    def text(self, content: str) -> str:
        """Replace original spans once; generated tokens are not rescanned."""
        try:
            if self._manual_pattern is not None:
                events = [
                    (match.start(), match.end(), match) for match in self._pattern.finditer(content)
                ]
                events.extend(
                    (match.start(), match.end(), None)
                    for match in self._manual_pattern.finditer(content)
                )
                events.sort(key=lambda event: (event[0], event[1]))
                groups: list[tuple[int, int, list[re.Match[str]]]] = []
                for start, end, automatic in events:
                    if groups and start < groups[-1][1]:
                        previous_start, previous_end, matches = groups[-1]
                        if automatic is not None:
                            matches.append(automatic)
                        groups[-1] = (previous_start, max(previous_end, end), matches)
                    else:
                        groups.append((start, end, [automatic] if automatic is not None else []))
                result = []
                position = 0
                for start, end, matches in groups:
                    result.append(content[position:start])
                    if len(matches) == 1 and (matches[0].start(), matches[0].end()) == (start, end):
                        result.append(self._replace(matches[0]))
                    else:
                        replacement = self._manual_sensitive(content[start:end], "overlap")
                        if replacement is None:
                            raise SanitizationError("Manual replacement overlap could not be resolved safely.")
                        result.append(replacement)
                    position = end
                result.append(content[position:])
                return "".join(result)
            return self._pattern.sub(self._replace, content)
        except (UnicodeError, RecursionError):
            raise SanitizationError("Text could not be processed safely.") from None

    def _json_value(self, value: object, whole_field: str | None = None) -> object:
        if whole_field and self._field_rules.get(whole_field.casefold()) in {
            FieldType.JSON_DATA, FieldType.METADATA,
        } and isinstance(value, (dict, list)):
            return self._metadata_json(value)
        if isinstance(value, str):
            return self._field_text(whole_field, value) if whole_field else self.text(value)
        if isinstance(value, list):
            return [self._json_value(item, whole_field) for item in value]
        if isinstance(value, dict):
            if whole_field is not None and self._field_rules.get(whole_field.casefold()) not in {
                None, FieldType.OTHER, FieldType.PRESERVE,
            }:
                raise SanitizationError("A typed identifier field cannot contain an object.")
            result: dict[str, object] = {}
            for key, item in value.items():
                sanitized_key = self.text(key)
                if sanitized_key in result:
                    raise SanitizationError("Sanitized JSON keys would collide.")
                kind = self._field_rules.get(key.casefold())
                if _secret_name(key) or kind == FieldType.SECRET:
                    result[sanitized_key] = "[REDACTED]"
                else:
                    inherited = whole_field or (key if kind is not None else None)
                    result[sanitized_key] = self._json_value(item, inherited)
            return result
        if value is not None and whole_field is not None:
            kind = self._field_rules.get(whole_field.casefold())
            if kind in {FieldType.NET_ID, FieldType.IDENTIFIER}:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise SanitizationError("An identifier field requires a string, nonnegative integer, or null.")
                return self._field_text(whole_field, str(value))
            if kind not in {None, FieldType.OTHER, FieldType.PRESERVE}:
                raise SanitizationError("A typed field requires a string, collection, or null.")
        return value

    def _json(self, content: str) -> str:
        try:
            parsed = json.loads(
                content,
                object_pairs_hook=_unique_pairs,
                parse_constant=_reject_json_constant,
            )
            return json.dumps(self._json_value(parsed), ensure_ascii=True, indent=2) + "\n"
        except (ValueError, RecursionError) as error:
            if isinstance(error, SanitizationError):
                raise
            raise SanitizationError("JSON could not be processed safely.") from None

    def _csv(self, content: str, *, as_text: bool = False) -> str:
        source = io.StringIO(content, newline="")
        output = io.StringIO(newline="")
        reader = csv.reader(source, strict=True)
        writer = csv.writer(output)
        try:
            header = next(reader, None)
            if header is None:
                return ""
            sanitized_header = [self.text(cell) for cell in header]
            if len(set(sanitized_header)) != len(sanitized_header):
                raise SanitizationError("Duplicate CSV headers are not supported.")
            if not as_text:
                writer.writerow(sanitized_header)
            for record, row in enumerate(reader, start=1):
                if len(row) != len(header):
                    raise SanitizationError("CSV rows must match the header width.")
                cells = [
                    self._field_text(header[i], cell)
                    for i, cell in enumerate(row)
                ]
                if as_text:
                    output.write(f"Record {record}\n")
                    for name, cell in zip(sanitized_header, cells):
                        output.write(
                            f"{json.dumps(name, ensure_ascii=False)} : "
                            f"{json.dumps(cell, ensure_ascii=False)}\n"
                        )
                    output.write("\n")
                else:
                    writer.writerow(cells)
        except csv.Error:
            raise SanitizationError("CSV could not be processed safely.") from None
        return output.getvalue()

    def _xml(self, content: str) -> str:
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", content, re.IGNORECASE):
            raise SanitizationError("XML DTDs and entity declarations are not supported.")
        try:
            parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
            root = ET.fromstring(content, parser=parser)
            for element in root.iter():
                if isinstance(element.tag, str):
                    local_name = element.tag.rsplit("}", 1)[-1]
                    kind = self._field_rules.get(local_name.casefold())
                    if _secret_name(local_name) or kind == FieldType.SECRET:
                        for child in list(element):
                            element.remove(child)
                        element.text = "[REDACTED]"
                    elif kind is not None and len(element):
                        raise SanitizationError("Typed XML fields must contain scalar text.")
                    elif element.text:
                        element.text = self._field_text(
                            element.tag.rsplit("}", 1)[-1], element.text
                        )
                elif element.text:
                    element.text = self.text(element.text)
                if element.tail:
                    element.tail = self.text(element.tail)
                for name, value in element.attrib.items():
                    element.set(
                        name,
                        self._field_text(name.rsplit("}", 1)[-1], value),
                    )
            return ET.tostring(root, encoding="unicode") + "\n"
        except (ET.ParseError, ValueError, RecursionError):
            raise SanitizationError("XML could not be processed safely.") from None

    @staticmethod
    def _line_ending(line: str) -> str:
        return "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""

    def _table(self, lines: list[str], start: int) -> tuple[str, int] | None:
        separator = lines[start + 1].rstrip("\r\n")
        if re.fullmatch(r"[ \t]*-{2,}(?:[ \t]+-{2,})*[ \t]*", separator) is None:
            return None
        columns = list(re.finditer(r"-+", separator))
        offsets = [column.start() for column in columns]
        header = lines[start].rstrip("\r\n")
        names = [
            header[offset:offsets[i + 1] if i + 1 < len(offsets) else len(header)].strip()
            for i, offset in enumerate(offsets)
        ]
        if not any(name.casefold() in self._field_rules or _secret_name(name) for name in names):
            return None
        if any(not name for name in names) or len({name.casefold() for name in names}) != len(names):
            raise SanitizationError("Ambiguous table headers; use an untruncated CSV export.")
        rows: list[list[str]] = []
        endings = [self._line_ending(lines[start]), self._line_ending(lines[start + 1])]
        end = start + 2
        while end < len(lines):
            raw = lines[end].rstrip("\r\n")
            possible_field = re.match(r"^[ \t]*([a-zA-Z_][a-zA-Z0-9_]*)[ \t]+:", raw)
            if (
                not raw.strip() or re.match(r"^PS[ \t]+[^>\r\n]*>", raw.lstrip())
                or (
                    possible_field is not None
                    and (
                        possible_field[1].casefold() in self._field_rules
                        or _secret_name(possible_field[1])
                    )
                )
            ):
                break
            if "\t" in raw or "\t" in header or raw[:offsets[0]].strip() or any(
                offset > 0 and len(raw) >= offset and not raw[offset - 1].isspace()
                for offset in offsets[1:]
            ):
                raise SanitizationError("Ambiguous or wrapped table rows; use an untruncated CSV export.")
            cells = [
                raw[offset:offsets[i + 1] if i + 1 < len(offsets) else len(raw)].strip()
                for i, offset in enumerate(offsets)
            ]
            if len(cells) > 1 and not cells[0] and any(cells[1:]):
                raise SanitizationError("Ambiguous continuation row; use an untruncated CSV export.")
            for name, cell in zip(names, cells):
                if name.casefold() in self._field_rules and cell.endswith(("...", "\u2026")):
                    raise SanitizationError("A typed table value is truncated; use an untruncated CSV export.")
            rows.append([self._field_text(name, cell) for name, cell in zip(names, cells)])
            endings.append(self._line_ending(lines[end]))
            end += 1
        widths = [
            max([len(name), *(len(row[i]) for row in rows)])
            for i, name in enumerate(names)
        ]
        rendered = [names, ["-" * width for width in widths], *rows]
        indent = " " * offsets[0]
        output = "".join(
            indent + "  ".join(
                cell.ljust(widths[i]) if i < len(widths) - 1 else cell
                for i, cell in enumerate(row)
            ).rstrip() + ending
            for row, ending in zip(rendered, endings)
        )
        return output, end

    def _document_text(self, content: str) -> str:
        lines = content.splitlines(keepends=True)
        result = []
        pending: list[str] = []
        position = 0
        while position < len(lines):
            table = self._table(lines, position) if position + 1 < len(lines) else None
            if table is not None:
                result.append(self.text("".join(pending)))
                pending.clear()
                block, position = table
                result.append(block)
                continue
            field = re.match(
                rf"^[ \t]*(?P<name>{self._context_name.pattern})[ \t]*:[ \t]*(?P<value>[^\r\n]*)",
                lines[position], re.IGNORECASE,
            )
            end = position + 1
            if field is not None:
                parts = [field["value"]]
                while end < len(lines):
                    continuation = lines[end].rstrip("\r\n")
                    indentation = len(continuation) - len(continuation.lstrip(" \t"))
                    if not continuation.strip() or indentation < field.start("value"):
                        break
                    parts.append(continuation.lstrip(" \t"))
                    end += 1
                if len(parts) > 1:
                    result.append(self.text("".join(pending)))
                    pending.clear()
                    result.append(
                        lines[position][:field.start("value")]
                        + self._field_text(field["name"], " ".join(parts))
                        + self._line_ending(lines[end - 1])
                    )
                    position = end
                    continue
            pending.append(lines[position])
            position += 1
        result.append(self.text("".join(pending)))
        return "".join(result)

    def sanitize(
        self, content: str, *, format: str = "txt", output_format: str | None = None
    ) -> str:
        """Process supported UTF-8 content; errors contain no source excerpts."""
        if output_format not in {None, format}:
            if format == "csv" and output_format == "txt":
                return self._csv(content, as_text=True)
            raise SanitizationError("Only CSV input supports conversion to TXT output.")
        if format in {"txt", "log"}:
            return self._document_text(content)
        if format == "json":
            return self._json(content)
        if format == "csv":
            return self._csv(content)
        if format == "xml":
            return self._xml(content)
        raise SanitizationError("Unsupported input format.")
