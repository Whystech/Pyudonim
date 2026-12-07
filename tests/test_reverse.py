import unittest

from pseudonym import Sanitizer, SanitizationError
from pseudonym.reverse import ReverseLookup
from pseudonym.templates import FieldRule, FieldType, Template


KEY = bytes(range(32))


class ReverseTests(unittest.TestCase):
    def test_typed_fields_identifiers_and_components_round_trip(self):
        engine = Sanitizer(KEY, collect_reverse=True)
        original = (
            "DisplayName : Avery Morgan\n"
            "PrimarySmtpAddress : avery@contoso.com\n"
            "ExchangeGuid : 12345678-9abc-4def-8123-123456789abc\n"
            "Subject : A private meeting\n"
        )
        sanitized = engine.sanitize(original)
        restored, count = engine.reverse_lookup.restore(sanitized)
        self.assertEqual(restored, original)
        self.assertGreaterEqual(count, 4)
        address = engine.text("avery@contoso.com")
        command = f'Get-Mailbox -Identity "{address}"'
        self.assertEqual(
            engine.reverse_lookup.restore(command)[0],
            'Get-Mailbox -Identity "avery@contoso.com"',
        )
        domain = address.split("@")[1]
        self.assertEqual(engine.reverse_lookup.restore(domain)[0], "contoso.com")

    def test_manual_outputs_are_reversed_once_and_partial_tokens_are_not_matched(self):
        engine = Sanitizer(
            KEY, collect_reverse=True,
            manual_replacements={"First Customer": "second", "second": "third"},
        )
        self.assertEqual(engine.text("First Customer second"), "second third")
        restored, count = engine.reverse_lookup.restore("second third second-suffix Xsecond")
        self.assertEqual(restored, "First Customer second second-suffix Xsecond")
        self.assertEqual(count, 2)

    def test_ambiguous_values_block_instead_of_guessing_including_merged_datasets(self):
        lookup = ReverseLookup()
        lookup.remember("Avery", "person")
        other = ReverseLookup()
        other.remember("Morgan", "person")
        lookup.merge(other)
        with self.assertRaisesRegex(SanitizationError, "multiple originals"):
            lookup.restore("Get-Mailbox person")
        lookup.clear()
        with self.assertRaisesRegex(SanitizationError, "No session mappings"):
            lookup.restore("person")

    def test_redacted_secrets_and_url_credentials_are_not_recoverable(self):
        template = Template(
            "App", (FieldRule("Endpoint", FieldType.URL), FieldRule("Password", FieldType.SECRET)),
        )
        engine = Sanitizer(KEY, template=template, collect_reverse=True)
        output = engine.sanitize(
            "Password : synthetic-secret\nEndpoint : https://user:password@contoso.com/private?token=secret"
        )
        restored, _ = engine.reverse_lookup.restore(output)
        for secret in ("synthetic-secret", "user:password", "/private", "token=secret"):
            self.assertNotIn(secret, restored)
        self.assertIn("[REDACTED]", restored)
        self.assertIsNone(Sanitizer(KEY).reverse_lookup)
        guarded = Sanitizer(
            KEY, collect_reverse=True,
            sensitive_terms=["Authorization: Bearer synthetic-secret"],
        )
        guarded.sanitize(
            "Subject : Authorization: Bearer synthetic-secret\nPrimarySmtpAddress : avery@contoso.com"
        )
        hidden = guarded.sanitize("Subject : Authorization: Bearer synthetic-secret")
        restored, count = guarded.reverse_lookup.restore(hidden)
        self.assertEqual(restored, hidden)
        self.assertEqual(count, 0)

    def test_structured_values_restore_into_commands_not_serialized_documents(self):
        engine = Sanitizer(KEY, collect_reverse=True)
        engine.sanitize('{"DisplayName":"Avery Morgan","InternalMessageId":12345}', format="json")
        name = engine.sanitize("DisplayName : Avery Morgan").split(" : ")[1]
        identifier = engine.sanitize("InternalMessageId : 12345").split(" : ")[1]
        restored, count = engine.reverse_lookup.restore(f'"{name}" {identifier} unknown-value')
        self.assertEqual(restored, '"Avery Morgan" 12345 unknown-value')
        self.assertEqual(count, 2)
