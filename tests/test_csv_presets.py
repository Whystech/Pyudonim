import csv
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from pseudonym import Sanitizer, SanitizationError
from pseudonym.templates import BUILTIN_TEMPLATES, FieldRule, FieldType, Template


KEY = bytes(range(32))


def sanitize_row(template, row):
    source = io.StringIO(newline="")
    writer = csv.writer(source)
    writer.writerow(row)
    writer.writerow(row.values())
    engine = Sanitizer(KEY, template=BUILTIN_TEMPLATES[template])
    output = engine.sanitize(source.getvalue(), format="csv")
    parsed = list(csv.DictReader(io.StringIO(output, newline=""), strict=True))
    if len(parsed) != 1 or list(parsed[0]) != list(row):
        raise AssertionError("CSV structure changed")
    return parsed[0]


class CsvPresetTests(unittest.TestCase):
    def test_extended_trace_protects_aliases_lists_and_metadata_but_keeps_counters(self):
        row = {
            "message_subject": "Synthetic private meeting",
            "client_hostname": "NODEALPHA", "server_hostname": "192.0.2.9",
            "client_ip": "192.0.2.8", "tenant_id": "12345678-9abc-4def-8123-123456789abc",
            "sender_address": "avery@example.com", "return_path": "<>",
            "recipient_address": 'avery@example.com; "Morgan, Riley" <riley@example.net>',
            "related_recipient_address": "",
            "connector_id": "Synthetic customer connector",
            "custom_data": (
                "S:DeliveryPriority=Normal;S:MsgRecipCount=2;S:AccountForest=forest-private;"
                "S:MailboxGuid=arbitrary/list;S:Password=synthetic-secret"
            ),
            "recipient_status": "250 2.1.5 Private recipient accepted",
            "source_context": "Private pipeline name",
            "message_info": "SRV=NODEALPHA;LSRV=NODEBETA",
            "reference": "0123456789",
            "source": "SMTP", "event_id": "RECEIVE", "recipient_count": "2",
            "total_bytes": "4028", "date_time_utc": "2026-01-02T03:04:05Z",
        }
        out = sanitize_row("ExchangeOnline", row)
        self.assertEqual(out["return_path"], "<>")
        self.assertEqual(out["related_recipient_address"], "")
        self.assertIn("S:DeliveryPriority=Normal;S:MsgRecipCount=2;", out["custom_data"])
        self.assertIn("S:AccountForest=field-", out["custom_data"])
        self.assertIn("S:Password=[REDACTED]", out["custom_data"])
        self.assertTrue(out["recipient_status"].startswith("250 2.1.5 field-"))
        self.assertTrue(out["server_hostname"].startswith("ip-"))
        self.assertIn("; name-", out["recipient_address"])
        for field in ("source", "event_id", "recipient_count", "total_bytes", "date_time_utc"):
            self.assertEqual(out[field], row[field])
        for raw in (
            "Synthetic private meeting", "NODEALPHA", "NODEBETA", "forest-private",
            "synthetic-secret", "avery@example.com", "riley@example.net", "Morgan, Riley",
            "Private pipeline name", "0123456789", "arbitrary/list",
        ):
            self.assertNotIn(raw, json.dumps(out))
        separators = sanitize_row("ExchangeOnline", {"recipient_status": ";;", "reference": " ; "})
        self.assertEqual(separators, {"recipient_status": ";;", "reference": " ; "})

    def test_audit_json_preserves_structure_and_technical_fields_not_unknown_scalars(self):
        audit = {
            "Operation": "MailItemsAccessed", "RecordType": 50, "ExternalAccess": False,
            "UserId": "avery@example.com", "UnknownNumericIdentifier": 908172635,
            "Folder": {"Path": "Private folder", "Secret": {"Value": "synthetic-secret"}},
            "Parameters": [
                {"Name": "Operation", "Value": "Update"},
                {"Name": "Password", "Value": "another-secret"},
                {"Name": "UnfamiliarParameter", "Value": "private-value"},
                {"name": "password", "value": {"nested": "nested-secret"}},
            ],
            "AffectedItems": [{"Subject": "Private subject", "Size": 128}],
            "ExtraProperties": json.dumps({"DisplayName": "Avery Morgan"}),
        }
        out = sanitize_row("Microsoft365Audit", {
            "UserId": "avery@example.com", "AuditData": json.dumps(audit), "Operation": "Read",
        })
        nested = json.loads(out["AuditData"])
        self.assertEqual(nested["Operation"], "MailItemsAccessed")
        self.assertEqual(nested["RecordType"], 50)
        self.assertIs(nested["ExternalAccess"], False)
        self.assertEqual(nested["Folder"]["Secret"], "[REDACTED]")
        self.assertEqual(nested["Parameters"][0], {"Name": "Operation", "Value": "Update"})
        self.assertEqual(nested["Parameters"][1]["Value"], "[REDACTED]")
        self.assertEqual(nested["Parameters"][3]["value"], "[REDACTED]")
        self.assertEqual(nested["AffectedItems"][0]["Size"], 128)
        self.assertIsInstance(nested["UnknownNumericIdentifier"], str)
        self.assertIsInstance(json.loads(nested["ExtraProperties"]), dict)
        for raw in (
            "avery@example.com", "Private folder", "synthetic-secret", "another-secret",
            "private-value", "Private subject", "Avery Morgan", "908172635", "nested-secret",
        ):
            self.assertNotIn(raw, out["AuditData"])

    def test_other_schema_presets_protect_customer_fields_without_hiding_technical_columns(self):
        cases = [
            ("MailSecurity", {"Sender display name": "Avery Morgan", "To": '"Morgan, Riley" <riley@example.net>',
                              "Context": "Private context", "Delivery action": "Delivered"}),
            ("MailboxReports", {"User Principal Name": "opaque-user-hash", "Display Name": "Avery Morgan",
                                "Send Count": "12"}),
            ("IdentityAudit", {"ActorDisplayName": "Avery Morgan", "Target1ModifiedProperty1OldValue": "Old private value",
                               "AdditionalDetail1Value": "New private value", "Result": "success"}),
            ("CalendarDiagnostics", {"Sender": '"Morgan, Riley" <riley@example.net>', "Location": "Private office",
                                     "SubjectProperty": "Private meeting", "ItemVersion": "3"}),
            ("ResourceDiagnostics", {"resourceId": "private-resource", "attributes": '{"label":"Private label","id":123}',
                                     "context": '{"request":{"token":"synthetic-secret"}}', "success": "true"}),
            ("SupportCases", {"Case number": "908172635", "Customer title": "Private customer",
                              "Internal title": "Private project", "Priority": "1"}),
            ("PowerShellFormatting", {"shapeInfo": "Private object", "pageHeaderEntry": "Private title"}),
            ("DNSDiagnostics", {"MX records": "10 private.mail.example.com"}),
            ("ApplicationUsage", {"TenantID": "12345678-9abc-4def-8123-123456789abc",
                                   "AppID": "22345678-9abc-4def-8123-123456789abc", "CallVolume": "9"}),
            ("DirectoryExport", {"Name": "Avery Morgan", "GUID": "12345678-9abc-4def-8123-123456789abc"}),
        ]
        technical = {"Delivery action", "Send Count", "Result", "ItemVersion", "success", "Priority", "CallVolume"}
        for preset, row in cases:
            with self.subTest(preset=preset):
                out = sanitize_row(preset, row)
                for field, raw in row.items():
                    if field in technical:
                        self.assertEqual(out[field], raw)
                    else:
                        self.assertNotEqual(out[field], raw)
                        self.assertNotIn(raw, out[field])

    def test_structured_fields_fail_closed_and_never_log_or_stage_data(self):
        template = Template("Application", (
            FieldRule("Payload", FieldType.JSON_DATA), FieldRule("Diagnostic", FieldType.METADATA),
        ))
        engine = Sanitizer(
            KEY, template=template, collect_reverse=True,
            manual_replacements={"synthetic-secret": "must-not-appear"},
        )
        with (
            patch.object(Path, "open", side_effect=AssertionError("Unexpected file access")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected staging")),
        ):
            for value in ('{"x":', '{"x":1,"x":2}', '{"x":NaN}'):
                with self.subTest(value=value), self.assertRaises(SanitizationError):
                    engine.sanitize(json.dumps({"Payload": value}), format="json")
            with self.assertRaises(SanitizationError):
                engine.sanitize(json.dumps({
                    "Payload": {"Name": "Operation", "Key": "Password", "Value": "synthetic-secret"}
                }), format="json")
            source = {"Payload": {"password": {"value": "synthetic-secret"}, "unknown": 12345},
                      "Diagnostic": "S:token=synthetic-secret;X=private-value"}
            out = json.loads(engine.sanitize(json.dumps(source), format="json"))
        self.assertEqual(out["Payload"]["password"], "[REDACTED]")
        self.assertNotIn("synthetic-secret", json.dumps(out))
        self.assertNotIn("must-not-appear", json.dumps(out))
        restored, _ = engine.reverse_lookup.restore(json.dumps(out))
        self.assertNotIn("synthetic-secret", restored)
        with self.assertRaises(SanitizationError):
            sanitize_row("ExchangeOnline", {"recipient_address": "a@example.com;;b@example.com"})

