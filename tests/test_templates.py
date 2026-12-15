import csv
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid
import xml.etree.ElementTree as ET

from pseudonym import SanitizationError, Sanitizer
from pseudonym.local_io import load_template, save_template
from pseudonym.templates import EXCHANGE_ONLINE, GENERAL, FieldRule, FieldType, Template


KEY = bytes(range(32))


class TemplateTests(unittest.TestCase):
    def test_trace_message_ids_accept_single_label_hosts_in_csv_and_text(self):
        source = (
            'message_id,Status\r\n'
            '"<synthetic-id@MAILNODE01>",Delivered\r\n'
            '"<another-id@relay.example.com>",Pending\r\n'
        )
        engine = Sanitizer(KEY)
        csv_output = engine.sanitize(source, format="csv")
        rows = list(csv.reader(io.StringIO(csv_output, newline="")))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0], ["message_id", "Status"])
        self.assertRegex(rows[1][0], r"^<message-[0-9a-f]{24}@host-[0-9a-f]{24}>$")
        self.assertEqual(rows[1][1], "Delivered")
        self.assertEqual(rows[2][1], "Pending")
        host = engine.sanitize("ServerName : MAILNODE01").split(" : ")[1]
        self.assertTrue(rows[1][0].endswith("@" + host + ">"))
        self.assertEqual(
            rows[2][0], engine.sanitize("MessageId : <another-id@relay.example.com>").split(" : ")[1]
        )
        readable = engine.sanitize(source, format="csv", output_format="txt")
        self.assertIn(rows[1][0], readable)
        for raw in ("synthetic-id", "MAILNODE01", "another-id", "relay.example.com"):
            self.assertNotIn(raw, csv_output)
            self.assertNotIn(raw, readable)

    def test_csv_stays_csv_unless_readable_text_is_explicitly_requested(self):
        source = io.StringIO(newline="")
        writer = csv.writer(source)
        writer.writerow(["SenderAddress", "Subject", "Status", "TechnicalNotes", "Empty"])
        writer.writerow([
            "avery@contoso.com", "Private subject", "Delivered",
            'First, "quoted" line\r\nSecond line', "",
        ])
        writer.writerow(["<>", "Another subject", "Pending", "tab\tvalue", ""])
        engine = Sanitizer(KEY)
        content = source.getvalue()
        csv_output = engine.sanitize(content, format="csv")
        rows = list(csv.reader(io.StringIO(csv_output, newline="")))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1][3:], ['First, "quoted" line\r\nSecond line', ""])
        self.assertEqual(rows[2][0], "<>")
        self.assertEqual(rows[2][2:], ["Pending", "tab\tvalue", ""])
        self.assertNotIn("Private subject", csv_output)
        readable = engine.sanitize(content, format="csv", output_format="txt")
        self.assertEqual(readable.count("Record "), 2)
        self.assertIn('"TechnicalNotes" : "First, \\"quoted\\" line\\r\\nSecond line"', readable)
        self.assertIn('"Empty" : ""', readable)
        self.assertIn('"Status" : "Delivered"', readable)
        self.assertIn(rows[1][0], readable)
        self.assertNotIn("avery@contoso.com", readable)
        self.assertNotIn("Private subject", readable)
        for output_format in (None, "txt"):
            with self.subTest(output_format=output_format), self.assertRaises(SanitizationError):
                engine.sanitize("SenderAddress,Subject\none", format="csv", output_format=output_format)
        with self.assertRaisesRegex(SanitizationError, "Only CSV"):
            engine.sanitize("{}", format="json", output_format="txt")

    def test_cli_explicit_csv_to_text_and_default_csv_file_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            source = path / "trace.csv"
            source.write_text('SenderAddress,Subject,Status\navery@contoso.com,"Private, subject",Delivered\n')
            for output_format in (None, "txt"):
                output = path / ("sanitized.txt" if output_format else "sanitized.csv")
                args = [
                    sys.executable, "-B", "-m", "pseudonym",
                    "--input", str(source), "--format", "csv", "--output", str(output),
                ]
                if output_format:
                    args.extend(["--output-format", output_format])
                result = subprocess.run(
                    args, capture_output=True, env=dict(os.environ, PSEUDONYM_KEY=KEY.hex()),
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                text = output.read_text()
                self.assertNotIn("Private, subject", text)
                if output_format:
                    self.assertIn("Record 1", text)
                else:
                    self.assertEqual(list(csv.reader(io.StringIO(text)))[1][2], "Delivered")

    def test_templates_are_metadata_only_and_reject_invalid_schemas(self):
        template = Template(
            "Network",
            (FieldRule("Device MAC", FieldType.MAC), FieldRule("Ticket", FieldType.OTHER)),
            detect=(FieldType.MAC,), term_type=FieldType.NAME,
        )
        self.assertEqual(Template.from_json(template.to_json()), template)
        document = json.loads(template.to_json())
        self.assertEqual(set(document), {"schema_version", "name", "fields", "detect", "term_type"})
        for update in (
            {"manual_replacements": {"raw-marker": "replacement"}},
            {"sensitive_terms": ["raw-marker"]},
            {"fields": [{"name": "Field", "type": "UNSUPPORTED"}]},
            {"fields": [{"name": "Field", "type": "OTHER"}, {"name": "FIELD", "type": "GUID"}]},
            {"fields": [{"name": "Field", "type": "OTHER", "value": "raw-marker"}]},
            {"detect": ["NAME"]},
            {"schema_version": True},
            {"name": []},
        ):
            with self.subTest(update=update), self.assertRaises(SanitizationError) as caught:
                Template.from_json(json.dumps(document | update))
            self.assertNotIn("raw-marker", str(caught.exception))
        with self.assertRaises(SanitizationError):
            Template.from_json('{"name":"one","name":"two"}')

    def test_templates_save_explicit_definitions_only_and_never_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "network.json"
            template = Template("Network", (FieldRule("MAC", FieldType.MAC),))
            with (
                patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected staging")),
                patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
            ):
                save_template(path, template)
                self.assertEqual(load_template(path), template)
                before = path.read_bytes()
                with self.assertRaises(FileExistsError):
                    save_template(path, GENERAL)
                self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(Path(directory).iterdir()), [path])
        with (
            patch("pseudonym.local_io.MAX_TEMPLATE_BYTES", 8),
            patch.object(Path, "open", return_value=io.BytesIO(b'{"raw-marker":"too large"}')),
            self.assertRaises(SanitizationError),
        ):
            load_template(Path("template.json"))

    def test_custom_field_names_determine_type_without_exchange_coupling(self):
        guid = "12345678-9abc-4def-8123-123456789abc"
        template = Template(
            "Application",
            (
                FieldRule("Ticket[ID]", FieldType.GUID),
                FieldRule("Contact", FieldType.EMAIL),
                FieldRule("Business Notes", FieldType.OTHER),
                FieldRule("Credential", FieldType.SECRET),
                FieldRule("Release", FieldType.VERSION),
            ),
            detect=(),
        )
        engine = Sanitizer(KEY, template=template)
        source = {
            "Ticket[ID]": guid, "Contact": "avery@contoso.com",
            "Business Notes": "Private case details", "Credential": {"value": "opaque-secret"},
            "Release": "1.2.3.4", "Unconfigured": "avery@contoso.com",
        }
        result = json.loads(engine.sanitize(json.dumps(source), format="json"))
        self.assertNotEqual(result["Ticket[ID]"], guid)
        self.assertEqual(uuid.UUID(result["Ticket[ID]"]).version, 4)
        self.assertIn("@domain-", result["Contact"])
        self.assertTrue(result["Business Notes"].startswith("field-"))
        self.assertEqual(result["Credential"], "[REDACTED]")
        self.assertEqual(result["Release"], "1.2.3.4")
        self.assertEqual(result["Unconfigured"], source["Unconfigured"])
        self.assertEqual(engine.text("Name : Avery Morgan"), "Name : Avery Morgan")
        self.assertEqual(engine.text("TicketXID : raw"), "TicketXID : raw")

    def test_mac_addresses_are_consistent_and_locally_administered(self):
        engine = Sanitizer(KEY)
        colon = engine.text("00:11:22:33:44:55")
        dashed = engine.text("00-11-22-33-44-55")
        dotted = engine.text("0011.2233.4455")
        self.assertNotEqual(colon, "00:11:22:33:44:55")
        self.assertEqual(colon.replace(":", ""), dashed.replace("-", ""))
        self.assertEqual(colon.replace(":", ""), dotted.replace(".", ""))
        first_octet = int(colon[:2], 16)
        self.assertEqual(first_octet & 3, 2)
        custom = Template("Hardware", (FieldRule("NIC", FieldType.MAC),), detect=())
        self.assertEqual(Sanitizer(KEY, template=custom).text("NIC : 00:11:22:33:44:55"), "NIC : " + colon)
        with self.assertRaises(SanitizationError):
            Sanitizer(KEY, template=custom).text("NIC : raw-marker")

    def test_message_ids_preserve_domain_relationships_and_opaque_ids_are_hidden(self):
        engine = Sanitizer(KEY)
        message = "<opaque-original@contoso.com>"
        fields = {"MessageId": message, "InternetMessageId": message, "InternalMessageId": 12345}
        result = json.loads(engine.sanitize(json.dumps(fields), format="json"))
        self.assertEqual(result["MessageId"], result["InternetMessageId"])
        self.assertEqual(
            result["MessageId"],
            engine.text("MessageId : <opaque-original@CONTOSO.COM>").split(" : ")[1],
        )
        self.assertIn("@" + engine.text("contoso.com"), result["MessageId"])
        self.assertTrue(result["MessageId"].startswith("<message-"))
        self.assertTrue(result["MessageId"].endswith(">"))
        self.assertNotIn("opaque-original", result["MessageId"])
        self.assertTrue(result["InternalMessageId"].startswith("id-"))
        opaque = engine.text("MessageId : unusual opaque identifier").split(" : ")[1]
        self.assertTrue(opaque.startswith("message-"))

    def test_types_work_in_csv_xml_and_literal_terms(self):
        template = Template(
            "Devices",
            (FieldRule("Device", FieldType.HOSTNAME), FieldRule("NIC", FieldType.MAC)),
            detect=(), term_type=FieldType.NAME,
        )
        engine = Sanitizer(KEY, template=template, sensitive_terms=["Avery Morgan"])
        self.assertTrue(engine.text("Avery Morgan").startswith("name-"))
        self.assertIn("host-", engine.text("Device : NODE01"))
        source = "Device,NIC\nNODE01,00:11:22:33:44:55\n"
        rows = list(csv.reader(io.StringIO(engine.sanitize(source, format="csv"))))
        root = ET.fromstring(engine.sanitize(
            '<root Device="NODE01"><NIC>00:11:22:33:44:55</NIC></root>', format="xml"
        ))
        self.assertEqual(rows[1], [root.attrib["Device"], root.findtext("NIC")])

    def test_other_types_hide_values_and_invalid_declared_types_fail_safely(self):
        fields = (
            FieldRule("Link", FieldType.URL), FieldRule("Telephone", FieldType.PHONE),
            FieldRule("Account", FieldType.IDENTIFIER),
        )
        engine = Sanitizer(KEY, template=Template("Service", fields))
        source = {
            "Link": "https://contoso.com/private/customer?access_token=opaque",
            "Telephone": "+1 (202) 555-0100", "Account": 123456,
        }
        result = json.loads(engine.sanitize(json.dumps(source), format="json"))
        self.assertTrue(result["Link"].startswith("https://domain-"))
        for raw in ("contoso.com", "/private/customer", "opaque"):
            self.assertNotIn(raw, result["Link"])
        self.assertTrue(result["Telephone"].startswith("phone-"))
        self.assertTrue(result["Account"].startswith("id-"))
        for kind in (FieldType.GUID, FieldType.EMAIL, FieldType.IP, FieldType.MAC, FieldType.URL, FieldType.PHONE):
            template = Template("Strict", (FieldRule("Sensitive", kind),))
            with self.subTest(kind=kind), self.assertRaises(SanitizationError) as caught:
                Sanitizer(KEY, template=template).text("Sensitive : raw-marker")
            self.assertNotIn("raw-marker", str(caught.exception))

    def test_exchange_preset_matches_message_trace_and_mailbox_fields(self):
        engine = Sanitizer(KEY, template=EXCHANGE_ONLINE)
        content = (
            "SenderAddress : avery@contoso.com\n"
            "RecipientAddress : recipient@contoso.com\n"
            "MessageTraceId : 123456789abc4def8123123456789abc\n"
            "NetworkMessageId : 00000000-0000-0000-0000-000000000000\n"
            "Subject : Private diagnostic subject\n"
            "ServerName : NODE01\n"
            "ServerLegacyDN : /o=ExchangeLabs/ou=Admin/cn=Servers/cn=NODE01\n"
            "AdminDisplayVersion : Version 15.21 (Build 688.10)\n"
            "Id : Avery Morgan\n"
            "ForwardingAddress : Avery Morgan\n"
            "Status : Delivered\n"
        )
        result = engine.sanitize(content)
        for raw in ("avery@", "recipient@", "Private diagnostic subject", "NODE01", "Avery Morgan"):
            self.assertNotIn(raw, result)
        server = engine.text("ServerName : NODE01").split(" : ")[1]
        self.assertIn("/cn=Servers/cn=" + server, result)
        self.assertIn("00000000-0000-0000-0000-000000000000", result)
        self.assertIn("Version 15.21 (Build 688.10)", result)
        self.assertIn("Status : Delivered", result)
        self.assertEqual(engine.text("SenderAddress : <>"), "SenderAddress : <>")

    def test_standard_powershell_tables_use_template_columns_and_expand_widths(self):
        engine = Sanitizer(KEY)
        columns = ["Received", "SenderAddress", "RecipientAddress", "Subject", "Status"]
        widths = [22, 24, 24, 30, 12]

        def line(cells):
            return " ".join(cell.ljust(width) for cell, width in zip(cells, widths)).rstrip() + "\r\n"

        content = (
            line(columns) + line(["-" * len(name) for name in columns])
            + line(["12/7/2026 10:00:00 AM", "avery@contoso.com", "other@contoso.com", "Private report for customer", "Delivered"])
            + line(["12/7/2026 10:01:00 AM", "avery@contoso.com", "other@contoso.com", "Another private report", "Pending"])
            + "\r\nPS C:\\> Get-Mailbox\r\nName : Avery Morgan\r\n"
        )
        result = engine.sanitize(content, format="log")
        self.assertNotIn("Private report", result)
        self.assertNotIn("Another private report", result)
        self.assertNotIn("Avery Morgan", result)
        self.assertNotIn("avery@contoso.com", result)
        sender = engine.text("avery@contoso.com")
        subject = engine.text("Subject : Private report for customer").split(" : ")[1]
        self.assertEqual(result.count(sender), 2)
        self.assertIn(subject, result)
        self.assertIn("12/7/2026 10:00:00 AM", result)
        self.assertIn("Delivered", result)
        self.assertIn("PS C:\\> Get-Mailbox", result)
        self.assertEqual(content.count("\r\n"), result.count("\r\n"))

    def test_wrapped_lists_are_concealed_and_ambiguous_tables_block_export(self):
        engine = Sanitizer(KEY)
        content = (
            "Subject : confidential information\n"
            "          continued private details\n"
            "Status  : Delivered\n"
        )
        result = engine.sanitize(content)
        self.assertNotIn("private details", result)
        self.assertNotIn("confidential", result)
        self.assertIn("Status  : Delivered", result)
        for content in (
            "SenderAddress     Subject\n-------------     -------\navery@conto...    Private\n",
            "SenderAddress Subject\n------------- -------\navery@contoso.com Private\n",
            "Name     Subject\n----     -------\n         Private continuation\n",
        ):
            with self.subTest(content=content), self.assertRaises(SanitizationError) as caught:
                engine.sanitize(content)
            self.assertNotIn("Private", str(caught.exception))

    def test_secret_and_version_term_types_do_not_allow_unsafe_fallbacks(self):
        secret = Template("Secrets", (FieldRule("Credential", FieldType.SECRET),), term_type=FieldType.SECRET)
        engine = Sanitizer(
            KEY, template=secret, sensitive_terms=["opaque-secret"], sensitive_fields=["Credential"],
            manual_replacements={"opaque-secret": "not-redacted"},
        )
        self.assertEqual(engine.text("opaque-secret"), "[REDACTED]")
        self.assertEqual(engine.text("Credential : opaque-secret"), "Credential : [REDACTED]")
        version = Template("Versions", term_type=FieldType.VERSION)
        with self.assertRaises(SanitizationError):
            Sanitizer(KEY, template=version, sensitive_terms=["invalid-version"]).text("invalid-version")

    def test_template_engine_does_not_log_or_stage_inputs(self):
        engine = Sanitizer(KEY, template=Template(
            "Devices", (FieldRule("NIC", FieldType.MAC), FieldRule("Details", FieldType.OTHER)),
        ))
        with (
            patch("builtins.open", side_effect=AssertionError("Unexpected file access")),
            patch("io.open", side_effect=AssertionError("Unexpected file access")),
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected staging")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
        ):
            result = engine.sanitize("NIC : 00:11:22:33:44:55\nDetails : confidential details")
        self.assertNotIn("00:11:22:33:44:55", result)
        self.assertNotIn("confidential details", result)

    def test_cli_loads_custom_templates_without_writing_customer_values(self):
        with tempfile.TemporaryDirectory() as directory:
            definition = Path(directory) / "template.json"
            output = Path(directory) / "sanitized.json"
            save_template(definition, Template("Application", (FieldRule("Details", FieldType.OTHER),)))
            result = subprocess.run(
                [
                    sys.executable, "-B", "-m", "pseudonym", "--template-file", str(definition),
                    "--format", "json", "--output", str(output),
                ],
                input=b'{"Details":"raw-marker"}', capture_output=True,
                env=dict(os.environ, PSEUDONYM_KEY=KEY.hex()),
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertNotIn(b"raw-marker", output.read_bytes() + definition.read_bytes() + result.stderr)
            self.assertTrue(json.loads(output.read_text())["Details"].startswith("field-"))


if __name__ == "__main__":
    unittest.main()
