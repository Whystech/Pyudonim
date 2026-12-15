import contextlib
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
from pseudonym.cli import main


KEY = bytes(range(32))


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = Sanitizer(KEY)

    def test_domain_relationships_and_email_identity(self):
        first, second, domain, url = self.engine.text(
            "july@Contoso.com july@other.com CONTOSO.COM https://contoso.com/path"
        ).split()
        self.assertEqual(first.split("@")[1], domain)
        self.assertEqual(url, "https://" + domain + "/path")
        self.assertNotEqual(first.split("@")[0], second.split("@")[0])
        self.assertEqual(first, self.engine.text("july@contoso.com"))
        self.assertNotEqual(first, self.engine.text("July@contoso.com"))
        self.assertEqual(domain, self.engine.text("contoso.com."))

    def test_timestamps_are_not_mistaken_for_ipv6(self):
        content = "2026-12-04T09:14:56.486+02:00 ErrorCode: 550"
        self.assertEqual(content, self.engine.text(content))

    def test_multiple_manual_replacements_are_exact_and_do_not_cascade(self):
        engine = Sanitizer(KEY, manual_replacements={
            "jason@domain.com": "jack@domain2.com",
            "server.prod.com": "server1",
            "jack@domain2.com": "different-result",
        })
        source = "jason@domain.com SERVER.PROD.COM jason@domain.com"
        expected = "jack@domain2.com server1 jack@domain2.com"
        self.assertEqual(engine.text(source), expected)
        self.assertEqual(engine.text(source), expected)
        self.assertEqual(
            Sanitizer(KEY, manual_replacements={"jason@domain.com": "jason1"}).text("jason@domain.com"),
            "jason1",
        )
        self.assertEqual(
            engine.text("unrelated@contoso.com"),
            self.engine.text("unrelated@contoso.com"),
        )

    def test_manual_replacements_work_inside_fields_and_structured_formats(self):
        engine = Sanitizer(KEY, manual_replacements={"jason@domain.com": "jason1", "server.prod.com": "server1"})
        fields = {"Subject": "jason@domain.com", "Server": "server.prod.com", "Name": "jason@domain.com"}
        expected = {"Subject": "jason1", "Server": "server1", "Name": "jason1"}
        for field, value in fields.items():
            self.assertEqual(engine.text(f"{field} : {value}"), f"{field} : {expected[field]}")
        self.assertEqual(json.loads(engine.sanitize(json.dumps(fields), format="json")), expected)
        source = io.StringIO(newline="")
        csv.writer(source).writerows([fields.keys(), fields.values()])
        rows = list(csv.reader(io.StringIO(engine.sanitize(source.getvalue(), format="csv"))))
        self.assertEqual(dict(zip(rows[0], rows[1])), expected)
        root = ET.fromstring(engine.sanitize(
            '<root Server="server.prod.com"><Subject>jason@domain.com</Subject></root>', format="xml"
        ))
        self.assertEqual(root.attrib["Server"], "server1")
        self.assertEqual(root.findtext("Subject"), "jason1")

    def test_manual_partial_overlaps_hide_remaining_sensitive_fragments(self):
        engine = Sanitizer(KEY, manual_replacements={"Avery": "Jack", "jason": "jason1", "domain.com": "fiction.example"})
        subject = engine.text("Subject : Confidential details for Avery")
        self.assertIn("Jack", subject)
        self.assertNotIn("Confidential details", subject)
        self.assertIn("part-", subject)
        self.assertEqual(engine.text("jason@domain.com"), "jason1@fiction.example")
        engine = Sanitizer(KEY, manual_replacements={
            "Meeting jason@domain.com tomorrow": "Public meeting",
            "Synthetic": "Example",
            "Synthetic Customer": "Fictional Customer",
        })
        self.assertEqual(engine.text("Meeting jason@domain.com tomorrow"), "Public meeting")
        self.assertEqual(engine.text("Synthetic Customer"), "Fictional Customer")

    def test_manual_rules_reject_conflicts_and_do_not_override_secret_fields(self):
        for rules in (
            {"": "replacement"}, {"original": ""}, {"multi\nline": "replacement"},
            {"Original": "one", "original": "two"},
        ):
            with self.subTest(rules=rules), self.assertRaises(SanitizationError):
                Sanitizer(KEY, manual_replacements=rules)
        engine = Sanitizer(KEY, manual_replacements={"opaque-secret": "not-redacted"})
        self.assertEqual(
            json.loads(engine.sanitize('{"password":"opaque-secret"}', format="json")),
            {"password": "[REDACTED]"},
        )
        with self.assertRaises(SanitizationError):
            Sanitizer(KEY, manual_replacements={"one": "same", "two": "same"}).sanitize(
                '{"one":1,"two":2}', format="json",
            )
        self.assertEqual(
            Sanitizer(KEY, manual_replacements={"I": "chosen"}).text("\u0131"),
            "chosen",
        )

    def test_subject_and_custom_fields_replace_whole_values_across_formats(self):
        engine = Sanitizer(KEY, sensitive_fields=["Customer Notes", "Case[Title]"])
        fields = {
            "Subject": "Weekly report for Example Customer (case 12345)",
            "Customer Notes": "An unrelated confidential sentence: details here.",
            "Case[Title]": "Another private title",
        }
        expected = {}
        for field, value in fields.items():
            with self.subTest(field=field):
                result = engine.text(f"{field}        : {value}")
                label, replacement = result.split(" : ", 1)
                self.assertEqual(label, field + "       ")
                self.assertRegex(replacement, r"^field-[0-9a-f]{24}$")
                self.assertNotIn(value, result)
                expected[field] = replacement
                self.assertEqual(
                    engine.text(f"{field.lower()} : {value}").split(" : ")[1],
                    replacement,
                )
        self.assertEqual(
            json.loads(engine.sanitize(json.dumps(fields), format="json")),
            expected,
        )
        source = io.StringIO(newline="")
        csv.writer(source).writerows([fields.keys(), fields.values()])
        rows = list(csv.reader(io.StringIO(engine.sanitize(source.getvalue(), format="csv"))))
        self.assertEqual(dict(zip(rows[0], rows[1])), expected)
        xml_fields = {"Subject": fields["Subject"]}
        root = ET.Element("root", xml_fields)
        ET.SubElement(root, "Subject").text = fields["Subject"]
        parsed = ET.fromstring(engine.sanitize(ET.tostring(root, encoding="unicode"), format="xml"))
        self.assertEqual(parsed.attrib["Subject"], expected["Subject"])
        self.assertEqual(parsed.findtext("Subject"), expected["Subject"])
        nested = json.loads(engine.sanitize(
            json.dumps({"Subject": [fields["Subject"], {"text": fields["Subject"]}, None]}),
            format="json",
        ))
        self.assertEqual(
            nested["Subject"],
            [expected["Subject"], {"text": expected["Subject"]}, None],
        )

    def test_sensitive_fields_are_exact_and_do_not_override_secret_redaction(self):
        engine = Sanitizer(KEY, sensitive_fields=["CustomField", "password"], sensitive_terms=["Subject"])
        content = (
            "Subject : confidential title\r\n"
            "OtherSubject : public title\r\n"
            "Subject : \r\n"
            "CustomField :   private value  \r\n"
            "password : opaque-secret\r\n"
            "WhenCreated : 4/7/2026 11:19:19 AM\r\n"
        )
        result = engine.text(content)
        self.assertNotIn("confidential title", result)
        self.assertIn("Other", result)
        self.assertIn("public title", result)
        self.assertIn("Subject : \r\n", result)
        self.assertRegex(result, r"CustomField :   field-[0-9a-f]{24}  \r\n")
        self.assertIn("password :[REDACTED]", result)
        self.assertIn("WhenCreated : 4/7/2026 11:19:19 AM\r\n", result)
        self.assertEqual(self.engine.text("OtherSubject : public title"), "OtherSubject : public title")
        self.assertIn(
            "<password>[REDACTED]</password>",
            engine.sanitize("<root><password><value>opaque-secret</value></password></root>", format="xml"),
        )
        for field in ("", "Subject:", "Bad\nField"):
            with self.subTest(field=field), self.assertRaises(SanitizationError):
                Sanitizer(KEY, sensitive_fields=[field])
        with self.assertRaises(SanitizationError):
            engine.sanitize("<root><Subject>private <b>nested</b> text</Subject></root>", format="xml")

    def test_powershell_identity_fields_hide_names_and_location_suffixes(self):
        content = (
            "Investigating two soft-deleted mailboxes.\r\n"
            "PS C:\\WINDOWS\\system32> Get-Mailbox -SoftDeletedMailbox avery@contoso.com | fl\r\n"
            "Name,ExchangeGuid,WhenSoftDeleted,DisconnectReason\r\n"
            "\r\n"
            "Name             : Morgan, Avery (North-Office)\r\n"
            "ExchangeGuid     : 12345678-9abc-4def-8123-123456789abc\r\n"
            "WhenSoftDeleted  : 5/24/2026 2:05:20 PM\r\n"
            "DisconnectReason : SoftDeleted\r\n"
        )
        result = self.engine.text(content)
        for sensitive in ("Morgan", "Avery", "North-Office", "avery@contoso.com"):
            self.assertNotIn(sensitive, result)
        self.assertIn("Name             : name-", result)
        for preserved in (
            "Investigating two soft-deleted mailboxes.\r\n",
            "PS C:\\WINDOWS\\system32> Get-Mailbox -SoftDeletedMailbox ",
            "Name,ExchangeGuid,WhenSoftDeleted,DisconnectReason\r\n",
            "WhenSoftDeleted  : 5/24/2026 2:05:20 PM\r\n",
            "DisconnectReason : SoftDeleted\r\n",
        ):
            self.assertIn(preserved, result)
        self.assertEqual(content.count("\r\n"), result.count("\r\n"))

    def test_identity_fields_are_consistent_across_supported_formats(self):
        value = "Morgan, Avery (North-Office)"
        text = self.engine.text("Name : " + value).removeprefix("Name : ")
        self.assertTrue(text.startswith("name-"))
        self.assertEqual(text, self.engine.text("  DisplayName : " + value).split(" : ")[1])
        parsed_json = json.loads(self.engine.sanitize(
            json.dumps({"DisplayName": value, "Name": value}), format="json"
        ))
        self.assertEqual(parsed_json, {"DisplayName": text, "Name": text})
        csv_source = io.StringIO(newline="")
        csv.writer(csv_source).writerows([["DisplayName", "Name"], [value, value]])
        parsed_csv = list(csv.reader(io.StringIO(
            self.engine.sanitize(csv_source.getvalue(), format="csv")
        )))
        self.assertEqual(parsed_csv[1], [text, text])
        parsed_xml = ET.fromstring(self.engine.sanitize(
            f'<root DisplayName="{value}"><Name>{value}</Name></root>', format="xml"
        ))
        self.assertEqual(parsed_xml.attrib["DisplayName"], text)
        self.assertEqual(parsed_xml.findtext("Name"), text)

    def test_identity_fields_preserve_existing_identifier_relationships(self):
        for value in ("avery@contoso.com", "12345678-9abc-4def-8123-123456789abc", "10.0.0.1"):
            with self.subTest(value=value):
                self.assertEqual(
                    self.engine.text("Identity : " + value),
                    "Identity : " + self.engine.text(value),
                )
        self.assertEqual(self.engine.text("Name : \r\nDisplayName :\n"), "Name : \r\nDisplayName :\n")
        self.assertEqual(
            self.engine.text("Alias : avery.morgan").split(" : ")[1],
            self.engine.text("avery.morgan"),
        )

    def test_restart_determinism(self):
        code = (
            "from pseudonym import Sanitizer; "
            "print(Sanitizer(bytes(range(32))).text('july@contoso.com'))"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", code],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.stdout.strip(), self.engine.text("july@contoso.com"))
        self.assertEqual(result.stderr, "")

    def test_v1_known_answer(self):
        self.assertEqual(
            self.engine.text("july@contoso.com"),
            "user-a2ab3d1fc72d2b262bf92991@domain-898b1d8725586906173aaee7.example",
        )

    def test_scope_and_key_separation(self):
        value = "july@contoso.com"
        original = self.engine.text(value)
        self.assertNotEqual(original, Sanitizer(KEY, scope="case-2").text(value))
        self.assertNotEqual(original, Sanitizer(bytes(reversed(KEY))).text(value))

    def test_guid_and_ip_normalization(self):
        guid = "12345678-9abc-4def-8123-123456789abc"
        output = self.engine.text(guid)
        self.assertEqual(output, self.engine.text(guid.upper()))
        self.assertEqual(uuid.UUID(output).version, 4)
        self.assertEqual(self.engine.text("2001:db8::1"), self.engine.text("2001:0db8:0:0:0:0:0:1"))
        self.assertNotEqual(self.engine.text("10.20.30.40"), self.engine.text("10.20.30.41"))
        self.assertEqual(self.engine.text("::ffff:192.0.2.1"), self.engine.text("::ffff:c000:201"))
        with self.assertRaises(SanitizationError):
            self.engine.text("999.20.30.40")

    def test_zero_guids_remain_unchanged(self):
        zero = "00000000-0000-0000-0000-000000000000"
        for content in (zero, "{" + zero + "}", "ExchangeGuid : " + zero, "Identity : " + zero):
            with self.subTest(content=content):
                self.assertEqual(self.engine.text(content), content)
        for format, content in (
            ("json", json.dumps({"ExchangeGuid": zero, "Identity": zero})),
            ("csv", "ExchangeGuid,Identity\r\n" + zero + "," + zero + "\r\n"),
            ("xml", f'<root ExchangeGuid="{zero}"><Identity>{zero}</Identity></root>'),
        ):
            with self.subTest(format=format):
                result = self.engine.sanitize(content, format=format)
                self.assertEqual(result.count(zero), 2)

    def test_exchange_context_sanitizes_netid_and_recipient_dn_but_preserves_version(self):
        account = "001122334455ABCD"
        recipient = "00112233445566778899aabbccddeeff-short-tag"
        prefix = "/o=ExchangeLabs/ou=Exchange Administrative Group/cn=Recipients/cn="
        version = "0.20 (15.0.0.0)"
        content = (
            f"NetID             : {account}\r\n"
            f"LegacyExchangeDN  : {prefix}{recipient}\r\n"
            f"ExchangeVersion   : {version}\r\n"
            "RemoteIP          : 15.0.0.0\r\n"
        )
        result = self.engine.text(content)
        self.assertNotIn(account, result)
        self.assertNotIn(recipient, result)
        self.assertIn("NetID             : netid-", result)
        self.assertIn("LegacyExchangeDN  : " + prefix + "recipient-", result)
        self.assertIn("ExchangeVersion   : " + version + "\r\n", result)
        self.assertIn("RemoteIP          : " + self.engine.text("15.0.0.0"), result)
        self.assertEqual(content.count("\r\n"), result.count("\r\n"))
        self.assertEqual(
            self.engine.text("netid : " + account.lower()).split(" : ")[1],
            self.engine.text("NetID : " + account).split(" : ")[1],
        )

    def test_exchange_context_is_consistent_across_structured_formats(self):
        fields = {
            "NetID": "001122334455ABCD",
            "LegacyExchangeDN": "/o=ExchangeLabs/ou=Admin/cn=Recipients/cn=Synthetic, Person",
            "ExchangeVersion": "0.20 (15.0.0.0)",
        }
        expected = {
            name: self.engine.text(f"{name} : {value}").split(" : ", 1)[1]
            for name, value in fields.items()
        }
        self.assertNotEqual(expected["NetID"], fields["NetID"])
        self.assertNotIn("Synthetic, Person", expected["LegacyExchangeDN"])
        self.assertEqual(expected["ExchangeVersion"], fields["ExchangeVersion"])
        self.assertEqual(
            json.loads(self.engine.sanitize(json.dumps(fields), format="json")),
            expected,
        )
        source = io.StringIO(newline="")
        csv.writer(source).writerows([fields.keys(), fields.values()])
        rows = list(csv.reader(io.StringIO(self.engine.sanitize(source.getvalue(), format="csv"))))
        self.assertEqual(dict(zip(rows[0], rows[1])), expected)
        root = ET.Element("root", fields)
        for name, value in fields.items():
            ET.SubElement(root, name).text = value
        parsed = ET.fromstring(self.engine.sanitize(ET.tostring(root, encoding="unicode"), format="xml"))
        self.assertEqual(parsed.attrib, expected)
        self.assertEqual({child.tag: child.text for child in parsed}, expected)

    def test_exchange_context_handles_numeric_netids_empty_fields_and_invalid_values(self):
        parsed = json.loads(self.engine.sanitize('{"NetID":12345678}', format="json"))
        self.assertNotEqual(parsed["NetID"], 12345678)
        self.assertEqual(
            parsed["NetID"],
            self.engine.text("NetID : 12345678").split(" : ")[1],
        )
        content = "NetID : \r\nLegacyExchangeDN : \r\nExchangeVersion : \r\n"
        self.assertEqual(self.engine.text(content), content)
        for value in (True, -1, 1.25, {"unexpected": "raw-marker"}):
            with self.subTest(value=value), self.assertRaises(SanitizationError):
                self.engine.sanitize(json.dumps({"NetID": value}), format="json")
        with self.assertRaises(SanitizationError) as caught:
            self.engine.text("LegacyExchangeDN : raw-marker")
        self.assertNotIn("raw-marker", str(caught.exception))
        prefix = "x500:/o=ExchangeLabs/ou=Admin/cn=Recipients/cn="
        for guid in (
            "00000000-0000-0000-0000-000000000000",
            "12345678-9abc-4def-8123-123456789abc",
        ):
            with self.subTest(guid=guid):
                self.assertEqual(
                    self.engine.text("LegacyExchangeDN : " + prefix + guid),
                    "LegacyExchangeDN : " + prefix + self.engine.text(guid),
                )
        self.assertNotIn(
            "opaque-credential",
            self.engine.text("ExchangeVersion : Bearer opaque-credential"),
        )

    def test_secrets_and_explicit_terms(self):
        engine = Sanitizer(KEY, sensitive_terms=["Customer Name"])
        content = (
            'password="two secret words" Bearer top-secret '
            "https://user:password@contoso.com?access_token=secret-value&x=1 "
            "eyJabc.def.ghi Customer Name "
            "-----BEGIN PRIVATE KEY-----\nprivate-material"
        )
        result = engine.text(content)
        for sensitive in (
            "two secret words", "top-secret", "user:password", "secret-value",
            "eyJabc.def.ghi", "Customer Name", "private-material",
        ):
            self.assertNotIn(sensitive, result)
        self.assertIn("&x=1", result)

    def test_authorization_and_escaped_or_unclosed_quoted_secrets(self):
        for content in (
            "Authorization: Basic opaque-credential",
            "Authorization: Bearer opaque-credential",
            "Basic opaque-credential",
            r'password="prefix \"opaque-credential\" suffix"',
            'password="opaque-credential',
        ):
            with self.subTest(content=content):
                result = self.engine.text(content)
                self.assertNotIn("opaque-credential", result)
                self.assertIn("[REDACTED]", result)

    def test_json_structure_secret_fields_and_key_collisions(self):
        result = json.loads(self.engine.sanitize(
            '{"user":"july@contoso.com","count":2,"ok":true,'
            '"access_token":"opaque-value","items":[null,"10.0.0.1"]}',
            format="json",
        ))
        self.assertEqual(result["count"], 2)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["access_token"], "[REDACTED]")
        self.assertNotIn("july", result["user"])
        self.assertIsNone(result["items"][0])
        for content in (
            '{"x":1,"x":2}', '{"x":NaN}',
            '{"a@CONTOSO.COM":1,"a@contoso.com":2}',
        ):
            with self.subTest(content=content), self.assertRaises(SanitizationError):
                self.engine.sanitize(content, format="json")

    def test_csv_quotes_newlines_and_secrets(self):
        content = 'Email,password,Note\r\njuly@contoso.com,opaque,"line one\nline two, text"\r\n'
        output = self.engine.sanitize(content, format="csv")
        rows = list(csv.reader(io.StringIO(output, newline="")))
        self.assertEqual(rows[1][1], "[REDACTED]")
        self.assertEqual(rows[1][2], "line one\nline two, text")
        self.assertEqual(rows[1][0], self.engine.text("july@contoso.com"))
        for bad in ('a,b\n1\n', 'a,a\n1,2\n', 'a\n"unclosed'):
            with self.subTest(bad=bad), self.assertRaises(SanitizationError):
                self.engine.sanitize(bad, format="csv")

    def test_xml_attributes_comments_and_secret_subtrees(self):
        content = (
            '<root email="july@contoso.com" password="opaque">'
            '<!--contact july@contoso.com--><token><value>opaque</value></token>'
            '<user>july@contoso.com</user></root>'
        )
        output = self.engine.sanitize(content, format="xml")
        root = ET.fromstring(output)
        self.assertEqual(root.attrib["password"], "[REDACTED]")
        self.assertEqual(root.findtext("token"), "[REDACTED]")
        self.assertEqual(root.attrib["email"], root.findtext("user"))
        self.assertNotIn("opaque", output)
        self.assertNotIn("july", output)
        with self.assertRaises(SanitizationError):
            self.engine.sanitize('<!DOCTYPE root [<!ENTITY x "raw">]><root>&x;</root>', format="xml")

    def test_errors_do_not_quote_raw_input(self):
        for format, content in (
            ("json", '{"raw-sensitive-marker"'),
            ("xml", "<raw-sensitive-marker>"),
            ("csv", 'a\n"raw-sensitive-marker'),
            ("unsupported", "raw-sensitive-marker"),
        ):
            with self.subTest(format=format), self.assertRaises(SanitizationError) as caught:
                self.engine.sanitize(content, format=format)
            self.assertNotIn("raw-sensitive-marker", str(caught.exception))

    def test_engine_never_opens_files_logs_or_uses_temporary_files(self):
        with (
            patch("builtins.open", side_effect=AssertionError("Unexpected file access")),
            patch("io.open", side_effect=AssertionError("Unexpected file access")),
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected temporary file")),
            patch("tempfile.TemporaryFile", side_effect=AssertionError("Unexpected temporary file")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
        ):
            for format, content in (
                ("txt", "july@contoso.com\nName : Morgan, Avery (North-Office)"),
                ("json", '{"email":"july@contoso.com","Name":"Morgan, Avery (North-Office)"}'),
                ("csv", 'email,Name\njuly@contoso.com,"Morgan, Avery (North-Office)"\n'),
                ("xml", "<root><email>july@contoso.com</email><Name>Morgan, Avery (North-Office)</Name></root>"),
            ):
                with self.subTest(format=format):
                    result = self.engine.sanitize(content, format=format)
                    self.assertNotIn("july@contoso.com", result)
                    self.assertNotIn("Morgan", result)


class CliTests(unittest.TestCase):
    def test_real_export_from_stdin_and_existing_file_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "sanitized.json"
            command = [
                sys.executable, "-B", "-m", "pseudonym",
                "--format", "json", "--output", str(output),
            ]
            env = dict(os.environ, PSEUDONYM_KEY=KEY.hex())
            result = subprocess.run(
                command,
                input=b'{"email":"july@contoso.com","password":"synthetic-secret"}',
                capture_output=True,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            exported = output.read_bytes()
            parsed = json.loads(exported)
            self.assertEqual(parsed["email"], Sanitizer(KEY).text("july@contoso.com"))
            self.assertEqual(parsed["password"], "[REDACTED]")
            self.assertEqual(result.stdout, b"")
            for value in (b"july@contoso.com", b"synthetic-secret"):
                self.assertNotIn(value, exported + result.stdout + result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [output])
            repeated = subprocess.run(
                command, input=b'{"different":true}', capture_output=True, env=env,
            )
            self.assertEqual(repeated.returncode, 2)
            self.assertEqual(output.read_bytes(), exported)
            self.assertNotIn(str(output).encode(), repeated.stderr)

    def run_cli(self, content, format="txt"):
        stdin = io.TextIOWrapper(io.BytesIO(content), encoding="utf-8")
        stderr = io.StringIO()
        stdout = io.StringIO()
        with (
            patch.dict(os.environ, {"PSEUDONYM_KEY": KEY.hex()}),
            patch("sys.stdin", stdin),
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(stdout),
        ):
            status = main(["--format", format, "--output", "sanitized.txt"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_only_sanitized_output_is_written_no_logs_or_temp_files(self):
        writes = []

        class Output(io.StringIO):
            def close(self):
                writes.append(self.getvalue())
                super().close()

        with (
            patch.object(Path, "open", return_value=Output()) as opened,
            patch("builtins.open", side_effect=AssertionError("Unexpected file access")),
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected temporary file")),
            patch("tempfile.TemporaryFile", side_effect=AssertionError("Unexpected temporary file")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
        ):
            status, stdout, stderr = self.run_cli(b"july@contoso.com")
        self.assertEqual(status, 0)
        self.assertEqual(writes, [Sanitizer(KEY).text("july@contoso.com")])
        opened.assert_called_once_with("x", encoding="utf-8", newline="")
        self.assertEqual(stdout, "")
        self.assertNotIn("july", stderr)

    def test_failed_validation_never_opens_output(self):
        with patch.object(Path, "open") as opened:
            status, stdout, stderr = self.run_cli(b'{"raw-sensitive-marker"', format="json")
        opened.assert_not_called()
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertNotIn("raw-sensitive-marker", stderr)
        self.assertIn("Error:", stderr)

    def test_filesystem_failure_does_not_expose_exception_details(self):
        with patch.object(Path, "open", side_effect=OSError("raw-sensitive-marker")):
            status, _, stderr = self.run_cli(b"july@contoso.com")
        self.assertEqual(status, 2)
        self.assertNotIn("raw-sensitive-marker", stderr)

    def test_invalid_key_and_encoding_do_not_export(self):
        with patch.object(Path, "open") as opened:
            status, _, stderr = self.run_cli(b"\xffraw-sensitive-marker")
            self.assertEqual(status, 2)
            self.assertNotIn("raw-sensitive-marker", stderr)
            with patch.dict(os.environ, {"PSEUDONYM_KEY": "invalid"}):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["--format", "txt", "--output", "out.txt"]), 2)
        opened.assert_not_called()

    def test_invalid_utf16_and_nul_input_do_not_open_output(self):
        for data in (
            b"\xff\xfeA", b"\xfe\xff\x00",
            b'Name,value\nbad\x00input,value',
            "Name,value".encode("utf-32"),
        ):
            with self.subTest(data=data), patch.object(Path, "open") as opened:
                status, _, stderr = self.run_cli(data, format="csv")
                self.assertEqual(status, 2)
                self.assertIn("Error:", stderr)
                opened.assert_not_called()

    def test_oversized_input_does_not_export(self):
        with patch("pseudonym.local_io.MAX_INPUT_BYTES", 8), patch.object(Path, "open") as opened:
            status, _, stderr = self.run_cli(b"raw-sensitive-marker")
        self.assertEqual(status, 2)
        self.assertNotIn("raw-sensitive-marker", stderr)
        opened.assert_not_called()


if __name__ == "__main__":
    unittest.main()
