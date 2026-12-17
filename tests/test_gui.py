from concurrent.futures import Future
import contextlib
import csv
import io
import json
import os
from pathlib import Path
import tempfile
import time
import tkinter as tk
import unittest
from unittest.mock import patch

from pseudonym import Sanitizer
from pseudonym.gui import PseudonymApp
from pseudonym.template_editor import TemplateEditor
from pseudonym.templates import FieldRule, FieldType, Template


KEY = bytes(range(32))


class GuiTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.environment = patch.dict(os.environ, {"PSEUDONYM_KEY": KEY.hex()})
        self.environment.start()
        self.app = PseudonymApp(self.root)
        self.errors = patch("pseudonym.gui.messagebox.showerror")
        self.error_dialog = self.errors.start()
        self.root.update()

    def tearDown(self):
        self.app.destroy()
        self.root.destroy()
        self.errors.stop()
        self.environment.stop()

    def source(self, value):
        self.app.source.delete("1.0", "end")
        self.app.source.insert("1.0", value)
        self.root.update()

    def sanitize(self):
        self.app._sanitize()
        deadline = time.monotonic() + 5
        while self.app._future is not None and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.assertIsNone(self.app._future, "Sanitization did not complete")

    def test_current_preview_can_be_exported_without_review_checkbox_and_never_overwrites(self):
        self.app._export()
        self.error_dialog.assert_called_once()
        self.source('{"email":"july@contoso.com","password":"synthetic-secret"}')
        self.app.format.set("json")
        self.sanitize()
        parsed = json.loads(self.app.preview.get("1.0", "end-1c"))
        self.assertEqual(parsed["email"], Sanitizer(KEY).text("july@contoso.com"))
        self.assertEqual(parsed["password"], "[REDACTED]")
        self.assertEqual(str(self.app.preview["state"]), "disabled")
        self.assertEqual(str(self.app.export_button["state"]), "normal")
        self.assertEqual(str(self.app.copy_button["state"]), "normal")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "sanitized.json"
            with patch("pseudonym.gui.filedialog.asksaveasfilename", return_value=str(output)):
                self.app._export()
                exported = output.read_bytes()
                self.assertEqual(json.loads(exported), parsed)
                self.assertNotIn(b"july", exported)
                self.app._export()
                self.assertEqual(output.read_bytes(), exported)
            self.assertEqual(list(Path(directory).iterdir()), [output])
        self.assertEqual(self.error_dialog.call_count, 2)

    def test_csv_file_exports_csv_by_default_and_text_only_when_explicit(self):
        content = 'SenderAddress,Subject,Status\navery@contoso.com,"Private, subject",Delivered\n'
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "trace.csv"
            source.write_text(content)
            with patch("pseudonym.gui.filedialog.askopenfilename", return_value=str(source)):
                self.app._open_file()
            self.root.update()
            self.assertEqual(self.app.format.get(), "csv")
            self.assertFalse(self.app.csv_to_text.get())
            for as_text in (False, True):
                self.app.csv_to_text.set(as_text)
                self.sanitize()
                extension = "txt" if as_text else "csv"
                output = Path(directory) / f"sanitized.{extension}"
                with patch(
                    "pseudonym.gui.filedialog.asksaveasfilename", return_value=str(output)
                ) as dialog:
                    self.app._export()
                self.assertEqual(dialog.call_args.kwargs["defaultextension"], "." + extension)
                self.assertEqual(self.app._result_format, extension)
                exported = output.read_text()
                self.assertNotIn("Private, subject", exported)
                if as_text:
                    self.assertIn("Record 1", exported)
                else:
                    self.assertEqual(list(csv.reader(io.StringIO(exported)))[1][2], "Delivered")
            self.app.csv_to_text.set(False)
            self.assertIsNone(self.app._result)
            self.assertEqual(str(self.app.export_button["state"]), "disabled")
            self.app.csv_to_text.set(True)
            self.app.format.set("json")
            self.assertFalse(self.app.csv_to_text.get())
            self.assertEqual(str(self.app.csv_text_option["state"]), "disabled")

    def test_every_setting_and_input_change_invalidates_output(self):
        mutations = (
            lambda: self.app.key.set(bytes(reversed(KEY)).hex()),
            lambda: self.app.scope.set("case-2"),
            lambda: self.app.format.set("log"),
            lambda: self.app.template_name.set("General"),
            lambda: self.app.source.insert("end", " new text"),
            lambda: self.app.terms.insert("1.0", "Customer Name"),
            lambda: self.app.manual_original.set("jason@domain.com"),
            lambda: self.app.manual_replacement.set("jason1"),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.source("july@contoso.com")
                self.sanitize()
                self.assertEqual(str(self.app.export_button["state"]), "normal")
                mutate()
                self.root.update()
                self.assertIsNone(self.app._result)
                self.assertEqual(self.app.preview.get("1.0", "end-1c"), "")
                self.assertEqual(str(self.app.export_button["state"]), "disabled")
                self.assertEqual(str(self.app.copy_button["state"]), "disabled")
                self.app.manual_original.set("")
                self.app.manual_replacement.set("")

    def test_stale_worker_result_is_discarded(self):
        self.source("july@contoso.com")
        future = Future()
        with patch.object(self.app._executor, "submit", return_value=future):
            self.app._sanitize()
        self.app.scope.set("changed")
        future.set_result("old-sanitized-result")
        deadline = time.monotonic() + 3
        while self.app._future is not None and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.assertIsNone(self.app._future)
        self.assertIsNone(self.app._result)
        self.assertEqual(self.app.preview.get("1.0", "end-1c"), "")
        self.assertIn("discarded", self.app.status.get())

    def test_invalid_key_or_document_never_enables_export(self):
        self.source('{"raw-sensitive-marker"')
        self.app.format.set("json")
        self.sanitize()
        self.assertIsNone(self.app._result)
        self.assertEqual(str(self.app.export_button["state"]), "disabled")
        self.assertNotIn("raw-sensitive-marker", str(self.error_dialog.call_args))
        self.app.key.set("invalid")
        self.sanitize()
        self.assertIsNone(self.app._future)
        self.assertEqual(str(self.app.export_button["state"]), "disabled")

    def test_file_load_reads_only_without_creating_files(self):
        source = io.BytesIO(b'{"email":"july@contoso.com"}')
        with (
            patch("pseudonym.gui.filedialog.askopenfilename", return_value="source.json"),
            patch.object(Path, "open", return_value=source) as opened,
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected temporary file")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
        ):
            self.app._open_file()
        opened.assert_called_once_with("rb")
        self.assertEqual(self.app.format.get(), "json")
        self.assertIn("july@contoso.com", self.app.source.get("1.0", "end-1c"))
        self.assertIsNone(self.app._result)

    def test_utf16_csv_loads_without_nuls_and_exports_utf8_csv(self):
        content = 'SenderAddress,Subject,Status\r\navery@contoso.com,"Private, résumé",Delivered\r\n'
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "trace.csv"
            for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(encoding=encoding):
                    source.write_bytes(content.encode(encoding))
                    with patch("pseudonym.gui.filedialog.askopenfilename", return_value=str(source)):
                        self.app._open_file()
                    self.root.update()
                    self.assertEqual(self.app.source.get("1.0", "end-1c"), content)
                    self.assertEqual(self.app.format.get(), "csv")
                    self.sanitize()
                    output = Path(directory) / f"sanitized-{encoding}.csv"
                    with patch(
                        "pseudonym.gui.filedialog.asksaveasfilename", return_value=str(output)
                    ):
                        self.app._export()
                    exported = output.read_bytes().decode("utf-8")
                    self.assertNotIn("\x00", exported)
                    self.assertNotIn("Private, résumé", exported)
                    self.assertEqual(list(csv.reader(io.StringIO(exported)))[1][2], "Delivered")

    def test_preview_does_not_log_or_stage_source_content(self):
        self.source("july@contoso.com")
        stderr = io.StringIO()
        with (
            patch.object(Path, "open", side_effect=AssertionError("Unexpected file access")),
            patch("builtins.open", side_effect=AssertionError("Unexpected file access")),
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected temporary file")),
            patch("tempfile.TemporaryFile", side_effect=AssertionError("Unexpected temporary file")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
            contextlib.redirect_stderr(stderr),
        ):
            self.sanitize()
            self.app._callback_error(ValueError, ValueError("raw-sensitive-marker"), None)
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn("raw-sensitive-marker", str(self.error_dialog.call_args))
        self.assertIsNone(self.app._result)

    def test_failed_open_invalidates_old_preview_without_exposing_paths(self):
        self.source("july@contoso.com")
        self.sanitize()
        with (
            patch("pseudonym.gui.filedialog.askopenfilename", return_value="source.json"),
            patch.object(Path, "open", side_effect=OSError("raw-sensitive-marker")),
        ):
            self.app._open_file()
        self.assertIsNone(self.app._result)
        self.assertNotIn("raw-sensitive-marker", str(self.error_dialog.call_args))

    def test_sensitive_terms_and_clear_remain_in_memory(self):
        self.source("Customer Name july@contoso.com")
        self.app.terms.insert("1.0", "Customer Name")
        self.root.update()
        self.sanitize()
        self.assertNotIn("Customer Name", self.app.preview.get("1.0", "end-1c"))
        self.app._clear()
        self.assertEqual(self.app.source.get("1.0", "end-1c"), "")
        self.assertEqual(self.app.terms.get("1.0", "end-1c"), "")
        self.assertIsNone(self.app._result)
        self.assertEqual(self.app.key.get(), KEY.hex())

    def test_terms_box_supports_whole_field_rules_alongside_literal_terms(self):
        self.source(
            "Subject : A confidential report\n"
            "Customer Notes : Another private sentence\n"
            "Unrelated Customer Name remains a literal term\n"
        )
        self.app.terms.insert("1.0", "Subject :\nCustomer Notes :\nCustomer Name")
        self.root.update()
        with patch.object(Path, "open", side_effect=AssertionError("Unexpected persistence")):
            self.sanitize()
        result = self.app.preview.get("1.0", "end-1c")
        self.assertRegex(result, r"Subject : field-[0-9a-f]{24}")
        self.assertRegex(result, r"Customer Notes : field-[0-9a-f]{24}")
        for value in ("A confidential report", "Another private sentence", "Customer Name"):
            self.assertNotIn(value, result)
        self.assertIn("entity-", result)
        self.assertEqual(str(self.app.export_button["state"]), "normal")
        self.app.terms.insert("end", "\n:")
        self.root.update()
        self.sanitize()
        self.assertIsNone(self.app._result)
        self.assertTrue(self.error_dialog.called)

    def test_manual_table_applies_updates_and_removes_multiple_rules_in_memory(self):
        self.source("jason@domain.com server.prod.com")
        self.app.manual_original.set("jason@domain.com")
        self.app.manual_replacement.set("jack@domain2.com")
        self.assertTrue(self.app._save_manual_rule())
        self.app.manual_original.set("server.prod.com")
        self.app.manual_replacement.set("server1")
        with (
            patch.object(Path, "open", side_effect=AssertionError("Unexpected persistence")),
            patch("tempfile.mkstemp", side_effect=AssertionError("Unexpected temporary file")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
        ):
            self.sanitize()
        self.assertEqual(self.app.preview.get("1.0", "end-1c"), "jack@domain2.com server1")
        self.assertEqual(len(self.app.manual_table.get_children()), 2)
        self.app.manual_table.selection_set("jason@domain.com")
        self.root.update()
        self.app.manual_replacement.set("jason1")
        self.assertTrue(self.app._save_manual_rule())
        self.assertEqual(str(self.app.export_button["state"]), "disabled")
        self.assertIsNone(self.app._result)
        self.sanitize()
        self.assertEqual(self.app.preview.get("1.0", "end-1c"), "jason1 server1")
        self.app.manual_table.selection_set("server.prod.com")
        self.root.update()
        self.app._remove_manual_rule()
        self.assertIsNone(self.app._result)
        self.assertEqual(len(self.app.manual_table.get_children()), 1)
        self.sanitize()
        self.assertEqual(
            self.app.preview.get("1.0", "end-1c"),
            "jason1 " + Sanitizer(KEY).text("server.prod.com"),
        )
        self.app._clear()
        self.assertEqual(self.app._manual_rules, {})
        self.assertEqual(self.app.manual_table.get_children(), ())

    def test_incomplete_manual_rule_blocks_sanitizing(self):
        self.source("jason@domain.com")
        self.app.manual_original.set("jason@domain.com")
        self.sanitize()
        self.assertTrue(self.error_dialog.called)
        self.assertIsNone(self.app._result)
        self.assertEqual(str(self.app.export_button["state"]), "disabled")

    def test_reverse_restores_commands_and_clears_stale_outputs_and_session_mappings(self):
        self.source("avery@contoso.com")
        self.sanitize()
        pseudonym = self.app._result
        self.app.reverse_input.insert("1.0", f'Get-Mailbox -Identity "{pseudonym}"')
        self.root.update()
        with (
            patch.object(Path, "open", side_effect=AssertionError("Unexpected persistence")),
            patch("logging.Logger._log", side_effect=AssertionError("Unexpected logging")),
        ):
            self.app._restore()
        self.assertEqual(self.app._restored, 'Get-Mailbox -Identity "avery@contoso.com"')
        self.assertEqual(str(self.app.restored_output["state"]), "disabled")
        self.app.reverse_input.insert("end", " ")
        self.root.update()
        self.assertIsNone(self.app._restored)
        self.app._restore()
        self.app.scope.set("another-case")
        self.assertIsNone(self.app._restored)
        self.app._restore()
        self.assertIsNotNone(self.app._restored)
        self.app._clear()
        self.assertEqual(self.app.reverse_input.get("1.0", "end-1c"), "")
        self.assertIsNone(self.app._restored)
        with self.assertRaisesRegex(ValueError, "No session mappings"):
            self.app._reverse_lookup.restore(pseudonym)

    def test_copy_requires_current_result_or_sensitive_confirmation_without_touching_real_clipboard(self):
        self.source("avery@contoso.com")
        with (
            patch.object(self.root, "clipboard_clear") as clear,
            patch.object(self.root, "clipboard_append") as append,
        ):
            self.app._copy_sanitized()
            append.assert_not_called()
            self.sanitize()
            self.app._copy_sanitized()
            append.assert_called_once_with(self.app._result)
            self.app.reverse_input.insert("1.0", self.app._result)
            self.root.update()
            self.app._restore()
            append.reset_mock()
            with patch("pseudonym.gui.messagebox.askyesno", return_value=False):
                self.app._copy_restored()
            append.assert_not_called()
            with patch("pseudonym.gui.messagebox.askyesno", return_value=True):
                self.app._copy_restored()
            append.assert_called_once_with("avery@contoso.com")
            self.assertEqual(clear.call_count, 2)
            append.side_effect = tk.TclError("raw-sensitive-marker")
            self.app._copy_sanitized()
            self.assertNotIn("raw-sensitive-marker", str(self.error_dialog.call_args))
        self.app.source.insert("end", " changed")
        self.root.update()
        self.assertEqual(str(self.app.copy_button["state"]), "disabled")
        self.assertEqual(str(self.app.copy_restored_button["state"]), "disabled")

    def test_failed_or_stale_sanitization_does_not_add_reverse_mappings(self):
        self.source("avery@contoso.com")
        future = Future()
        with patch.object(self.app._executor, "submit", return_value=future):
            self.app._sanitize()
        self.app._pending_engine.text("avery@contoso.com")
        self.app._clear()
        future.set_result("discarded")
        deadline = time.monotonic() + 3
        while self.app._future is not None and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        with self.assertRaisesRegex(ValueError, "No session mappings"):
            self.app._reverse_lookup.restore("anything")

    def test_sensitive_terms_tab_fits_content_without_shrinking_manual_rules(self):
        self.root.update()
        terms_height = self.app.rules.winfo_reqheight()
        self.app.rules.select(1)
        self.root.update()
        manual_height = self.app.rules.winfo_reqheight()
        self.assertGreater(manual_height, terms_height + 40)
        self.app.rules.select(0)
        self.root.update()
        self.assertEqual(self.app.rules.winfo_reqheight(), terms_height)

    def test_scrolling_content_is_a_canvas_child_not_covered_by_a_sibling(self):
        canvas = self.app.master
        self.assertIsInstance(canvas, tk.Canvas)
        self.assertEqual(self.app.winfo_parent(), str(canvas))
        window, = canvas.find_all()
        self.assertEqual(canvas.itemcget(window, "window"), str(self.app))
        self.root.update()
        self.assertGreaterEqual(
            int(float(canvas.itemcget(window, "height"))), self.app.winfo_reqheight()
        )
        self.assertEqual(
            tuple(map(int, canvas.cget("scrollregion").split())), canvas.bbox(window)
        )

    def test_default_window_shows_all_panes_and_actions_without_scrolling(self):
        self.root.deiconify()
        self.root.update()
        canvas = self.app._canvas
        self.assertLessEqual(self.app.winfo_reqheight(), canvas.winfo_height())
        self.assertLessEqual(self.app.winfo_reqwidth(), canvas.winfo_width())
        for widget in (
            self.app.source, self.app.preview, self.app.reverse_input,
            self.app.restored_output, self.app.sanitize_button,
            self.app.export_button,
        ):
            with self.subTest(widget=str(widget)):
                self.assertGreater(widget.winfo_height(), 20)
                self.assertLessEqual(
                    widget.winfo_rooty() + widget.winfo_height(),
                    canvas.winfo_rooty() + canvas.winfo_height(),
                )
        self.root.geometry("940x720")
        self.root.update()
        self.assertGreater(self.app.winfo_height(), canvas.winfo_height())

    def test_work_mode_expands_panes_and_preserves_settings_results_and_reverse_lookup(self):
        self.root.deiconify()
        self.source("avery@example.com Project Sample")
        self.app.scope.set("demo")
        self.app.terms.insert("1.0", "Project Sample")
        self.app.manual_original.set("avery@example.com")
        self.app.manual_replacement.set("fictional-user")
        self.app._save_manual_rule()
        self.root.update()
        self.sanitize()
        result = self.app._result
        self.assertIn("fictional-user", result)
        self.assertNotIn("Project Sample", result)
        self.app.reverse_input.insert("1.0", "Get-Mailbox -Identity fictional-user")
        self.root.update()
        self.app._restore()
        restored = self.app._restored
        self.assertEqual(restored, "Get-Mailbox -Identity avery@example.com")
        revision = self.app._revision
        original_height = self.app.source.winfo_height()
        original_grids = [widget.grid_info() for widget in self.app._settings_widgets]
        for enabled in (True, False, True, False):
            with self.subTest(work_mode=enabled):
                self.app.work_mode.set(enabled)
                self.app._toggle_work_mode()
                self.root.update()
                for widget in self.app._settings_widgets:
                    self.assertEqual(bool(widget.winfo_ismapped()), not enabled)
                if enabled:
                    self.assertGreater(self.app.source.winfo_height(), original_height + 100)
                else:
                    self.assertEqual(
                        [widget.grid_info() for widget in self.app._settings_widgets], original_grids
                    )
                self.assertEqual(self.app._revision, revision)
                self.assertEqual(self.app._result, result)
                self.assertEqual(self.app.preview.get("1.0", "end-1c"), result)
                self.assertEqual(self.app._restored, restored)
                self.assertEqual(str(self.app.copy_button["state"]), "normal")
                self.assertEqual(str(self.app.export_button["state"]), "normal")
                self.assertEqual(self.app.key.get(), KEY.hex())
                self.assertEqual(self.app.scope.get(), "demo")
                self.assertEqual(self.app.terms.get("1.0", "end-1c"), "Project Sample")
                self.assertEqual(
                    self.app._manual_rules,
                    {"avery@example.com": ("avery@example.com", "fictional-user")},
                )
        self.app.work_mode.set(True)
        self.app._toggle_work_mode()
        self.sanitize()
        self.assertEqual(self.app._result, result)

    def test_work_mode_keeps_actions_visible_at_minimum_size_and_accepts_pending_result(self):
        self.root.deiconify()
        self.root.geometry("940x720")
        self.source("avery@example.com")
        future = Future()
        with patch.object(self.app._executor, "submit", return_value=future):
            self.app._sanitize()
        self.assertEqual(str(self.app.export_button["state"]), "disabled")
        self.assertEqual(str(self.app.copy_button["state"]), "disabled")
        self.app._canvas.yview_moveto(1)
        self.app.work_mode.set(True)
        self.app._toggle_work_mode()
        self.root.update()
        self.assertLessEqual(self.app.winfo_reqheight(), self.app._canvas.winfo_height())
        self.assertLessEqual(self.app.winfo_reqwidth(), self.app._canvas.winfo_width())
        self.assertEqual(self.app._canvas.yview()[0], 0)
        future.set_result("synthetic-sanitized-output")
        self.sanitize()
        self.assertEqual(self.app._result, "synthetic-sanitized-output")
        for widget in (
            self.app.source, self.app.preview, self.app.reverse_input,
            self.app.restored_output, self.app.sanitize_button, self.app.export_button,
            self.app.copy_button, self.app.copy_restored_button,
        ):
            self.assertTrue(widget.winfo_ismapped())
            self.assertLessEqual(
                widget.winfo_rooty() + widget.winfo_height(),
                self.app._canvas.winfo_rooty() + self.app._canvas.winfo_height(),
            )
        self.assertEqual(str(self.app.export_button["state"]), "normal")
        self.app.source.insert("end", " changed")
        self.root.update()
        self.assertIsNone(self.app._result)
        self.assertEqual(str(self.app.export_button["state"]), "disabled")
        self.assertEqual(str(self.app.copy_button["state"]), "disabled")

    def test_export_rejects_input_changed_while_save_dialog_is_open(self):
        self.source("avery@example.com")
        self.sanitize()

        def change_input(**_):
            self.app.scope.set("changed")
            return "unused-output.txt"

        with (
            patch("pseudonym.gui.filedialog.asksaveasfilename", side_effect=change_input),
            patch("pseudonym.gui.write_output") as write,
        ):
            self.app._export()
        write.assert_not_called()
        self.error_dialog.assert_called_once()

    def test_theme_switch_updates_controls_and_editors_without_invalidating_work(self):
        self.source("avery@contoso.com")
        self.sanitize()
        result = self.app._result
        revision = self.app._revision
        light_background = self.app.source.cget("background")
        editor = TemplateEditor(self.root, Template("Application"), self.app._apply_template)
        try:
            for dark in (True, False):
                self.app.dark_mode.set(dark)
                self.app._apply_theme()
                self.root.update()
                style = self.app.key_entry.tk
                field = style.call("ttk::style", "lookup", "TEntry", "-fieldbackground")
                for widget in (
                    self.app.source, self.app.preview, self.app.terms,
                    self.app.reverse_input, self.app.restored_output,
                ):
                    self.assertEqual(widget.cget("background"), field)
                    self.assertNotEqual(widget.cget("foreground"), field)
                background = self.app._canvas.cget("background")
                self.assertEqual(editor.cget("background"), background)
                popdown = style.call("ttk::combobox::PopdownWindow", str(self.app.template_selector))
                self.assertEqual(style.call(f"{popdown}.f.l", "cget", "-background"), field)
                self.assertEqual(field == light_background, not dark)
                self.assertEqual(self.app._result, result)
                self.assertEqual(self.app._revision, revision)
                self.assertEqual(str(self.app.export_button["state"]), "normal")
                self.assertEqual(str(self.app.copy_button["state"]), "normal")
                self.assertEqual(str(self.app.preview["state"]), "disabled")
            self.app.dark_mode.set(True)
            self.app._apply_theme()
            late_editor = TemplateEditor(self.root, Template("Later"), self.app._apply_template)
            try:
                self.assertEqual(late_editor.cget("background"), self.app._canvas.cget("background"))
            finally:
                late_editor.destroy()
        finally:
            editor.destroy()

    def test_selecting_custom_template_changes_field_types_and_invalidates_preview(self):
        self.source("Ticket : 12345678-9abc-4def-8123-123456789abc\nDetails : raw-marker")
        self.sanitize()
        template = Template(
            "Application", (FieldRule("Ticket", FieldType.GUID), FieldRule("Details", FieldType.OTHER)),
            detect=(),
        )
        with patch.object(Path, "open", side_effect=AssertionError("Unexpected persistence")):
            self.app._apply_template(template)
            self.assertIsNone(self.app._result)
            self.assertEqual(str(self.app.export_button["state"]), "disabled")
            self.sanitize()
        self.assertEqual(self.app.template_name.get(), "Application")
        self.assertNotIn("raw-marker", self.app.preview.get("1.0", "end-1c"))
        with self.assertRaises(ValueError):
            self.app._apply_template(Template("ExchangeOnline"))

    def test_template_editor_creates_edits_and_saves_only_definitions(self):
        self.source("raw-customer-marker")
        self.app.terms.insert("1.0", "raw-customer-marker")
        self.app.manual_original.set("manual-source-marker")
        self.app.manual_replacement.set("manual-target-marker")
        self.app._save_manual_rule()
        editor = TemplateEditor(self.root, Template("Application"), self.app._apply_template)
        try:
            editor.field_name.set("Device Address")
            editor.field_type.set(FieldType.MAC)
            self.assertTrue(editor._save_field())
            editor.field_name.set("Details")
            editor.field_type.set(FieldType.OTHER)
            self.assertTrue(editor._save_field())
            editor.term_type.set(FieldType.NAME)
            for kind, variable in editor.detectors.items():
                variable.set(kind == FieldType.MAC)
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "template.json"
                with (
                    patch("pseudonym.template_editor.filedialog.asksaveasfilename", return_value=str(output)),
                    patch("pseudonym.template_editor.messagebox.showinfo"),
                ):
                    editor._save()
                saved = output.read_text()
                template = Template.from_json(saved)
                self.assertEqual(template.term_type, FieldType.NAME)
                self.assertEqual(template.detect, (FieldType.MAC,))
                self.assertEqual(template.fields[0], FieldRule("Device Address", FieldType.MAC))
                for forbidden in (
                    "raw-customer-marker", "manual-source-marker", "manual-target-marker", KEY.hex(),
                ):
                    self.assertNotIn(forbidden, saved)
            with patch.object(Path, "open", side_effect=AssertionError("Unexpected autosave")):
                editor._apply()
            self.assertEqual(self.app.template_name.get(), "Application")
            self.assertEqual(self.app._selected_template(), template)
        finally:
            if editor.winfo_exists():
                editor.destroy()

    def test_loaded_template_is_selected_without_loading_customer_rules(self):
        template = Template("Imported", (FieldRule("MAC", FieldType.MAC),), detect=())
        with (
            patch("pseudonym.gui.filedialog.askopenfilename", return_value="template.json"),
            patch.object(Path, "open", return_value=io.BytesIO(template.to_json().encode())),
        ):
            self.app._load_template()
        self.assertEqual(self.app.template_name.get(), "Imported")
        self.assertEqual(self.app._manual_rules, {})
        self.assertEqual(self.app.terms.get("1.0", "end-1c"), "")

    def test_generated_key_needs_confirmation_and_is_not_saved(self):
        with patch("pseudonym.gui.messagebox.askyesno", return_value=False):
            self.app._generate_key()
        self.assertEqual(self.app.key.get(), KEY.hex())
        with (
            patch("pseudonym.gui.messagebox.askyesno", return_value=True),
            patch.object(Path, "open", side_effect=AssertionError("Unexpected key persistence")),
        ):
            self.app._generate_key()
        self.assertEqual(len(bytes.fromhex(self.app.key.get())), 32)
        self.assertNotEqual(self.app.key.get(), KEY.hex())
        self.assertEqual(self.app.key_entry.cget("show"), "*")


if __name__ == "__main__":
    unittest.main()
