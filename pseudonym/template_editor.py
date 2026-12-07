"""Editor for metadata-only templates; customer overrides are never serialized."""

from collections.abc import Callable
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .errors import SanitizationError
from .local_io import load_template, save_template
from .templates import BUILTIN_TEMPLATES, DETECTOR_TYPES, FieldRule, FieldType, Template


class TemplateEditor(tk.Toplevel):
    def __init__(
        self, parent: tk.Tk, template: Template, on_apply: Callable[[Template], None]
    ) -> None:
        super().__init__(parent)
        self.configure(background=ttk.Style(self).lookup("TFrame", "background"))
        self.title("Sanitization template")
        self.geometry("850x650")
        self.minsize(720, 570)
        self.transient(parent)
        self._on_apply = on_apply
        self.name = tk.StringVar()
        self.field_name = tk.StringVar()
        self.field_type = tk.StringVar(value=FieldType.OTHER)
        self.term_type = tk.StringVar(value=FieldType.OTHER)
        self.detectors = {kind: tk.BooleanVar() for kind in DETECTOR_TYPES}
        self._fields: dict[str, FieldRule] = {}
        self._build()
        self._populate(template)
        if template.name in BUILTIN_TEMPLATES:
            self.name.set(template.name + " Copy")

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)
        heading = ttk.Frame(self, padding=12)
        heading.grid(row=0, column=0, sticky="ew")
        heading.columnconfigure(1, weight=1)
        ttk.Label(heading, text="Template name").grid(row=0, column=0, padx=(0, 10))
        ttk.Entry(heading, textvariable=self.name).grid(row=0, column=1, sticky="ew")
        ttk.Label(
            heading,
            text="Save definitions only. Never put customer values, keys, or manual mappings here.",
            wraplength=760,
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(10, 0))
        detection = ttk.LabelFrame(self, text="Automatic detection in unstructured text", padding=10)
        detection.grid(row=1, column=0, sticky="ew", padx=12)
        for column, (kind, variable) in enumerate(self.detectors.items()):
            ttk.Checkbutton(detection, text=kind, variable=variable).grid(row=0, column=column, padx=7)
        ttk.Label(detection, text="Literal sensitive-term type").grid(row=1, column=0, columnspan=2, pady=(8, 0))
        ttk.Combobox(
            detection, textvariable=self.term_type, values=tuple(FieldType), state="readonly", width=18,
        ).grid(row=1, column=2, columnspan=2, pady=(8, 0))
        entry = ttk.Frame(self, padding=12)
        entry.grid(row=2, column=0, sticky="ew")
        entry.columnconfigure(1, weight=1)
        ttk.Label(entry, text="Field name").grid(row=0, column=0, padx=(0, 8))
        ttk.Entry(entry, textvariable=self.field_name).grid(row=0, column=1, sticky="ew")
        ttk.Combobox(
            entry, textvariable=self.field_type, values=tuple(FieldType), state="readonly", width=16,
        ).grid(row=0, column=2, padx=8)
        ttk.Button(entry, text="Add / update", command=self._save_field).grid(row=0, column=3)
        self.table = ttk.Treeview(self, columns=("name", "type"), show="headings", selectmode="browse")
        self.table.heading("name", text="Exact field / column name (case-insensitive)")
        self.table.heading("type", text="Transformation type")
        self.table.grid(row=3, column=0, sticky="nsew", padx=12)
        scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.table.yview)
        scrollbar.grid(row=3, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.bind("<<TreeviewSelect>>", self._select_field)
        footer = ttk.Frame(self, padding=12)
        footer.grid(row=4, column=0, sticky="ew")
        footer.columnconfigure(0, weight=1)
        ttk.Label(
            footer,
            text="OTHER hides the whole string. SECRET redacts. PRESERVE intentionally leaves values "
            "visible. Typed values must match their declared type.",
            wraplength=760,
        ).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 10))
        ttk.Button(footer, text="Remove selected", command=self._remove_field).grid(row=1, column=0, sticky="w")
        ttk.Button(footer, text="Load JSON...", command=self._load).grid(row=1, column=1, padx=6)
        ttk.Button(footer, text="Save JSON...", command=self._save).grid(row=1, column=2, padx=6)
        ttk.Button(footer, text="Apply to session", command=self._apply).grid(row=1, column=3, padx=(6, 0))

    def _populate(self, template: Template) -> None:
        self.name.set(template.name)
        self.term_type.set(template.term_type)
        for kind, variable in self.detectors.items():
            variable.set(kind in template.detect)
        self._fields = {rule.name.casefold(): rule for rule in template.fields}
        self._refresh()

    def _refresh(self) -> None:
        for row in self.table.get_children():
            self.table.delete(row)
        for key, rule in self._fields.items():
            self.table.insert("", "end", iid=key, values=(rule.name, rule.type))
        self.field_name.set("")
        self.field_type.set(FieldType.OTHER)

    def _save_field(self) -> bool:
        try:
            rule = FieldRule(self.field_name.get().strip(), FieldType(self.field_type.get()))
        except (SanitizationError, ValueError):
            self._error("Enter a nonempty field name and a supported type.")
            return False
        selected = self.table.selection()
        candidate = dict(self._fields)
        if selected:
            candidate.pop(selected[0], None)
        candidate[rule.name.casefold()] = rule
        if len(candidate) > 512:
            self._error("A template supports at most 512 fields.")
            return False
        self._fields = candidate
        self._refresh()
        return True

    def _select_field(self, event: tk.Event) -> None:
        selected = self.table.selection()
        if selected:
            rule = self._fields[selected[0]]
            self.field_name.set(rule.name)
            self.field_type.set(rule.type)

    def _remove_field(self) -> None:
        selected = self.table.selection()
        if not selected:
            self._error("Select a field to remove.")
            return
        del self._fields[selected[0]]
        self._refresh()

    def _definition(self) -> Template:
        if self.field_name.get() and not self._save_field():
            raise SanitizationError("The pending field definition is invalid.")
        return Template(
            name=self.name.get().strip(),
            fields=tuple(self._fields.values()),
            detect=tuple(kind for kind, variable in self.detectors.items() if variable.get()),
            term_type=FieldType(self.term_type.get()),
        )

    def _apply(self) -> None:
        try:
            template = self._definition()
            self._on_apply(template)
        except (SanitizationError, ValueError):
            self._error("Template could not be applied. Use a valid, non-reserved template name and field types.")
            return
        self.destroy()

    def _load(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self, title="Load template definitions", filetypes=[("Template JSON", "*.json")]
        )
        if not selected:
            return
        try:
            template = load_template(Path(selected))
        except (SanitizationError, OSError):
            self._error("Template could not be loaded. Check access and the template schema.")
            return
        self._populate(template)

    def _save(self) -> None:
        try:
            template = self._definition()
        except (SanitizationError, ValueError):
            self._error("Complete a valid template before saving.")
            return
        selected = filedialog.asksaveasfilename(
            parent=self, title="Save definitions only - choose a new filename",
            initialfile="template.json", defaultextension=".json",
            filetypes=[("Template JSON", "*.json")], confirmoverwrite=False,
        )
        if not selected:
            return
        try:
            save_template(Path(selected), template)
        except (SanitizationError, OSError):
            self._error("Template could not be saved. Choose a new filename and check access.")
            return
        messagebox.showinfo("Template saved", "Only template definitions were saved.", parent=self)

    def _error(self, message: str) -> None:
        messagebox.showerror("Template editor", message, parent=self)
