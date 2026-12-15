"""Local desktop UI. Source content and keys are kept only in process memory."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from types import TracebackType

from .engine import SanitizationError, Sanitizer
from .local_io import MAX_INPUT_BYTES, key_from_hex, load_template, read_input, write_output
from .reverse import ReverseLookup
from .template_editor import TemplateEditor
from .templates import BUILTIN_TEMPLATES, Template

_FORMATS = ("txt", "log", "json", "csv", "xml")
_FILE_TYPES = [
    ("Supported text files (UTF-8 / UTF-16)", "*.txt *.log *.json *.csv *.xml"),
    ("All files", "*.*"),
]
_LIGHT_COLORS = {
    "background": "#f3f5f9", "foreground": "#17263d", "field": "#ffffff",
    "panel": "#e4e9f1", "hover": "#d3ddeb", "border": "#a7b3c5",
    "muted": "#526078", "accent": "#225ec7", "accent_hover": "#174b9f",
    "warning": "#fff2d6", "warning_text": "#704600", "badge": "#156046",
}
_DARK_COLORS = {
    "background": "#18202c", "foreground": "#e7edf7", "field": "#101722",
    "panel": "#293548", "hover": "#384963", "border": "#576880",
    "muted": "#afbdd1", "accent": "#285fc2", "accent_hover": "#204d9e",
    "warning": "#44351b", "warning_text": "#ffe0a1", "badge": "#8fdfba",
}


class PseudonymApp(ttk.Frame):
    def __init__(self, root: tk.Tk) -> None:
        container = ttk.Frame(root)
        canvas = tk.Canvas(container, highlightthickness=0, background="#f3f5f9")
        super().__init__(canvas, padding=20)
        self._container = container
        self._canvas = canvas
        self.root = root
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sanitize")
        self._future: Future[str] | None = None
        self._poll_id: str | None = None
        self._revision = 0
        self._result: str | None = None
        self._pending_engine: Sanitizer | None = None
        self._reverse_lookup = ReverseLookup()
        self._restored: str | None = None
        self._result_format = "txt"
        self.key = tk.StringVar(value=os.environ.get("PSEUDONYM_KEY", ""))
        self.scope = tk.StringVar(value="default")
        self.format = tk.StringVar(value="txt")
        self.csv_to_text = tk.BooleanVar(value=False)
        self.template_name = tk.StringVar(value="ExchangeOnline")
        self._templates = dict(BUILTIN_TEMPLATES)
        self.show_key = tk.BooleanVar(value=False)
        self.dark_mode = tk.BooleanVar(value=False)
        self.reviewed = tk.BooleanVar(value=False)
        self.manual_original = tk.StringVar()
        self.manual_replacement = tk.StringVar()
        self._manual_rules: dict[str, tuple[str, str]] = {}
        self.status = tk.StringVar(value="Open a UTF-8 / UTF-16 file or paste text to begin.")
        self._configure_window()
        self._build()
        self._apply_theme()
        for variable in (
            self.key, self.scope, self.format, self.csv_to_text, self.template_name,
            self.manual_original, self.manual_replacement,
        ):
            variable.trace_add("write", self._settings_changed)
        self.source.bind("<<Modified>>", self._text_changed)
        self.terms.bind("<<Modified>>", self._text_changed)
        self.reverse_input.bind("<<Modified>>", self._reverse_changed)
        self.root.report_callback_exception = self._callback_error
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _configure_window(self) -> None:
        self.root.title("Pyudonim")
        self.root.geometry("1180x820")
        self.root.minsize(940, 720)
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 23, "bold"))
        style.configure("Badge.TLabel", font=("Segoe UI", 10, "bold"))
        style.configure("Warning.TLabel", padding=12)
        style.configure("TButton", padding=(14, 8))
        style.configure("TLabelframe", padding=12)
        style.configure("TLabelframe.Label", font=("Segoe UI", 10, "bold"))
        self._container.pack(fill="both", expand=True)
        canvas = self._canvas
        scrollbar = ttk.Scrollbar(self._container, orient="vertical", command=canvas.yview)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        self._canvas_window = canvas.create_window((0, 0), window=self, anchor="nw")
        self.bind("<Configure>", self._resize_content)
        canvas.bind("<Configure>", self._resize_content)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=1)

    def _apply_theme(self) -> None:
        colors = _DARK_COLORS if self.dark_mode.get() else _LIGHT_COLORS
        bg, fg = colors["background"], colors["foreground"]
        field, panel = colors["field"], colors["panel"]
        style = ttk.Style(self.root)
        style.configure(
            ".", background=bg, foreground=fg, bordercolor=colors["border"],
            lightcolor=colors["border"], darkcolor=colors["border"],
            troughcolor=bg, selectbackground=colors["accent"], selectforeground="white",
        )
        for name in ("TFrame", "TLabel", "TLabelframe", "TLabelframe.Label", "TNotebook", "TPanedwindow"):
            style.configure(name, background=bg, foreground=fg)
        style.configure("Subtitle.TLabel", foreground=colors["muted"])
        style.configure("Badge.TLabel", foreground=colors["badge"])
        style.configure(
            "Warning.TLabel", background=colors["warning"], foreground=colors["warning_text"]
        )
        for name in ("TEntry", "TCombobox"):
            style.configure(name, fieldbackground=field, foreground=fg, insertcolor=fg)
            style.map(
                name,
                fieldbackground=[("disabled", panel), ("readonly", field)],
                foreground=[("disabled", colors["muted"]), ("readonly", fg)],
                selectbackground=[("!disabled", colors["accent"])],
                selectforeground=[("!disabled", "white")],
            )
        for name in ("TButton", "Treeview.Heading", "TScrollbar"):
            style.configure(name, background=panel, foreground=fg, arrowcolor=fg)
            style.map(
                name, background=[("disabled", panel), ("active", colors["hover"])],
                foreground=[("disabled", colors["muted"])],
            )
        style.configure("Primary.TButton", background=colors["accent"], foreground="white")
        style.map(
            "Primary.TButton",
            background=[("disabled", panel), ("active", colors["accent_hover"])],
            foreground=[("disabled", colors["muted"]), ("!disabled", "white")],
        )
        style.configure("TCheckbutton", background=bg, foreground=fg, indicatorbackground=field)
        style.map(
            "TCheckbutton", background=[("active", bg)],
            foreground=[("disabled", colors["muted"])],
            indicatorbackground=[("selected", colors["accent"]), ("!selected", field)],
            indicatorforeground=[("selected", "white"), ("!selected", fg)],
        )
        style.configure("TNotebook.Tab", background=panel, foreground=fg)
        style.map(
            "TNotebook.Tab", background=[("selected", field), ("active", colors["hover"])],
            foreground=[("selected", fg), ("active", fg)],
        )
        style.configure("Treeview", background=field, fieldbackground=field, foreground=fg)
        style.map(
            "Treeview", background=[("selected", colors["accent"])],
            foreground=[("selected", "white")],
        )
        self.root.option_add("*TCombobox*Listbox.background", field)
        self.root.option_add("*TCombobox*Listbox.foreground", fg)
        self.root.option_add("*TCombobox*Listbox.selectBackground", colors["accent"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", "white")
        self._theme_widgets(self.root, colors)

    def _theme_widgets(self, widget: tk.Misc, colors: dict[str, str]) -> None:
        bg, fg = colors["background"], colors["foreground"]
        if isinstance(widget, tk.Text):
            widget.configure(
                background=colors["field"], foreground=fg, insertbackground=fg,
                selectbackground=colors["accent"], selectforeground="white",
                inactiveselectbackground=colors["panel"],
            )
        elif isinstance(widget, tk.Scrollbar) and not isinstance(widget, ttk.Widget):
            widget.configure(
                background=colors["panel"], activebackground=colors["hover"],
                troughcolor=bg, highlightbackground=bg,
            )
        elif (
            isinstance(widget, (tk.Tk, tk.Toplevel, tk.Canvas, tk.Frame))
            and not isinstance(widget, ttk.Widget)
        ):
            widget.configure(background=bg)
        if isinstance(widget, ttk.Combobox):
            # Popdown listboxes are Tcl widgets, not Python/ttk children.
            popdown = self.root.tk.call("ttk::combobox::PopdownWindow", str(widget))
            self.root.tk.call(
                f"{popdown}.f.l", "configure", "-background", colors["field"],
                "-foreground", fg, "-selectbackground", colors["accent"],
                "-selectforeground", "white",
            )
        for child in widget.winfo_children():
            self._theme_widgets(child, colors)

    def _resize_content(self, event: tk.Event) -> None:
        self._canvas.itemconfigure(
            self._canvas_window,
            width=max(1, self._canvas.winfo_width()),
            height=max(self.winfo_reqheight(), self._canvas.winfo_height()),
        )
        self._canvas.configure(scrollregion=self._canvas.bbox("all"))

    def _build(self) -> None:
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="Pyudonim", style="Title.TLabel").grid(sticky="w")
        ttk.Label(
            header, text="", style="Subtitle.TLabel"
        ).grid(row=1, column=0, sticky="w")
        ttk.Label(header, text="", style="Badge.TLabel").grid(
            row=0, column=1, rowspan=2, sticky="e"
        )
        ttk.Checkbutton(
            header, text="Dark mode", variable=self.dark_mode, command=self._apply_theme
        ).grid(row=0, column=2, rowspan=2, sticky="e", padx=(12, 0))
        ttk.Label(
            self,
            text="Pseudonymization is not anonymization. Names, free text, and unknown secrets "
            "can remain. Review every output.",
            style="Warning.TLabel",
            wraplength=1060,
        ).grid(row=1, column=0, sticky="ew", pady=(0, 14))

        settings = ttk.LabelFrame(self, text="Transformation settings")
        settings.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        settings.columnconfigure(1, weight=1)
        ttk.Label(settings, text="Secret key").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.key_entry = ttk.Entry(settings, textvariable=self.key, show="*", width=58)
        self.key_entry.grid(row=0, column=1, sticky="ew")
        ttk.Checkbutton(
            settings, text="Show", variable=self.show_key, command=self._toggle_key
        ).grid(row=0, column=2, padx=10)
        ttk.Button(settings, text="New session key", command=self._generate_key).grid(row=0, column=3)
        ttk.Label(
            settings,
            text="64 hex characters. Reuse the same key and scope for consistent results or if reverse lookup is needed. "
            "Keys are never saved by this app. Export them securely.",
            style="Subtitle.TLabel",
        ).grid(row=1, column=1, columnspan=3, sticky="w", pady=(5, 12))
        ttk.Label(settings, text="Scope").grid(row=2, column=0, sticky="w")
        ttk.Entry(settings, textvariable=self.scope).grid(row=2, column=1, sticky="ew")
        ttk.Label(settings, text="Input format").grid(row=2, column=2, padx=10)
        ttk.Combobox(
            settings, textvariable=self.format, values=_FORMATS, state="readonly", width=14
        ).grid(row=2, column=3, sticky="ew")
        ttk.Label(settings, text="Template").grid(row=3, column=0, sticky="w", pady=(10, 0))
        self.template_selector = ttk.Combobox(
            settings, textvariable=self.template_name, values=tuple(self._templates), state="readonly",
        )
        self.template_selector.grid(row=3, column=1, sticky="ew", pady=(10, 0))
        template_actions = ttk.Frame(settings)
        template_actions.grid(row=3, column=2, columnspan=2, padx=(8, 0), pady=(10, 0))
        ttk.Button(template_actions, text="New", command=self._new_template).pack(side="left")
        ttk.Button(template_actions, text="Edit / save", command=self._edit_template).pack(side="left", padx=5)
        ttk.Button(template_actions, text="Load...", command=self._load_template).pack(side="left")
        self.csv_text_option = ttk.Checkbutton(
            settings, text="CSV to readable text (.txt) - otherwise keep input format",
            variable=self.csv_to_text, state="disabled",
        )
        self.csv_text_option.grid(row=4, column=1, columnspan=3, sticky="w", pady=(8, 0))

        rules = ttk.Notebook(self)
        self.rules = rules
        rules.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        terms_frame = ttk.Frame(rules, padding=8)
        rules.add(terms_frame, text="Sensitive terms / fields")
        terms_frame.columnconfigure(1, weight=1)
        ttk.Label(
            terms_frame,
            text="Sensitive terms or fields\nOne per line; field: Subject :",
        ).grid(row=0, column=0, sticky="w", padx=(0, 14))
        self.terms = self._text_widget(terms_frame, height=2)
        self.terms.grid(row=0, column=1, sticky="ew")
        manual_frame = ttk.Frame(rules, padding=8)
        rules.add(manual_frame, text="Manual replacements")
        manual_frame.columnconfigure(1, weight=1)
        manual_frame.columnconfigure(3, weight=1)
        ttk.Label(manual_frame, text="Original").grid(row=0, column=0, padx=(0, 8))
        ttk.Entry(manual_frame, textvariable=self.manual_original).grid(row=0, column=1, sticky="ew")
        ttk.Label(manual_frame, text="Replace with").grid(row=0, column=2, padx=8)
        ttk.Entry(manual_frame, textvariable=self.manual_replacement).grid(row=0, column=3, sticky="ew")
        ttk.Button(manual_frame, text="Add / update", command=self._save_manual_rule).grid(
            row=0, column=4, padx=(8, 0)
        )
        self.manual_table = ttk.Treeview(
            manual_frame, columns=("original", "replacement"), show="headings", height=3,
            selectmode="browse",
        )
        self.manual_table.heading("original", text="Original (case-insensitive)")
        self.manual_table.heading("replacement", text="Exact replacement")
        self.manual_table.grid(row=1, column=0, columnspan=5, sticky="ew", pady=6)
        self.manual_table.bind("<<TreeviewSelect>>", self._select_manual_rule)
        ttk.Label(
            manual_frame,
            text="Memory only. Replacements are not re-scanned: use fictional values. "
            "Secret fields still redact.",
            style="Subtitle.TLabel",
        ).grid(row=2, column=0, columnspan=4, sticky="w")
        ttk.Button(manual_frame, text="Remove selected", command=self._remove_manual_rule).grid(
            row=2, column=4, sticky="e"
        )
        rules.bind("<<NotebookTabChanged>>", lambda event: self.after_idle(self._fit_rules))
        for frame in (terms_frame, manual_frame):
            frame.bind("<Configure>", lambda event: self.after_idle(self._fit_rules))
        self.after_idle(self._fit_rules)

        panes = ttk.Panedwindow(self, orient="vertical", height=560)
        panes.grid(row=4, column=0, sticky="nsew")
        forward_panes = ttk.Panedwindow(panes, orient="horizontal")
        reverse_panes = ttk.Panedwindow(panes, orient="horizontal")
        panes.add(forward_panes, weight=1)
        panes.add(reverse_panes, weight=1)
        source_frame = ttk.LabelFrame(forward_panes, text="1. Original input - stays in memory")
        preview_frame = ttk.LabelFrame(forward_panes, text="2. Sanitized preview - review carefully")
        for frame in (source_frame, preview_frame):
            frame.columnconfigure(0, weight=1)
            frame.rowconfigure(0, weight=1)
            forward_panes.add(frame, weight=1)
        self.source = self._text_widget(source_frame)
        self.source.grid(row=0, column=0, sticky="nsew")
        self.preview = self._text_widget(preview_frame)
        self.preview.configure(state="disabled")
        self.preview.grid(row=0, column=0, sticky="nsew")
        self.copy_button = ttk.Button(
            preview_frame, text="Copy reviewed output", command=self._copy_sanitized, state="disabled"
        )
        self.copy_button.grid(row=1, column=0, sticky="e", pady=(8, 0))
        reverse_frame = ttk.LabelFrame(reverse_panes, text="3. Reverse lookup input")
        restored_frame = ttk.LabelFrame(reverse_panes, text="4. Restored output ")
        for frame in (reverse_frame, restored_frame):
            frame.columnconfigure(0, weight=1)
            frame.rowconfigure(0, weight=1)
            reverse_panes.add(frame, weight=1)
        self.reverse_input = self._text_widget(reverse_frame, height=8)
        self.reverse_input.grid(row=0, column=0, sticky="nsew")
        ttk.Button(reverse_frame, text="Restore values (text only)", command=self._restore).grid(
            row=1, column=0, sticky="e", pady=(8, 0)
        )
        self.restored_output = self._text_widget(restored_frame, height=8)
        self.restored_output.configure(state="disabled")
        self.restored_output.grid(row=0, column=0, sticky="nsew")
        self.copy_restored_button = ttk.Button(
            restored_frame, text="Copy original values...", command=self._copy_restored, state="disabled"
        )
        self.copy_restored_button.grid(row=1, column=0, sticky="e", pady=(8, 0))

        actions = ttk.Frame(self)
        actions.grid(row=5, column=0, sticky="ew", pady=(14, 8))
        actions.columnconfigure(3, weight=1)
        ttk.Button(actions, text="Open file...", command=self._open_file).grid(row=0, column=0)
        ttk.Button(actions, text="Clear content", command=self._clear).grid(
            row=0, column=1, padx=8
        )
        self.sanitize_button = ttk.Button(
            actions, text="Sanitize", command=self._sanitize, style="Primary.TButton"
        )
        self.sanitize_button.grid(row=0, column=2)
        self.export_button = ttk.Button(
            actions, text="Export reviewed copy...", command=self._export, state="disabled"
        )
        self.export_button.grid(row=0, column=4, sticky="e")
        self.review_button = ttk.Checkbutton(
            self,
            text="Content reviewed for sensitive information.",
            variable=self.reviewed,
            command=self._review_changed,
            state="disabled",
        )
        self.review_button.grid(row=6, column=0, sticky="w", pady=(0, 8))
        ttk.Label(self, textvariable=self.status, style="Subtitle.TLabel", wraplength=1060).grid(
            row=7, column=0, sticky="w"
        )

    @staticmethod
    def _text_widget(parent: tk.Misc, *, height: int = 12) -> ScrolledText:
        return ScrolledText(
            parent,
            wrap="word",
            undo=False,
            width=35,
            height=height,
            font=("Consolas", 10),
            relief="flat",
            padx=10,
            pady=10,
        )

    def _set_preview(self, value: str) -> None:
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", value)
        self.preview.configure(state="disabled")

    def _fit_rules(self) -> None:
        selected = self.rules.nametowidget(self.rules.select())
        self.rules.configure(height=selected.winfo_reqheight())

    def _clear_restored(self) -> None:
        self._restored = None
        self.restored_output.configure(state="normal")
        self.restored_output.delete("1.0", "end")
        self.restored_output.configure(state="disabled")
        self.copy_restored_button.configure(state="disabled")

    def _reverse_changed(self, event: tk.Event) -> None:
        if self.reverse_input.edit_modified():
            self.reverse_input.edit_modified(False)
            self._clear_restored()

    def _invalidate(self) -> None:
        self._revision += 1
        self._result = None
        self.reviewed.set(False)
        self.review_button.configure(state="disabled")
        self.export_button.configure(state="disabled")
        self.copy_button.configure(state="disabled")
        self._clear_restored()
        self._set_preview("")
        self.status.set("Input or settings changed. Sanitize again to create a current preview.")

    def _settings_changed(self, *_: str) -> None:
        is_csv = self.format.get() == "csv"
        self.csv_text_option.configure(state="normal" if is_csv else "disabled")
        if not is_csv and self.csv_to_text.get():
            self.csv_to_text.set(False)
        self._invalidate()

    def _text_changed(self, event: tk.Event) -> None:
        widget = event.widget
        if widget.edit_modified():
            widget.edit_modified(False)
            self._invalidate()

    def _toggle_key(self) -> None:
        self.key_entry.configure(show="" if self.show_key.get() else "*")

    def _apply_template(self, template: Template) -> None:
        for name, builtin in BUILTIN_TEMPLATES.items():
            if template.name.casefold() == name.casefold() and template != builtin:
                raise SanitizationError("Built-in template names are reserved; choose a different name.")
        existing = next(
            (name for name in self._templates if name.casefold() == template.name.casefold()), None
        )
        if existing is not None:
            del self._templates[existing]
        self._templates[template.name] = template
        self.template_selector.configure(values=tuple(self._templates))
        self.template_name.set(template.name)
        self.status.set("Template applied. Sanitize again; only explicit definition saves write to disk.")

    def _new_template(self) -> None:
        TemplateEditor(self.root, Template("Custom"), self._apply_template)

    def _edit_template(self) -> None:
        template = self._templates.get(self.template_name.get())
        if template is None:
            self._error("Select a valid template before editing.")
            return
        TemplateEditor(self.root, template, self._apply_template)

    def _load_template(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self.root, title="Load template definitions", filetypes=[("Template JSON", "*.json")]
        )
        if not selected:
            return
        try:
            self._apply_template(load_template(Path(selected)))
        except (SanitizationError, OSError):
            self._error("Template could not be loaded. Check access, schema, and reserved names.")

    def _generate_key(self) -> None:
        if not messagebox.askyesno(
            "New session key",
            "This key is held only in memory. Keep it in an approved secret store if you "
            "need the same replacements after closing the app.\n\n"
            "A new key changes all pseudonyms. Generate one?",
            parent=self.root,
        ):
            return
        self.key.set(secrets.token_hex(32))
        self.status.set("Session key generated. Save it securely. Reuse it for future consistency.")

    def _open_file(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self.root, title="Open UTF-8 / UTF-16 source", filetypes=_FILE_TYPES
        )
        if not selected:
            return
        self._invalidate()
        path = Path(selected)
        format = path.suffix.lower().lstrip(".")
        if format not in _FORMATS:
            messagebox.showerror(
                "Unsupported file", "Choose a TXT, LOG, JSON, CSV, or XML file.", parent=self.root
            )
            return
        try:
            content = read_input(path)
        except SanitizationError as error:
            self._error(str(error))
            return
        except OSError:
            self._error("The input file could not be read. Check access and try again.")
            return
        self.source.delete("1.0", "end")
        self.source.insert("1.0", content)
        self.source.edit_modified(False)
        self.format.set(format)
        self.status.set("File loaded in memory. Check settings, then sanitize.")

    def _clear(self) -> None:
        for widget in (self.source, self.terms, self.reverse_input):
            widget.delete("1.0", "end")
            widget.edit_modified(False)
        self._manual_rules.clear()
        self._reverse_lookup.clear()
        for row in self.manual_table.get_children():
            self.manual_table.delete(row)
        self.manual_original.set("")
        self.manual_replacement.set("")
        self._invalidate()
        self.status.set("Content cleared. Key and scope retained; no secure memory erasure is implied.")

    def _save_manual_rule(self) -> bool:
        original = self.manual_original.get()
        replacement = self.manual_replacement.get()
        if (
            not original.strip() or not replacement.strip()
            or not original.isprintable() or not replacement.isprintable()
        ):
            self._error("Enter nonempty, single-line Original and Replace with values.")
            return False
        candidate = dict(self._manual_rules)
        selected = self.manual_table.selection()
        if selected:
            candidate.pop(selected[0], None)
        canonical = original.casefold()
        candidate[canonical] = (original, replacement)
        try:
            size = sum(len(value.encode("utf-8")) for pair in candidate.values() for value in pair)
        except UnicodeError:
            self._error("Manual replacement rules could not be encoded safely.")
            return False
        if size > 64 * 1024:
            self._error("Manual replacements exceed the 64 KiB limit.")
            return False
        self._manual_rules = candidate
        for row in self.manual_table.get_children():
            self.manual_table.delete(row)
        for key, pair in self._manual_rules.items():
            self.manual_table.insert("", "end", iid=key, values=pair)
        self.manual_original.set("")
        self.manual_replacement.set("")
        self._invalidate()
        self.status.set("Manual replacement saved in memory. Sanitize again to apply all rules.")
        return True

    def _select_manual_rule(self, event: tk.Event) -> None:
        selected = self.manual_table.selection()
        if selected:
            original, replacement = self._manual_rules[selected[0]]
            self.manual_original.set(original)
            self.manual_replacement.set(replacement)

    def _remove_manual_rule(self) -> None:
        selected = self.manual_table.selection()
        if not selected:
            self._error("Select a manual replacement to remove.")
            return
        del self._manual_rules[selected[0]]
        self.manual_table.delete(selected[0])
        self.manual_original.set("")
        self.manual_replacement.set("")
        self._invalidate()

    def _sanitize(self) -> None:
        if self._future is not None:
            return
        if self.manual_original.get() or self.manual_replacement.get():
            if not self._save_manual_rule():
                self._invalidate()
                return
        self.source.edit_modified(False)
        self.terms.edit_modified(False)
        self._invalidate()
        try:
            content = self.source.get("1.0", "end-1c")
            if not content:
                raise SanitizationError("Open a file or paste text before sanitizing.")
            if len(content.encode("utf-8")) > MAX_INPUT_BYTES:
                raise SanitizationError("Input exceeds the 16 MiB limit.")
            terms = self.terms.get("1.0", "end-1c")
            if len(terms.encode("utf-8")) > 64 * 1024:
                raise SanitizationError("Sensitive terms and fields exceed the 64 KiB limit.")
            literal_terms = []
            sensitive_fields = []
            for entry in terms.splitlines():
                entry = entry.strip()
                if not entry:
                    continue
                if entry.endswith(":"):
                    sensitive_fields.append(entry[:-1].strip())
                else:
                    literal_terms.append(entry)
            engine = Sanitizer(
                key_from_hex(self.key.get()),
                scope=self.scope.get(),
                sensitive_terms=literal_terms,
                sensitive_fields=sensitive_fields,
                manual_replacements=dict(self._manual_rules.values()),
                template=self._selected_template(),
                collect_reverse=True,
            )
        except SanitizationError as error:
            self._error(str(error))
            return
        except UnicodeError:
            self._error("Input could not be encoded safely as UTF-8.")
            return
        revision = self._revision
        format = self.format.get()
        output_format = "txt" if self.csv_to_text.get() else format
        self.sanitize_button.configure(state="disabled")
        self.status.set("Sanitizing locally. No source content is written to disk.")
        self._future = self._executor.submit(
            engine.sanitize, content, format=format, output_format=output_format
        )
        self._pending_engine = engine
        self._poll_id = self.after(60, self._poll, revision, output_format)

    def _selected_template(self) -> Template:
        template = self._templates.get(self.template_name.get())
        if template is None:
            raise SanitizationError("Select a valid template.")
        return template

    def _poll(self, revision: int, format: str) -> None:
        self._poll_id = None
        future = self._future
        if future is None:
            return
        if not future.done():
            self._poll_id = self.after(60, self._poll, revision, format)
            return
        self._future = None
        engine = self._pending_engine
        self._pending_engine = None
        self.sanitize_button.configure(state="normal")
        if revision != self._revision:
            self.status.set("Inputs changed during processing. Result discarded; sanitize again.")
            return
        try:
            result = future.result()
        except SanitizationError as error:
            self._error(str(error))
            return
        except (UnicodeError, RecursionError):
            self._error("Input could not be processed safely. No export was created.")
            return
        self._result = result
        if engine is not None and engine.reverse_lookup is not None:
            self._reverse_lookup.merge(engine.reverse_lookup)
        self._result_format = format
        self._set_preview(result)
        self.review_button.configure(state="normal")
        self.status.set(
            f"{format.upper()} preview ready. Review for missed sensitive content before export."
        )

    def _review_changed(self) -> None:
        enabled = self._result is not None and self.reviewed.get()
        self.export_button.configure(state="normal" if enabled else "disabled")
        self.copy_button.configure(state="normal" if enabled else "disabled")

    def _restore(self) -> None:
        self._clear_restored()
        self.reverse_input.edit_modified(False)
        try:
            content = self.reverse_input.get("1.0", "end-1c")
            if not content:
                raise SanitizationError("Paste text containing session pseudonyms before restoring.")
            if len(content.encode("utf-8")) > MAX_INPUT_BYTES:
                raise SanitizationError("Reverse input exceeds the 16 MiB limit.")
            result, count = self._reverse_lookup.restore(content)
            if not count:
                raise SanitizationError(
                    "No known session pseudonyms matched. Nothing was restored; secrets cannot be recovered."
                )
        except SanitizationError as error:
            self._error(str(error))
            return
        except (UnicodeError, RecursionError):
            self._error("Reverse input could not be processed safely.")
            return
        self._restored = result
        self.restored_output.configure(state="normal")
        self.restored_output.insert("1.0", result)
        self.restored_output.configure(state="disabled")
        self.copy_restored_button.configure(state="normal")
        self.status.set(
            f"Restored {count} known matches as text only. Unmatched text is unchanged; "
            "secrets cannot be recovered. This output contains original sensitive values."
        )

    def _copy_text(self, value: str) -> None:
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
        except tk.TclError:
            self._error("Clipboard copy failed. Check clipboard access and try again.")
            return
        self.status.set("Output copied. Windows clipboard history or sync may retain this content.")

    def _copy_sanitized(self) -> None:
        if self._result is None or not self.reviewed.get():
            self._error("Sanitize and review the current preview before copying.")
            return
        self._copy_text(self._result)

    def _copy_restored(self) -> None:
        if self._restored is None:
            self._error("Restore current text before copying original values.")
            return
        result = self._restored
        if not messagebox.askyesno(
            "Copy original sensitive values",
            "This output contains original customer-sensitive values. Windows clipboard "
            "history or sync may retain or transmit them. Copy anyway?",
            parent=self.root,
        ):
            return
        if self._restored != result:
            self._error("Restored output changed. Restore again before copying.")
            return
        self._copy_text(result)

    def _export(self) -> None:
        if self._result is None or not self.reviewed.get():
            self._error("Sanitize the current input and review the preview before exporting.")
            return
        result = self._result
        revision = self._revision
        selected = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export reviewed copy - choose a new filename",
            initialfile=f"sanitized.{self._result_format}",
            defaultextension=f".{self._result_format}",
            filetypes=[("Sanitized file", f"*.{self._result_format}")],
            confirmoverwrite=False,
        )
        if not selected:
            return
        if revision != self._revision or not self.reviewed.get():
            self._error("Input or review state changed. Sanitize and review again.")
            return
        try:
            write_output(Path(selected), result)
        except (OSError, UnicodeError):
            self._error(
                "Export failed. Choose a new filename and check access. Existing files are "
                "never overwritten; a partial sanitized file may remain after an I/O failure."
            )
            return
        self.status.set("Reviewed copy exported. Sharing still requires organizational approval.")

    def _error(self, message: str) -> None:
        self.status.set(message)
        messagebox.showerror("Pyudonim", message, parent=self.root)

    def _callback_error(
        self,
        exception_type: type[BaseException],
        exception: BaseException,
        traceback: TracebackType | None,
    ) -> None:
        # Tk's default handler prints exception details, which may contain source data.
        self._invalidate()
        self._error(
            "An unexpected application error occurred. Details were suppressed to protect "
            "input. Review the current state before continuing."
        )

    def destroy(self) -> None:
        self._reverse_lookup.clear()
        self._pending_engine = None
        if self._poll_id is not None:
            self.after_cancel(self._poll_id)
            self._poll_id = None
        self._executor.shutdown(wait=False, cancel_futures=True)
        super().destroy()
        self._container.destroy()

    def _close(self) -> None:
        if not messagebox.askyesno(
            "Close Pyudonim",
            "Close and discard in-memory content and the current key? "
            "Nothing is saved automatically.",
            parent=self.root,
        ):
            return
        self.destroy()
        self.root.destroy()


def main() -> int:
    try:
        root = tk.Tk()
    except tk.TclError:
        # No source has been loaded at startup.
        import sys

        print("Error: desktop interface could not start. Check Tk/display availability.", file=sys.stderr)
        return 2
    PseudonymApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
