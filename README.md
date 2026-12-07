# Pyudonim

Pyudonim is a dependency-free Python 3.11+ desktop app and CLI for local, deterministic
pseudonymization. No database, mapping files, telemetry, runtime network calls,
application logs, or raw-input temporary files. This is **pseudonymization, not
anonymization or authorization to share data with an AI service**.
Reusable template definitions can be saved explicitly as local JSON. Those
files contain configuration metadata only, never input logs, keys, customer
terms, generated mappings, or manual replacement pairs.

## Features

- Four-pane workflow: original input, sanitized preview, reverse input, and restored output.
- Typed, reusable templates, including ExchangeOnline and General presets.
- PowerShell lists and standard fixed-width tables, plus TXT/LOG, JSON, CSV, and XML.
- Stable pseudonyms across files when using the same key, scope, and field type.
- Multiple exact manual replacements and session-only sensitive terms/field overrides.
- Reverse known session pseudonyms in pasted cmdlets as text, without executing commands.
- Reviewed export/copy controls and a warning before copying restored sensitive values.
- Light and dark modes, with no runtime network calls or automatic configuration saves.

## Quick start

### Download the Windows executable

Download **Pyudonim.exe** from the
[latest GitHub release](https://github.com/Whystech/Pyudonim/releases/latest).
It is a portable Windows x64 GUI: no Python installation, installer, or
administrator access is required. Save it to a user-writable folder and
double-click it.

The executable is **unsigned**. Windows SmartScreen or organizational security
software may warn or block it; follow your organization's approval process.
Do not disable security controls. A `SHA256SUMS.txt` asset accompanies the
download. Compare its hash with:

```powershell
Get-FileHash .\Pyudonim.exe -Algorithm SHA256
```

Checksums help detect download changes; they are not a code signature or an
independent guarantee that a release is trustworthy.

On managed Windows devices, Application Control can block the extracted
Python DLL even when the executable itself starts. Installing Python separately
does not fix this bundle-policy restriction. Ask your IT/security team to
review and approve the application; do not bypass the policy. For v0.1.0,
the source test suite and package/checksum checks passed, but interactive
executable testing on the build machine was blocked by Application Control.

The single-file package extracts bundled Python/Tk libraries and application
code to an OS temporary directory at startup. **It does not stage input,
keys, or mappings there.** This packaging therefore is not suitable for a
policy forbidding all temporary files, even though customer content remains
subject to the memory-only boundaries described below.

### Run from source

On Windows, install Python 3.11 or newer with Tkinter, then clone and launch:

```powershell
git clone https://github.com/Whystech/Pyudonim.git
Set-Location Pyudonim
python -B -m pseudonym.gui
```

No package installation is needed to run from the source directory.
For installed command aliases, optionally run `python -m pip install .`, then use
`pyudonim-gui` for the desktop app or `pyudonim --help` for the CLI.
The Python module remains `pseudonym`, and the `pseudonym` / `pseudonym-gui`
command aliases and `PSEUDONYM_KEY` environment variable remain supported.
The rename does not change the frozen `local-pseudonym-v1` HMAC definition.

## Run on Windows

### Desktop GUI

Double-click **Launch Pyudonim.pyw** if Windows associates `.pyw` files with
Python, or run:

```powershell
python -B -m pseudonym.gui
```

Uses Python's built-in Tkinter toolkit; no extra packages or web server.
The standard Windows Python distribution includes Tkinter.

Use the **Dark mode** switch in the header to toggle light/dark colors without
changing input, mappings, or review state. The choice lasts for the current
session only; native Windows dialogs and title bars follow Windows settings.

1. Paste a 64-hex-character key from your approved secret store, or choose
   **New session key**. An existing `PSEUDONYM_KEY` environment variable is
   loaded into the masked key field. Keys are not automatically saved.
2. Set a stable, non-customer scope, choose the input format, and select a
   template. **ExchangeOnline** is the default; **General** is a reusable
   starting point for other applications.
3. Open a UTF-8 file or paste into the original-input pane. In **Sensitive
   terms or fields**, enter one rule per line: literal text such as
   `Example Customer`, or a field name followed by a colon, such as `Subject :`
   or `Customer Notes :`. Field rules replace the entire string value, not
   the property name. Rules remain in memory.
4. Choose **Sanitize**, inspect the read-only preview, and check the review box.
5. Choose **Export reviewed copy** and a new filename.
   **Copy reviewed output** copies the same reviewed preview to the clipboard.

### Reverse lookup and clipboard

The four text areas are original input, sanitized preview, reverse input, and
restored output. Scroll the window vertically when needed. The sensitive-terms
tab fits its content; the manual-replacements tab retains its larger editor.

After sanitizing, paste a cmdlet containing generated pseudonyms into **Reverse
lookup input**, then choose **Restore values (text only)**. This substitutes known
session pseudonyms with originals; it never runs PowerShell or executes text.
Unmatched text is unchanged and the status reports the number of replacements.
Review the restored text: this is not command validation or quoting/escaping.
Original values may require PowerShell escaping before any independent use.

Reverse lookup uses mappings held only in memory from successful, current
sanitization runs. The CLI does not collect mappings. They survive input/settings
changes so multiple files can be used in a session, but **Clear content** and
closing discard them. There is no mapping export or mathematical decryption:
the same key and scope alone cannot restore values after closing.
Ambiguous pseudonyms (including manual replacement collisions or differently
cased originals sharing a pseudonym) block restoration rather than guessing.
Redacted secrets are never restored. URL paths, queries, and credentials are
not reverse-mapped; only known host/address components can be restored.
Reverse lookup is literal text substitution, not a JSON/XML/CSV serializer.

**Copy reviewed output** requires the review checkbox. **Copy original values**
requires a separate sensitive-data confirmation. Windows clipboard history,
sync, other applications, and OS memory handling are outside the app's control.
Clearing/closing the app does not clear clipboard history or securely erase memory.

### Templates

The engine dispatches transformations by the selected template's **field
types**, not Exchange-specific field-name branches. Use **New** to create a
template, **Edit / save** to copy/edit a preset, or **Load** to select a saved
template. Built-in names are reserved; editing a preset starts a named copy.
Add a field name and select its type; names match exactly ignoring case, not
as regex patterns. Select automatic detectors and the type used for literal
sensitive terms. **Apply to session** changes the active configuration without
saving anything. **Save JSON** explicitly creates a new metadata-only file.
Existing template files are never overwritten.

Template changes invalidate the old preview/review. Session-sensitive terms,
`Field :` overrides, and manual replacements are not included in template
saves. A session `Field :` override means OTHER, except that a declared SECRET
field cannot be weakened. **Clear content** retains template definitions and
selection while clearing customer-specific session rules.

#### Available types

| Type | Behavior |
| --- | --- |
| GUID | Deterministic UUID; empty/all-zero UUIDs retain their original value. Accepts compact and hyphenated UUID input. |
| EMAIL | Validated address, with shared domain pseudonyms. SMTP/SIP proxy prefixes are supported. |
| IP | Validated IPv4/IPv6 converted to stable `ip-...` labels, not routable IP addresses. |
| MAC | Valid locally administered unicast MAC; colon, dash, and Cisco dotted forms are retained. |
| DOMAIN | Reserved `domain-....example` replacement. |
| HOSTNAME | Same domain transformation for FQDNs; short names become `host-...`. |
| NAME | `name-...`; retains recognized identifier relationships when those detectors are enabled. |
| MESSAGE_ID | Hides an Internet/opaque message ID. Angle brackets and independently pseudonymized domains are retained where present. |
| IDENTIFIER | Opaque `id-...`; also protects nonnegative integer JSON identifiers. |
| URL | Pseudonymized host and opaque resource path; original user info, path, query and fragment are removed. |
| PHONE | Stable `phone-...` label, not a real phone number. |
| SECRET | Redact the entire value; never produce a reusable credential pseudonym. |
| VERSION | Preserve recognized version/build strings without mistaking dotted versions for IPs; other field text is scanned. Invalid VERSION literal terms are rejected. |
| PRESERVE | Intentionally keep field values visible. Use only for reviewed, non-sensitive data. |
| OTHER | Pseudonymize whole string values as `field-...`, including unfamiliar/custom fields. |
| NET_ID | Compatibility type for NetID-style identifiers, preserving earlier `netid-...` results. |
| LEGACY_DN | Preserve Exchange legacy-DN structure while replacing recipient/server terminal identifiers. |

Empty fields and JSON nulls remain empty/null. SECRET redacts even non-string
values. OTHER conceals strings inside nested JSON structures but leaves
numeric/boolean scalars and structural keys intact: choose IDENTIFIER for
numeric sensitive IDs. Other declared types reject malformed values or
unsupported JSON object/scalar shapes rather than returning unchecked input.
Typed XML elements must contain scalar text, except SECRET can redact a
subtree. GUID/email/IP/MAC/domain/hostname/identifier fields also accept
PowerShell `{item, item}` collections; unknown/truncated formats may require
a full JSON/CSV export.

Automatic detection is independently configurable for GUID, EMAIL, IP, MAC,
and DOMAIN. A typed field is still transformed if its automatic detector is
disabled. Built-in secret detection/redaction cannot be disabled by these
checkboxes. Disabling detectors can leave unconfigured/free-text values
visible: template coverage still requires review. NAME, PHONE and other types
are field/explicit-term rules, not general free-text recognition models.

**ExchangeOnline** covers mailbox/recipient names, SMTP/UPN/proxy addresses,
mailbox/tenant/object GUIDs, NetID and legacy DNs, server names, message-trace
sender/recipient/IP fields, Internet/internal/network message IDs, Subject,
and version/build fields. It is intended for `Get-Mailbox | Format-List`,
`Get-Recipient | Format-List`, and message-trace lists, CSV/JSON/XML exports,
and standard fixed-width PowerShell tables. It does not claim that every
possible Exchange/custom property is covered.

#### PowerShell layouts

`Field : Value` lists use the same rules as structured formats. Standard
continuation lines aligned with the value column are collected and emitted
as one sanitized field. Arbitrary multiline/free-text layouts are not
interpreted as structured records.

Fixed-width tables are recognized from a header and dash-separator row when
at least one column has a template rule (or a known secret name). Values are
transformed per column; widths are expanded as needed so longer pseudonyms
do not break column boundaries. Column names, row order, timestamps, statuses,
and other unconfigured technical values are retained subject to automatic
detection. Wrapped, truncated, tab-delimited, or ambiguous rows block
processing; use a full CSV/JSON export instead. Blank lines or recognizable
PowerShell prompts/list fields separate blocks. Unknown layouts fall back to
unstructured detection, not a guarantee of complete de-identification.

#### JSON schema

```json
{
  "schema_version": 1,
  "name": "Network diagnostics",
  "detect": ["GUID", "EMAIL", "IP", "MAC", "DOMAIN"],
  "term_type": "OTHER",
  "fields": [
    {"name": "DeviceAddress", "type": "MAC"},
    {"name": "Requester", "type": "EMAIL"},
    {"name": "CaseNotes", "type": "OTHER"},
    {"name": "AccessCredential", "type": "SECRET"}
  ]
}
```

Only these schema properties are accepted. Duplicate field names, unknown
types, duplicate JSON keys, and extra customer-value/mapping properties are
rejected. Limit: 512 fields and 128 KiB per template file. Do not put customer
names or values into template names or field-name definitions.

Python callers can use `Template`, `FieldRule`, and `FieldType` from
`pseudonym.templates` and pass `template=...` to `Sanitizer`. The default
template is ExchangeOnline, preserving existing common transformations.

### Manual replacements

In the GUI's **Manual replacements** tab, add any number of **Original** /
**Replace with** pairs, for example:

| Original | Replace with |
| --- | --- |
| jason@domain.com | jack@domain2.com |
| server.prod.com | server1 |

An address can also be mapped to a non-address label such as `jason1`.
Choose **Add / update** for each pair. A complete pending pair is also applied
when you choose **Sanitize**; an incomplete pair blocks processing. Select a
row to edit it or choose **Remove selected** to remove it. Source text and
replacement values stay in memory only, and remain active when opening another
file in the same session. **Clear content** also clears all manual rules.

Rules match literal text case-insensitively, with longest originals preferred
at the same position. Their exact outputs are not re-scanned, randomized, or
fed into another rule. Recognized secret fields still redact rather than
honor a replacement for their contents. An original cannot be empty and
replacement text must be nonempty; both must be single-line printable text.
Case-equivalent originals with conflicting outputs are rejected by the API;
editing an existing GUI rule explicitly updates it. Combined rule text is
limited to 64 KiB in the GUI.

**Use fictional replacement values.** Manual outputs can contain sensitive
data, refer to real domains, or violate the original technical format. If a
manual rule only covers part of an automatically detected sensitive value,
unmatched sensitive fragments become opaque `part-<token>` labels rather than
being exposed. This can change the value's structure. Complete email/domain
rules are preferable; email components are handled separately when possible.
Whole-field rules (including Subject) honor manual matches while continuing
to conceal remaining field content. These rules do not infer relationships
between different original values.

Python callers can use
`Sanitizer(key, manual_replacements={"jason@domain.com": "jason1"})`.
Manual rules are not saved to a mapping file, database, or settings file.

Changing the input, key, scope, format, template, sensitive terms, or manual rules clears the preview
and disables export until sanitizing and reviewing again. Processing runs in a
background worker; results are discarded if inputs change while it runs.
There is no autosave, raw-input file export, or
edit-undo history. **Clear content** clears all four panes, reverse mappings, terms, and manual rules but keeps
the current key and scope. Closing prompts before discarding the in-memory key
and manual rules.
Combined terms and field rules are limited to 64 KiB; the same 16 MiB input
limit applies. A trailing colon marks a field rule; other entries remain
literal terms. Bare colons or malformed field names block processing.
Native file dialogs and OS clipboard/paste history remain outside the
application's persistence guarantees. Review confirmation is a human
acknowledgment, not a detector certification or permission to upload.

### Command line

From this directory, generate a random key in the current PowerShell process:

```powershell
$env:PSEUDONYM_KEY = python -B -c "import secrets; print(secrets.token_hex(32))"
python -B -m pseudonym --input .\input.json --format json --output .\sanitized.json
```

Select a built-in template with `--template ExchangeOnline` or
`--template General`, or use `--template-file .\network-template.json`.
These options are mutually exclusive. No template is saved automatically.

The generated key is not printed to the terminal or saved by this tool. For
consistent results across PowerShell sessions, supply the same key from an
approved protected secret store. Generating another key changes all outputs.
Do not hardcode a production key or pass it as a command-line argument.
Environment variables are not a protected key vault.

Omit `--input` to read UTF-8 bytes from standard input. Avoid putting raw data
in shell commands or history. Inputs are limited to 16 MiB. Output is always an
explicitly requested **new** file; existing files, including the input, cannot
be overwritten. No output file is opened until transformation succeeds.

Supported explicit formats: `txt`, `log`, `json`, `csv`, `xml`.
Non-UTF-8 input and unsupported formats fail without exporting.
Errors do not include input excerpts, paths, or underlying exception messages.
Use non-sensitive filenames and arguments: shell history and OS diagnostics
are outside this tool's control.

## ExchangeOnline/default transformation details

These are rules in the default presets, not mandatory field-name logic for
every scenario. Custom templates choose their own field/type associations.

- ASCII email addresses: `user-<96-bit-token>@domain-<96-bit-token>.example`.
- ASCII dotted domains: `domain-<96-bit-token>.example`, including URL hosts.
- IPv4 and IPv6: `ip-<96-bit-token>` labels, **not valid IP addresses**.
- GUIDs: deterministic, syntactically valid version-4-shaped UUIDs.
  The all-zero GUID (`00000000-0000-0000-0000-000000000000`) stays unchanged
  so empty/sentinel identifiers retain their meaning.
- `Subject` fields: the complete string value becomes `field-<96-bit-token>`
  automatically, even when it contains no email address or GUID. For example,
  `Subject        : Weekly report for Example Customer` becomes
  `Subject        : field-<token>`.
- Custom whole-value fields: add `Customer Notes :` in the GUI, or use
  `Sanitizer(key, sensitive_fields=["Customer Notes"])` in Python. Matching
  uses the exact field name, case-insensitively, with regex characters treated
  literally. The field label, alignment, surrounding whitespace, and empty
  values are retained. Secret fields still take precedence and are redacted.
  Custom rules can override built-in identity/version handling when selected.
- Named identity fields (`Name`, `DisplayName`, `GivenName`, `Surname`,
  `FirstName`, `LastName`, `Alias`, `SamAccountName`, `Identity`):
  `name-<96-bit-token>`, including any location suffix in the field value.
  Supported in PowerShell `Field : Value` output, recognized table columns,
  JSON string properties, CSV columns, and XML scalar text/attribute values. Labels,
  alignment, and timestamps are preserved in PowerShell-style output.
  A field containing just a recognized identifier, such as an email or GUID,
  uses that identifier's existing transformation instead. Identical name
  values share a pseudonym across these fields and formats.
- `NetID` fields: `netid-<96-bit-token>`. Surrounding whitespace is preserved;
  string values are trimmed and case-folded for hashing, retaining leading
  zeros. JSON nonnegative integer NetIDs become token strings, consistent
  with their decimal string representation; null remains null. Other JSON
  NetID value types are rejected.
- `LegacyExchangeDN` fields: the terminal `/cn=Recipients/cn=` identifier
  becomes `recipient-<96-bit-token>` while the path labels are retained.
  A terminal hyphenated GUID uses the existing GUID transformation, including
  preservation of all-zero GUIDs. Optional `x500:` prefixes are supported.
  Unrecognized nonempty legacy DN layouts block processing rather than
  leaving an unchecked identifier. This rule applies to the named field,
  not arbitrary X500 addresses embedded in collections or free text.
  The preset also assigns LEGACY_DN to `ServerLegacyDN`, using the HOSTNAME
  transformation for its terminal server, consistent with `ServerName`.
- `ExchangeVersion` values matching `major.minor (a.b.c.d)` are preserved
  instead of treating the parenthesized version as an IPv4 address. Other
  values still pass through detection; actual IPs outside that context are
  still pseudonymized.
- Recognized secret fields, assignments, authorization headers, Basic/Bearer tokens, JWTs, private keys, and
  URL user information: redacted, not pseudonymized.
- API callers can provide additional sensitive terms in memory using
  `Sanitizer(key, sensitive_terms=[...])`; matching is case-insensitive.
  Whole-field rules take precedence over a literal term that matches the
  beginning of the same field label.

Input spans are transformed once, without reprocessing generated tokens.
Re-sanitizing an already sanitized file is not supported (not idempotent).
Tokens are probabilistic identifiers, not guaranteed unique. UUID output uses
122 effective digest bits after UUID version/variant bits are set.
No mapping between unrelated representations, such as a display name and its
email address, is inferred.

### Frozen v1 definition

HMAC-SHA256 with a random 32-byte key. Each of these UTF-8 components is
prefixed by its unsigned four-byte big-endian byte length:

1. `local-pseudonym-v1`
2. Scope (`default` unless supplied using `--scope`)
3. Category (`domain`, `email`, `ip`, `guid`, `mac`, `hostname`, `identifier`,
   `message-id`, `phone`, `url`, `term`, `name`, `netid`,
   `recipient`, `field:<case-folded-field-name>`, or
   `manual-part:<detector-or-field-context>`)
4. Canonical value

Tokens are the first 24 lowercase hexadecimal digest characters. Domains are
lowercased and a trailing DNS root dot is removed; email local parts retain
case and email domains are lowercased.
GUIDs use Python's canonical lowercase, hyphenated representation. IPs use
Python `ipaddress` canonical string representation, retaining IPv6 zone IDs.
Explicit terms use Python `str.casefold()`. Pin your Python runtime if relying
on Unicode term matching across runtime upgrades.
Name-field values have surrounding whitespace removed and use `str.casefold()`
for token generation; surrounding whitespace is retained in the output.
Name-field detection extends v1 coverage without changing existing
email/domain/IP/GUID token generation. Names and aliases previously left
visible in recognized fields now receive pseudonyms, including technical
object names in those fields.
NetID and opaque recipient-DN identifiers use trimmed, case-folded values
with their own categories. These field rules extend detection coverage without
changing existing email/domain/IP/GUID tokens. The same contextual handling
is used for PowerShell list output, JSON properties, CSV columns, and XML
scalar text/attribute values.
Whole-field string values are trimmed but otherwise case-sensitive when
hashed. Their category includes the case-folded property name, so the same
field/value pair produces the same token across formats and sessions.
Subject/custom field rules extend coverage without changing existing tokens
for unrelated fields.
Unmatched fragments next to a manual override use trimmed, case-sensitive
values under the `manual-part:` category; surrounding whitespace is retained.
User-supplied manual outputs are literal values, not HMAC-derived tokens.
Templates do not add their names to the HMAC input: the same type,
canonical value, key and scope retain matching pseudonyms across templates.
Changing a field's type can intentionally change its output.
MACs use the first six digest bytes with local/unicast bits set (46 effective
bits), with identical underlying bytes across supported notations. Collisions
remain possible, especially in very large MAC datasets. Message-ID local
parts are case-sensitive and domains lowercased before hashing; URL values
are hashed as provided; phone punctuation is removed before hashing.

Scopes should be non-customer labels. Separate scopes prevent direct equality
linkage through shared pseudonyms across cases. Reuse a scope only when
cross-file/cross-session correlation is intended. Key, scope, algorithm, and
canonicalization must stay stable to reproduce a pseudonym.

### Structured formats

JSON keys and string values are sanitized; numeric and boolean values are
preserved except for typed numeric NetIDs/IDENTIFIERs, which become tokens. Known secret
properties are redacted. Duplicate keys, sanitized-key
collisions, and nonstandard numeric constants are rejected.
Within Subject/custom whole-value properties, strings inside arrays and
nested objects are also pseudonymized, retaining JSON structure and
non-string scalar types.

CSV uses a comma delimiter, double-quoted fields, and a required header row.
Secret-named columns are redacted. Duplicate headers, mismatched row widths,
and malformed quoted records are rejected. Output uses CRLF line endings.

XML text, attribute values, in-root comments, and processing instruction text
are sanitized. Secret-named elements have their contents replaced; secret
attributes are redacted. DTDs and entity declarations are rejected. Element
and attribute names and namespace URIs are preserved as structural metadata:
**do not use this prototype if those contain customer identifiers**. Serialization
may change prefixes, whitespace, and declarations; comments/PIs outside the
root are not retained.
Typed XML elements must contain scalar text: nested or
mixed content blocks processing instead of risking unchanged fragments.

## Boundaries and review

This prototype detects only the patterns above. It does **not** yet provide
offline NER, an independent residual-data scanner, or an organizational approval workflow.
Names outside recognized fields, organizations, subjects outside recognized fields,
message bodies, phone numbers, single-label
hostnames, user paths, internationalized/quoted email addresses, encoded
identifiers, and unrecognized secrets can remain. Generic domain patterns may
also replace dotted technical names or filenames. IPv6-like diagnostic text
can require manual review. Unconfigured numeric JSON identifiers are not pseudonymized.
URL paths and query parameters are only covered by the same pattern rules.
Host/subdomain hierarchy and subnet membership are not preserved.
Infrastructure `DC=` components in LDAP distinguished names and other
unconfigured fields can remain visible; add a field/type rule or review under
your organization's policy. Only the standard PowerShell list/table layouts
described above are supported, not arbitrary terminal layouts or truncation.

**Review every output before sharing.** A completed export only means
processing succeeded, not that all sensitive data was found. Seek organizational
approval for the intended destination independently of this tool.

Raw input, keys, and optional terms exist in process memory. Python does not
guarantee secure memory erasure. Windows paging, crash dumps, security software,
terminal capture, clipboard history, and user-created source files remain
outside the application's guarantees. Absolute no-disk requirements require an
approved operating environment. Partial sanitized output may remain after an
I/O failure; the error is reported and the existing destination is never
silently replaced.

## Tests

```powershell
python -B -m unittest discover -s tests -v
```

Tests use synthetic data. File/log/temp-file guards check application-controlled
processing and verify that the CLI writes only transformed content, with
exclusive output creation. They do not prove OS-level absence of persistence.

## Build the Windows executable

Use 64-bit Python on Windows with Tkinter. Build dependencies are optional and
isolated in a local virtual environment; the app itself has no third-party
runtime dependencies when run from source.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[build]"
.\build.ps1
```

The script runs the full test suite and only packages if it passes. It creates
`dist\Pyudonim.exe` and `dist\SHA256SUMS.txt` using the pinned PyInstaller version.
If script execution is restricted, use your organization's approved PowerShell
workflow rather than disabling policy. Keep `.venv`, `build`, and `dist` out of
Git. Upload the executable and checksum as release assets, not source commits.
Verify startup and basic GUI behavior before publishing; the script does not
sign the executable.

## Reporting issues and contributing

Report reproducible problems using synthetic examples and include your Python
version, input format, and template field types. Never attach customer logs,
keys, original/replacement mappings, restored output, or clipboard contents.
Run the test suite above before submitting changes. Do not change the frozen
HMAC version or canonicalization silently: those define existing pseudonyms.
