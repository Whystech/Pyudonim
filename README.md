# Pyudonim

Replace sensitive values in troubleshooting logs with consistent pseudonyms.
Runs locally on Windows, with a desktop GUI and an optional CLI.

**Always review the output before sharing. Pseudonymization is not anonymization.**

**The list of fields/identifiers is not comprehensive. It covers general M365/Networking logging. Always validate with your own eyes.**

## Start the app

### From source (latest features)

Install Python 3.11+ with Tkinter, then:

```powershell
git clone https://github.com/Whystech/Pyudonim.git
Set-Location Pyudonim
python -B -m pseudonym.gui
```

Already have the source? Double-click **Launch Pyudonim.pyw**, or run the last
command from the project folder. No extra runtime packages are needed.

### Windows executable

Download **Pyudonim.exe** from [Releases](https://github.com/Whystech/Pyudonim/releases).
No Python installation is needed.

The executable may lag behind source changes. It is unsigned, and Windows
Application Control blocked runtime verification of v0.1.0 and v0.1.1 on the build machine.
If security software blocks it, ask IT to approve it; do not bypass the policy.
The accompanying `SHA256SUMS.txt` can be compared with:

```powershell
Get-FileHash .\Pyudonim.exe -Algorithm SHA256
```

### Build a local release

With the build dependencies installed in `.venv` (`pip install ".[build]"`),
run `.\build.ps1` to test and package the Windows executable. Copy
`dist\Pyudonim.exe` and `dist\SHA256SUMS.txt` into the versioned release folder.
The v0.1.1 artifacts are in `releases\v0.1.1`.

## How to use

1. Click **New session key**, or enter your existing 64-character hexadecimal key.
   The app does not save it.
2. Set **Scope**, for example `int-001`. Same key + scope + rules gives consistent
   pseudonyms across files. Use a different scope for a separate investigation.
   Do not put sensitive information in the scope.
3. Choose a **Template** from the table below.
4. Click **Open file...**, or paste into **Original input**.
   For pasted content, choose the correct **Input format** yourself.
5. Click **Sanitize**. Inspect **Sanitized preview** for anything still sensitive.
6. After reviewing the preview, **Copy sanitized output** or
   **Export sanitized copy...** to a new file. There is no review checkbox.

Changing input or transformation settings clears the preview and requires a
new review. Use **Dark mode** in the header to change the appearance.

Enable **Work mode**, below **Dark mode**, to hide the settings, extra rules,
and warning banner and give the four input/output panes more space. Their action
buttons remain available. Your settings, rules, content, and session mappings stay
unchanged; turn Work mode off to adjust settings. Copy and export become available
after a successful sanitization and are disabled again when input or settings change.

### Choose the right template

Templates are selected manually, not detected automatically.

| Template | Use for |
| --- | --- |
| ExchangeOnline | Standard, extended, and summary message traces; mailbox/recipient output |
| Microsoft365Audit | Unified audit CSVs containing `AuditData` |
| MailSecurity | Email/security investigation exports |
| MailboxReports | Mailbox usage, storage, and user lists |
| IdentityAudit | Identity activity with actor/target fields |
| CalendarDiagnostics | Calendar diagnostic logs |
| ResourceDiagnostics | Resource activity with `attributes` and `context` |
| DirectoryExport | Name, GUID, and email lookup lists |
| ApplicationUsage | Tenant/application usage reports |
| DNSDiagnostics | MX-record CSVs |
| PowerShellFormatting | Internal Format-* CSV payloads; exporting original objects is preferable |
| General | A starting point for your own rules |

Unknown fields can remain sensitive. A template is not a guarantee of complete
coverage. Existing saved template copies do not automatically receive preset updates.

### CSV files

- CSV input exports as **CSV by default**, preserving row and column order.
- Enable **CSV to readable text (.txt)** only if you want a text report instead.
- UTF-8 and UTF-16 LE/BE input are supported; exports use UTF-8.
  If encoding detection fails, re-export as UTF-8 or UTF-16 with a byte-order mark.
- Files must be valid comma-delimited CSV with a header and consistent row widths.
- The input limit is **16 MiB**. Oversized or malformed files are rejected.
- Preview wrapping is visual; it does not add rows to the exported CSV.

TXT/LOG, JSON, XML, and standard PowerShell lists/tables are also supported.
For wrapped or truncated PowerShell output, use a full CSV/JSON export instead.

### Add missing sensitive values

In **Sensitive terms / fields**, enter one rule per line:

```text
Example Customer
Subject :
Customer Notes :
```

Plain text marks a literal term. A field name ending in `:` hides that field's
whole string value. For sensitive numeric JSON IDs, use an IDENTIFIER template rule.

For exact substitutions, use **Manual replacements**:

| Original | Replace with |
| --- | --- |
| avery@example.com | fictional-user |
| server.example.com | fictional-server |

Click **Add / update** for each pair, then sanitize again. Matching is
case-insensitive; replacement text is used exactly, without being randomized
or passed through other rules. Use fictional replacements. Secret fields still redact.

### Create or edit a template

Use **New**, **Edit / save**, or **Load...** beside the template selector.
Add a field name and its type, then choose **Apply to session**.
Editing a built-in preset creates a named copy.

Common types:

- **NAME, EMAIL, EMAIL_LIST, GUID, IP, MAC, DOMAIN, HOSTNAME, MESSAGE_ID,
  IDENTIFIER, URL, PHONE**: replace the corresponding values.
- **OTHER**: hide an unfamiliar field's whole string value.
- **SECRET**: redact the value.
- **JSON_DATA / METADATA**: keep structured diagnostic keys while concealing
  sensitive values. Recognized technical fields/counters can remain visible;
  unsupported free text may be hidden.
- **VERSION / PRESERVE**: retain version data or intentionally visible fields.
  Use PRESERVE only for reviewed, non-sensitive data.

Field names match exactly, ignoring case. Automatic detection can also be
configured. All-zero GUIDs stay unchanged.

**Save JSON** saves definitions only, not logs, keys, sensitive terms, manual
replacements, or reverse mappings. Do not put customer values in template names
or field definitions. Existing files are never overwritten.

### Restore originals in a cmdlet

1. Sanitize the original data first.
2. Paste a cmdlet containing its pseudonyms into **Reverse lookup input**.
3. Click **Restore values (text only)**.
4. Review **Restored output**. Copying it requires a sensitive-data confirmation.

This only substitutes text; it **never executes commands** or validates
PowerShell quoting. Unknown values stay unchanged. Ambiguous matches are
blocked, and redacted secrets cannot be restored.

Mappings exist only in the current session. **Clear content** or closing the app
discards them; retaining the key alone cannot recover them.

## Privacy and limitations

- No application telemetry, runtime network calls, customer-data logging,
  mapping files, or raw-input temporary-file staging.
- Keys, input, and reverse mappings remain in process memory. Python cannot
  guarantee secure erasure; Windows paging, crash dumps, and clipboard history
  are outside the app's control.
- **Clear content** clears all four panes, terms, manual rules, and mappings,
  but retains the key, scope, and templates. It does not clear clipboard history.
- Unrecognized names, free text, paths, structural keys, and custom columns can
  remain visible. Review every output.
- Export creates a new file only. An I/O failure can leave a partial sanitized file.

