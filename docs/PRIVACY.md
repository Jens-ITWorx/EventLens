# Privacy model

Windows Event Logs frequently contain usernames, hostnames, IP addresses, e-mail addresses, executable paths and application-specific fields.

## In-memory workflow

1. The browser sends the selected `.evtx` files to the configured API. Settings shows the destination origin. The local processing label indicates a loopback endpoint. A reverse proxy or tunnel can forward traffic beyond that endpoint.
2. A receive-level request gate rejects oversized body streams before multipart parsing; the API then analyzes the file in a separate process that ends with the request, and returns normalized JSON.
3. EventLens does not create an application-level upload file or database record.
4. The multipart parser may transiently spool request data as part of the web framework; the upload handle is closed after every request and the app does not retain that path.
5. The browser keeps the normalized analysis in component memory for the current session; switching workspaces does not create another copy or upload it elsewhere. To hand the analysis to workers without blocking the page, the browser also keeps the API response bytes gzip-compressed in the same session memory; they are released with the analysis and never written to storage.
6. Only display preferences (timestamp mode, theme, defaults, density and preferred workspace) may be stored in the single `eventlens.preferences.v1` localStorage record; event text, EVTX-derived values and analysis results are never stored there. The Settings workspace labels this boundary directly, exposes its technical key only on request and can reset the record to defaults.
7. The browser generates exports. Bookmarks and investigation notes remain in session memory. Notes never enter an export, the browser asks before a page with unsaved notes is closed, and a log that finishes loading does not replace an investigation with new notes without asking. Selecting Bookmarks as the scope exports the bookmarked evidence. Clearing the investigation discards both notes and bookmarks.
   **Save investigation** is the exception to "nothing is kept": on request the browser makes an `.eventlens` file with the unredacted analysis, the bookmarks and the notes, and hands it to the user as a download. The server does not receive it, also not when it is opened again; the browser checks its contents and size first. Treat it like the original log.
8. The favicon, touch icons and web manifest are static files bundled with EventLens. They make no third-party request, do not enable a service worker and do not persist investigation data.

## Redaction before export

Redaction is enabled by default and operates on a cloned analysis object. It masks or replaces:

- computer/host values;
- username/account/e-mail identity fields, including domain-qualified accounts, SIDs and machine accounts;
- secrets: passwords and tokens in command lines, credentials in URLs, `net user` and `net use` passwords, encoded PowerShell commands and bearer tokens. An unusual notation can escape this;
- domain-name fields (`SubjectDomainName`, `TargetDomainName`), distinguished names, DNS query names and host names in free text: names with three or more labels, and two-label names with an internal or common public suffix (`app.exe` is left alone). A short host name gets the same token as its full name. Wi-Fi network names count as domains;
- e-mail addresses in free text;
- IPv4, IPv6 and MAC addresses in free text or address fields;
- Windows, UNC, device and file-URL paths (including spaces, parentheses and `/` separators), home folders and path-like fields such as command lines;
- source-name fields and source values propagated into free-form text;
- known structured identities propagated into summaries, incident titles and reasons, including account names learned from profile folders (`C:\Users\<name>`) and DCOM permission errors;
- the source filenames in the exported report.

Replacements are consistent pseudonyms: the same value always becomes the same numbered token (`[REDACTED_HOST_1]`, `[REDACTED_IDENTITY_3]`), so an exported report still shows which events share a host or account without revealing it. The UI previews replacement counts by type before export and lists the fields exported without masking and the fields masked only in part, so a reviewer can check them explicitly.

Redaction uses a Web Worker when available. Data moves to and from workers as transferred, gzip-compressed JSON buffers; the worker re-validates what it receives, and the export worker applies the report scope only after masking, exactly as the page does. If the worker cannot run, the same function runs in the page; if redaction fails, export stays disabled rather than falling back to raw data. The original in-memory analysis is never modified by the redaction function. The source name is replaced with `[REDACTED_SOURCE].evtx` when redaction is enabled; several files become `[REDACTED_SOURCE] 1.evtx`, `[REDACTED_SOURCE] 2.evtx` and so on. JSON and Markdown carry the same redacted normalized analysis, campaigns and parse-completeness metadata. The source SHA-256 is kept in redacted exports: it identifies the file, not a person, and lets the recipient verify which evidence was analyzed.

For a filtered export, masking runs over the full investigation before the selected events are extracted. A report contains only incident windows and campaigns whose full evidence is included. Source parser statistics describe the original log. In scoped JSON they are stored under `report_selection.source_parse`. The Inspector and the original-value comparison can display unmasked information even when export masking is enabled.

Redaction can be disabled when a raw forensic export is explicitly required, but that is an explicit user choice and the warning remains visible.

## Limits

The API admits an upload (up to the parse concurrency plus a small queue) before the multipart body is spooled to the in-memory `/tmp` tmpfs, so a burst of large uploads gets a fast `503` instead of exhausting it. The API enforces a 50 MiB limit for all files of an upload together, a bounded request body independent of `Content-Length`, a limit on stalled uploads, a separate process with its own memory and time limit per analysis, parser event/time budgets, bounded normalized strings/fields/output and bounded parse concurrency. These controls reduce accidental resource exhaustion; they are not a guarantee against every parser implementation vulnerability.

Redaction is a best-effort privacy layer, not a formal DLP engine. Application-specific free-form values may contain sensitive data that cannot be inferred safely. Review exports before sharing them outside the intended context.
