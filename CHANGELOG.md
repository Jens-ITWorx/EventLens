# Changelog

All notable changes to EventLens. Versions follow the single-source `VERSION` file.

## 1.3.0 — reliable core and time-spine interface

- One error that Windows reports a hundred times is one incident, and a message that keeps coming back is one campaign over the whole log.
- Severities say what needs attention first. A sign-in after repeated failures is critical; a crashed program, an unexplained error and a DCOM 10016 message no longer rank above it.
- Sign-in attacks that were missed are found: failures on a domain controller (4771, 4768, 4776), a spray after an unrelated failure, an attacker who also signs in with an account of their own, and accounts written as `DOMAIN\name` or `name@domain`. A family at one PC, services and null sessions no longer raise an alarm.
- New rules: services in the Security log (4697), a changed audit policy (4719), Defender exclusions and new administrators. PowerShell 7 is checked too, and line breaks or backticks no longer hide a technique.
- Redaction masks more: distinguished names, SIDs without a separator, addresses at the end of a sentence, encoded commands, `net use` and more account notations.
- Notes are protected: the browser asks before unsaved notes are lost, a log that finishes loading no longer replaces them silently, and the notes panel is available next to the evidence.
- The EVTX parser is updated to 0.19, which reads records that earlier versions lost without an error. The newest records behind an older block header are read, and a limit now always costs the oldest records.
- A very slow upload or download no longer keeps the service busy for others.
- `docker-compose.yml` passes on the documented `EVENTLENS_*` settings. CI also audits the Rust dependencies, runs weekly and keeps the SBOM.
- Open up to eight logs at once: they share one timeline, incidents span the files, duplicate records are shown once and every record names its file. The 50 MiB limit applies to all files together.
- Save an investigation as an `.eventlens` file and continue later: analysis, bookmarks, notes and selection. The file is made and opened in the browser; the server keeps nothing.
- New rules: a successful sign-in after repeated failures, new scheduled tasks, Defender detections and disabled protection, and suspicious PowerShell scripts.
- A dark theme. It follows the device unless Light or Dark is chosen in Settings.
- On a phone, summaries in Timeline and Hunting use a second line; references to other incidents and chart tooltips are no longer cut off.
- A damaged file can no longer take the service down. Each upload is analyzed in a process of its own with a memory and time limit; if the parser crashes on a block, the rest of the file is still analyzed and the block is reported.
- Records the parser cannot read are no longer dropped silently. The analysis states how many records are missing and from which period, in the notice, in Reports and in exports, and is then `partial`.
- Logs that exceed a limit keep their newest events instead of their oldest, and events are always in chronological order. The budgets are larger (20 s, 64 Mi characters), so a full 50 MiB log fits.
- Windows Error Reporting records are classified by what they report. Updates and telemetry are no longer critical crashes; program hangs, stop errors and live kernel reports have their own rules, and crash titles name the program.
- An event with many repeated field names can no longer hang the analysis.
- A stalled upload ends after 15 seconds and an abandoned one frees its slot at once. Every refusal has its own message.
- Redaction also masks secrets in command lines and URLs, MAC addresses, more path notations, two-label host names and accounts behind other notations. Reports lists fields that are masked only in part.
- An expired sign-in at the reverse proxy is recognised and offers a reload instead of reporting an unavailable service.
- The arrow keys, Home and End move through the evidence list in Timeline and Hunting, as the shortcut list already promised.
- `scripts/check-image.sh` checks a built image before deployment (runtime smoke, vulnerability scan, SBOM). CI runs the same script.
- Text that was cut off is now readable: incident titles wrap, so the program that crashed is visible; the Settings header, the evidence tabs and the search hint fit on every screen size, and the redaction counts fill their grid.
- Markdown reports no longer contain empty lines in the middle of the opening list when a fact, such as the source hash, is absent.
- Browser tests run against the production build served by the backend and no longer overwrite the README images (`EVENTLENS_UPDATE_ASSETS=1` does).
- Large logs use fewer resources end to end. The API parses straight from the spooled upload instead of copying the whole EVTX file into memory, hashes it in 1 MiB chunks, and serializes and gzips the response per 2,000 events (peak serialization memory for 100,000 events: ~144 MB → ~33 MB, byte-identical JSON).
- Workers receive and return gzip-packed JSON as transferred buffers instead of structured-cloned object graphs, which removed close to a second of UI-thread blocking per hand-off at 100,000 events. Exports select their scope inside the worker from id-only selections and build the download from bounded chunks, so no single string holds the whole report. Redaction and masked output are unchanged.
- An optional native normalizer (Rust/PyO3, `backend/native`) built into the Docker image roughly doubles EVTX parse throughput (2.2x on four real logs of 12–30 MiB), so the parse-time budget covers about twice as many records. It reads the same records as the `evtx` wheel and hands every record it cannot prove identical to the Python normalizer, which remains the reference and the fallback (`EVENTLENS_NATIVE_NORMALIZER=0`). A parity suite checks both paths record by record; results, redaction and the API are unchanged.

- Open all campaign evidence, zoom into time ranges and search by field, event ID and provider. Incident selection follows the inspected evidence.
- Compare bookmarks and keep private session notes. Review and export scoped reports with complete source statistics.
- Virtualize related evidence, resize panels and use compact mobile navigation and filters. Processing notices identify the analysis server.
- Redaction preview counts distinct masked values ("1 host · 19 replacements") and shows fields exported without masking as a visible warning. Interactive API docs are off unless `EVENTLENS_API_DOCS=1`.

- Progressive disclosure: workspace descriptions, rule IDs, providers, hosts, informational level pills and secondary record facts moved to hover, focus or a "Record details" drawer; duplicate counts removed.
- Honest empty, error and loading states: failures and progress appear beside the empty-state actions, empty lists name their real cause (noise filter, empty log, no matches) with the one action that changes it, a compact partial-analysis notice, and a lower spine on short viewports.
- Analysis is organised around one time axis: event volume, incident windows as brackets and campaigns as linked bands share the same scale, with a hover crosshair that reads out counts per interval.
- A compact ledger replaces the metric cards; a severity lens filters the spine, campaigns and the sortable incident register with counts that add up to the ledger total.
- Timeline shows a compact spine of the visible evidence against the full log, with the selected record marked.
- One header holds the workspaces, source, status and actions. Loading and error notices take over a fixed status strip without moving the workspace.
- Ambient motion follows the analysis state and has a real on/off switch (`M`, persisted, off by default with reduced motion); a presentation mode raises contrast and type size.
- Keyboard shortcuts: `1`–`5` switch workspace, `/` searches, `?` lists shortcuts, `Esc` closes overlays and notices.
- Archivo and Geist Mono are bundled locally; the interface makes no external font requests.
- Scale: at 100,000 events Hunting renders only the rows in view, a longer search only re-searches the previous results, the register sorts without blocking, and the redaction preview is prepared in the background (with progress) so Reports opens at once.
- The time axis is one tab stop (arrow keys, Home and End move along time), summarises more than 150 windows per interval, shows dates in its readouts and keeps a compact scale for large counts.
- Ledger cells open what they count; focus follows a jump into Timeline and "Show more"; the shortcuts dialog keeps focus; the date band follows scrolling; the selected record stays in view; Analysis resets its lens and sort for a new log.
- Numbers and dates use one format throughout (`100,000`, `2026-09-09 08:31:02`); Hunting shows the date once results span several days.
- Motion, all behind the Motion switch: a build-up when an analysis appears (counting figures, growing bars, a scan line), a scanning loading state, a fluid lens and sort, a zoom from the time axis into Timeline (view transitions), an inspector cross-fade, copy confirmation, a drawn drop zone and a single signal pulse on errors.

## 1.2.1

- Each loaded investigation applies the saved redaction preference instead of inheriting the previous investigation's export choice.
- A rejected upload keeps the current investigation; the notice names the retained source and can be dismissed.
- Workspace navigation returns to the top of the page; Analysis metric cards adapt to the available width.
- On mobile, activating evidence brings the inspector into view; inspector tabs support arrow-key navigation.
- Copy falls back to a selectable text field when the Clipboard API is unavailable (for example on plain HTTP).
- Opening related evidence outside the visible results reveals and selects the linked record.

## 1.2.0 — investigation workspace

- Analysis charts event volume across the log, separates attention events (including failed audits) and accounts for events with unknown times.
- The start screen supports drag and drop of a local EVTX file or loading the bundled investigation.
- Opening a Hunting result in Timeline preserves the selected evidence; ranges spanning midnight show both dates.
- Redacted downloads use generic filenames; Markdown reports include campaign and incident references, source channels and compression counts.
- The browser checks the 50 MiB limit before upload; long EVTX names keep their extension after sanitization.

## 1.1.0

- Fixed a browser freeze: redaction now runs lazily in a Web Worker in a single pass (2,000 events in ~0.2 s instead of ~73 s on the UI thread).
- Fixed an HTTP 500 for unmatched events with long summaries; fallback incidents keep `critical`/`error` severity.
- Parsing, correlation, serialization and compression run off the event loop; uploads are admitted before multipart spooling.
- Added burst compression for unmatched warning/error evidence, campaigns over adjacent windows, and rules for log clearing, service installation, account lockout, account/group changes and password spraying.
- Added source SHA-256 and size to analyses, reports and exports.
- Redaction uses consistent pseudonyms, covers domains and DNS names, lists unmasked fields and blocks export when it fails.
- gzip analysis responses (~20× smaller), paged Hunting/incident lists and O(1) evidence lookups.

## 1.0.x

- **1.0.6** — exact source revision in `/health` and the image; ESLint gate; safer cancelled-upload and parser-error handling.
- **1.0.5** — rebuilt Settings workspace with accessible native controls; parser completeness promoted to the Analysis summary.
- **1.0.4** — EventLens icon set and web manifest; frontend split into app shell, components and workspaces.
- **1.0.3** — functional Analysis, Timeline, Hunting, Reports and Settings workspaces over one in-memory analysis.
- **1.0.2** — local SVG favicon.
- **1.0.1** — hardening: partial-parse visibility, redaction coverage (IPv6, UNC paths, SIDs, machine accounts), bounded request reception and parse concurrency, safe Markdown export, timeline virtualization, dependency audit, image scan and SBOM.
