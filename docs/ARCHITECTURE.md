# Architecture

```text
Browser .evtx
    |
    v
ASGI request/body + filename gates (size, idle and total upload time) -> spooled multipart file
    |
    v
bounded parse admission -> one worker process per upload (memory and time limits)
    |
    v
file layout scan (what should be there) -> Rust-backed evtx parser, newest records first
    |
    v
normalized events (bounded strings/fields, explicit timestamp validity/source, stable IDs)
    |
    v
deterministic correlation rules -> incidents + reasons + evidence IDs
    |
    v
React workspace shell (Analysis/Timeline/Hunting/Reports/Settings) -> virtualized timeline/filter/inspector -> worker-redacted JSON/Markdown export
```

## Boundaries

- `backend/app/main.py` owns HTTP, CORS, receive-level request limits (size, idle and total time), bounded parse admission, privacy headers and response contracts. It never parses an upload itself.
- `backend/app/isolation.py` and `worker.py` run each analysis in a process of its own (see [Isolated analysis](#isolated-analysis)). `analysis.py` is what runs there: hashing, parsing, correlation and response encoding.
- `backend/app/combine.py` reads several files as one analysis. They lie one after the other in the same temporary file, behind the largest one, so storage peaks at 1.5 times the upload. The smallest file is parsed first and what it leaves of the event, text and time budgets is divided over the rest. Block numbers carry the file number, so a crash still costs one block of one file.
- `backend/app/scripts.py` decides which logged PowerShell script blocks are suspicious.
- `backend/app/layout.py` reads only the block and record headers of the file and establishes which record numbers it should hold, so records the parser drops can be counted.
- `backend/app/parser.py` owns the untrusted EVTX boundary and never emits raw XML to presentation code.
- `backend/app/normalize.py` maps parser-native JSON into `NormalizedEvent` values, with bounded fields, UTC timestamps and explicit `event`/`record`/`missing`/`invalid` timestamp metadata. It is the reference implementation; the optional native normalizer in `backend/native` must match it exactly (see [Native normalizer](#native-normalizer)).
- `backend/app/correlate.py` consumes normalized events only. It never parses raw EVTX, requires provider/channel context for provider-scoped IDs, avoids unknown grouping keys and attaches stable rule/incident/evidence identifiers. Campaigns summarize adjacent incident windows for the same rule and grouping key.
- `backend/app/models.py` defines the API contract.
- `frontend/src/investigation.ts` writes and reads saved investigations (`.eventlens`: gzip-compressed JSON with a format version). Reading is bounded and validated like an API response.
- `frontend/src/filter.ts`, `redact.ts` and `export.ts` are pure browser-side workflow functions.
- `frontend/src/main.tsx` is only the React bootstrap. `frontend/src/app/App.tsx` owns explicit workspace state (active hash workspace, selection, filters, settings and loading/error state); reusable shell/state components live in `frontend/src/components/`, and Analysis, Timeline, Hunting, Reports and Settings live in `frontend/src/workspaces/` over the same in-memory `Analysis` object. The browser UI does not implement parser or correlation rules.

## Resource and privacy model

Uploads are bounded while ASGI body messages are received. Starlette spools the multipart file to the bounded temporary filesystem; a worker process hashes and size-checks it in 1 MiB chunks and the Rust parser then streams records from that same file, so the EVTX file is never copied into memory as a whole and the FastAPI event loop remains responsive. Each parser record is checked before JSON expansion. Normalized output has a global character budget in addition to per-event limits. The multipart handle is closed after the request and no upload path is retained.

API and health responses are non-cacheable and carry defensive browser headers. The production container runs as an unprivileged user with a read-only root filesystem, dropped capabilities and a bounded temporary filesystem. The browser keeps only the current normalized analysis in memory; large timelines are virtualized and search documents are cached per event.

Docker accepts the source SHA as `EVENTLENS_REVISION` and records it in the OCI revision label. Deployments pass the checked-out commit, for example `EVENTLENS_REVISION="$(git rev-parse HEAD)" docker compose up -d --build`; hosts with a host-managed Compose project build an image from the exact commit, deploy it by tag through that project and verify the revision through `/health`. `/health` exposes the revision and product version without running Git in the container. An unlabelled local build reports `local`.

The browser stores only one validated local-preferences record in `localStorage` (`eventlens.preferences.v1`); it never stores events, analysis results or EVTX-derived values. Settings writes that record automatically, exposes an accessible save confirmation and can reset it to validated defaults. A configured default workspace is used only when no URL hash is present, so a hash/deep link always wins. Workspace navigation uses a lightweight URL hash so browser back/forward works without a routing dependency. The static browser-brand package (SVG/ICO/PNG/manifest) is bundled locally, has no service worker and does not add a cache or network dependency. The bundled JSON demo exercises the same normalized, correlation and presentation contracts while deliberately skipping only raw EVTX parsing. The real parser is qualified in CI against a public, hash-verified seven-record EVTX fixture without committing that fixture or its event data to the repository.

## Isolated analysis

An EVTX file is untrusted, and a damaged one can make the parser ask for gigabytes, which aborts the process instead of raising an error. Each upload is therefore analyzed by `python -m app.worker`, with the spooled file as its standard input:

- The worker may use `EVENTLENS_ANALYSIS_MEMORY_MB` (768) on top of what it needs to start (`RLIMIT_DATA`, Linux only), and is the first to go when the container runs out of memory. The API stays up either way.
- It reports the block it is about to read. If it dies there, the analysis is started again without that block, at most twice; the block is then reported as `chunk_skipped` and its records as missing. A file that keeps crashing the parser gets a 422 `analysis_crashed`.
- It is stopped after `EVENTLENS_ANALYSIS_TIMEOUT` seconds (35; 422 `analysis_timeout`) and as soon as the client leaves, so an abandoned upload does not hold a slot.

## Completeness

The `evtx` parser does not say how many records a damaged file should hold. Before parsing, EventLens walks the block and record headers and derives which record numbers the file should contain. Afterwards it compares: `parse.expected_records` and `parse.missing_records` count them, `parse.missing_start` and `missing_end` give the period they were written in, taken from the readable neighbours. Any missing record makes the analysis `partial`. When the layout itself is unreadable the counts are `null` rather than a guess.

Blocks are read newest first. A log that exceeds the event, time or text budget therefore keeps its most recent events. The response is in chronological order.

## Large-data path

The pipeline is deliberately stateless: one upload produces one analysis, held only in the request and then in the browser tab. Every stage is bounded instead of buffered:

| Stage | Bound |
| --- | --- |
| Request body | up to 8 files, together 50 MiB + multipart overhead, enforced per ASGI message |
| Upload time | 15 s without data or 300 s in total ends the request with a 408 |
| Admission | `EVENTLENS_PARSE_CONCURRENCY` (1–2) slots plus `EVENTLENS_PARSE_QUEUE` (0–4) waiting uploads; excess, or 20 s of waiting, gets a 503, as do uploads while four results are still being sent |
| Transfer speed | after 15 s an upload and a result must average 32 KiB/s, so a trickle cannot hold a slot or keep a result in memory |
| Upload | spooled to tmpfs, hashed in 1 MiB chunks, parsed as a stream (no in-memory file copy) |
| Parsing | 100,000 events, 20 s, 2 MiB per record, 64 Mi normalized characters (repeated texts are stored once), 768 MB for the worker process; duplicate record IDs are kept as separate evidence with a `-duplicate-<ordinal>` suffix (O(1) set lookup) because dropping them could hide evidence |
| Response | serialized per 2,000 events and gzipped incrementally (level 1); only the compressed output stays resident |
| Browser hand-off | the response bytes are kept gzip-packed (CompressionStream, ~15x smaller) and transferred to workers instead of structured-cloning the object graph on the UI thread |
| Redaction worker | parses and re-validates the transferred bytes, reports progress at most every 2,000 events, returns the masked result as transferred packed JSON |
| Export worker | rebuilds the masked (or raw) analysis from packed bytes, applies the scope from id-only selections, emits the report as ~1 MiB Blob parts |
| Rendering | Timeline, Hunting and related evidence render only the rows in view; filters narrow incrementally and per-event search documents and time indexes are computed once |

Masking happens before scope selection in both the UI and the export worker, so names learned from other records are still removed, and the worker output is tested to be byte-identical to the UI-thread output.

### Not applicable by design

- **Database, batched writes, retention:** EventLens stores no events, analyses or uploads (see `docs/PRIVACY.md`). Adding storage would create the data-retention risk the product avoids; there is nothing to retain or delete. If persistence is ever added, retention must be opt-in and must never delete existing user data automatically.
- **Cursor pagination:** redaction pseudonyms, correlation and the time axis need the whole analysis at once (a value learned from one page must be masked on every page), and the response is already capped at 100,000 events and gzipped. Paging the API would move work to more round trips without lowering peak memory.
- **Realtime updates:** there is no live event source; the only worker-to-UI stream is redaction progress, already throttled to one message per 2,000 events.

### Rust and WebAssembly

The EVTX parser is already native Rust (`evtx`, single-threaded per upload), and normalization has an optional native implementation (next section). WebAssembly for redaction or filtering is not worth it: those paths are regex- and string-heavy, V8's regex engine is JIT-compiled, and every call would add UTF-16 to UTF-8 copies into WASM memory, the very copying this design removes.

## Native normalizer

`backend/native` is a Rust/PyO3 extension (`eventlens_native`, built with maturin) that replaces the per-record Python hot path, `json.loads` of the record JSON and then `normalize_record`, while keeping `normalize.py` as the reference and the fallback.

- **Same input.** It links the exact `evtx` crate version, features and settings of the locked `evtx` Python wheel (pyevtx-rs 0.19.0: `evtx` 0.18.0, one parser thread, Windows-1252 ANSI codec) and copies the wheel's error mapping. It reads the same chunks, reports the same unreadable records, applies the 2 MiB record limit to the same JSON text and raises the same exception types at the same points, so `parse_evtx_source` keeps one loop, one set of limits and one issue list for both paths.
- **Parity or defer.** Each record is normalized in Rust only when the result provably equals `normalize_record`'s. Anything whose Python semantics are hard to mirror (floats, non-ASCII provider/channel case folding, non-canonical or missing `TimeCreated` timestamps, `int()` spellings beyond plain ASCII digits, the sha256 fallback id, inputs that make the Python code raise or loop) is handed to the Python normalizer with the very same JSON text. A deferral costs speed, never correctness; so are application, hang and stop-error reports, whose category depends on their fields. Before those reports were added to the list, real logs deferred almost nothing (0 of 116,692 records across the five measured files).
- **Parity suite.** `tests/test_native_parity.py` compares both paths value for value, type for type and in field order: the existing test records, hard cases that must defer, 6,000 generated adversarial records, and whole EVTX files record by record (ids, timestamps, JSON text, errors) and end to end (events, issues, status, counts), including truncated and corrupted variants of the CI fixture. `EVENTLENS_PARITY_EVTX_DIR` adds a local corpus; the evtx crate's sample files (several deliberately corrupt) passed with version 0.18.0.
- **Fallback.** Without the extension, or with `EVENTLENS_NATIVE_NORMALIZER=0`, the Python path runs unchanged; tests that inject a fake `PyEvtxParser` always take it. CI runs the backend suite on both paths.
- **Build.** The Docker `native` stage builds the wheel from the locked `Cargo.lock` with pinned Alpine `rust`/`cargo`/`patchelf`; maturin bundles `libgcc_s` into the wheel, and only the wheel reaches the runtime image. The extension uses mimalloc (with `local_dynamic_tls`, so musl can `dlopen` it) because musl's allocator is slow for the many small allocations of JSON parsing. Chunks are parsed and normalized with the GIL released.
- **Upgrades.** Bumping the `evtx` Python wheel means bumping `backend/native/Cargo.toml`'s pins to the crate versions in that wheel's `Cargo.lock`; the record-by-record mirror test fails on any drift. Changing `normalize.py` means changing `src/normalize.rs` in the same change, or making it defer the affected input.

Privacy and redaction are unaffected: the extension produces the same `NormalizedEvent` values, never logs record content and keeps nothing beyond the current parse.

### Synthetic batch qualification

The in-memory EVTX tests cover two wrapped chunks, tied timestamps, a repeated `EventRecordID` in the payload and a malformed BinXml token inside a valid chunk. The Python reference returns `8, 9-duplicate-2, 9, 10` in chronological order. Damage removes only `8` and yields a partial result with one missing record. The native suite also checks the event limit, rejection of a malformed header, field order and all parse metadata except elapsed time.

For a dedicated measurement slot, use the same revision, locked dependencies and release wheel for both paths. From `backend/`, run `python native/bench.py --batches`. This mode takes no files. It generates 40, 2,000 and 20,000 records in memory with 80% Security, 10% service failures and 10% application errors that defer to Python. It times a single parse at a time with the normal upload and parser limits. Fixture generation, collection and output checks are outside the timed interval. The results describe parser latency only.

After two warmup pairs per size, 40 measured pairs alternate which path runs first. Record the SHA, host, Python and wheel versions, sample count, median CPU and wall time, nearest-rank wall p95 and throughput. Stop on a missing extension, incomplete parse or any output difference. Repeat with `BENCH_ROUNDS=100` on a quiet host before acting on a marginal p95 change. Keep Python for work without a repeatable material gain. Use `EVENTLENS_NATIVE_NORMALIZER=0` for fallback if parity fails or the tail regresses.

CI runs the native comparison with the release wheel on every change. Batch timings have not been measured yet; the CPU results below predate this mode and provide historical context only.

### Measurements

`backend/native/bench.py` runs both paths in five interleaved rounds and reports median CPU seconds and the median per-round speedup (the measuring host was a heavily shared Docker VM, so absolute times are inflated and wall times swung by up to 6x; the interleaved ratios were stable). Python 3.12 on Alpine, as in the production image, December 2026:

| Input | Python normalizer | Native normalizer | Speedup |
| --- | --- | --- | --- |
| 100,000 synthetic Security records, normalization only | 28.6 s | 15.0 s | 1.9x |
| `security_big_sample.evtx` (30 MiB, 38,679 events), `parse_evtx_source` | 6.5 s | 4.2 s | 2.2x |
| `2-system-Security-dirty.evtx` (12 MiB, 14,621 events) | 3.2 s | 1.7 s | 2.2x |
| Windows System log (20 MiB, 37,005 events) | 7.9 s | 4.0 s | 2.2x |
| Windows Application log (20 MiB, 25,029 events) | 4.6 s | 2.3 s | 2.2x |

Throughput roughly doubles, from about 4,500–5,900 to 8,800–11,100 events per CPU second on that host, so the time budget (8 s when this was measured, 20 s now) covers about twice as many records before a parse ends `partial`. Pausing Python's cyclic GC during the timing gave the same 2.2–2.6x. Correlation is unchanged and stays around 0.5–1 s for these files.

The speedup is bounded by work both paths share. Inside Rust a record costs about 36 µs (17 µs `serde_json` parsing, 19 µs normalization; `cargo run --release --no-default-features --example profile -- texts.json`). What remains is `evtx` rendering each record to JSON (the 2 MiB record limit is defined on that text, so it cannot be skipped without changing behaviour) and creating the Python `NormalizedEvent`, its `fields` dict and its `datetime`, which the API needs either way.
