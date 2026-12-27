# EventLens

**Reconstruct incidents from Windows event logs in a local browser workspace.**

Open one or more exported Windows Event Logs (`.evtx`), review related events on a timeline and inspect the evidence behind each incident window. EventLens processes the log in memory, explains why events were grouped and exports redacted reports from the browser. The browser sends the file to the configured EventLens API. With the default local installation, processing stays on your computer. When using a server, check the destination in Settings before uploading. EventLens requires no database, account or telemetry.

![EventLens Analysis workspace with the bundled demo incident windows](docs/assets/eventlens-demo-overview.png)

- [Features](#features)
- [Quick start](#quick-start)
- [Using EventLens](#using-eventlens)
- [Development](#development)
- [Project layout](#project-layout)
- [Privacy and security](#privacy-and-security)
- [Limitations](#limitations)
- [Documentation](#documentation)

## Features

- **Several logs, one timeline** — open up to eight files together; duplicate records are shown once and every record names its file.
- **Bounded EVTX ingestion** — a 50 MiB upload cap for all files together, a 100,000-event cap, a parse-time budget and explicit `complete` / `partial` / `failed` outcomes. Each upload is parsed in a process of its own, so a damaged file cannot take the service down.
- **Honest completeness** — EventLens counts the records a file should hold and reports how many are missing and from which period.
- **Deterministic correlation** — stable rule IDs group related events into incident windows and campaigns, each with a human-readable reason and the evidence event IDs behind it. See [docs/CORRELATION.md](docs/CORRELATION.md).
- **Burst compression** — thousands of identical warnings collapse into one compressed incident.
- **Five workspaces** — Analysis, Timeline, Hunting, Reports and Settings share one in-memory investigation.
- **Redacted export** — preview pseudonymized hosts, identities, e-mail addresses, IPs and paths before exporting JSON or Markdown with the source file's SHA-256.
- **Hardened container** — digest-pinned base images, non-root user, read-only root filesystem, dropped capabilities.

![Reports workspace with redaction preview](docs/assets/eventlens-redaction-export.png)

## Quick start

### Docker (recommended)

```bash
docker compose up --build
```

Open <http://localhost:1252>. The health endpoint is <http://localhost:1252/health>; its `revision` field reports the injected build SHA (`local` for an unlabelled build). Set `EVENTLENS_REVISION` at build time for a reproducible deployment identity.

To deploy or update a server, check out a release tag and run Compose detached. Compose builds the image itself; no external delivery controller, webhook or registry is involved:

```bash
git fetch --tags
git checkout v1.3.0   # or a later release from CHANGELOG.md
EVENTLENS_REVISION="$(git rev-parse HEAD)" docker compose up -d --build
curl --fail http://127.0.0.1:1252/health
```

Compose binds port 1252 to loopback only. Put an authenticated HTTPS reverse proxy and network isolation in front of it before exposing it to other users — EventLens has no built-in authentication.

### Without Docker

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/) and Node.js 22+.

```bash
# API on http://127.0.0.1:8000
cd backend
python -m pip install uv==0.10.0
python -m uv sync --locked --extra dev
python -m uv run --locked --extra dev uvicorn app.main:app --reload --port 8000

# UI (in a second terminal)
cd frontend
npm ci
npm run dev
```

The development UI talks to `http://127.0.0.1:8000`; set `VITE_API_BASE_URL` when the API runs elsewhere. In the production image the UI and API are served from the same origin. The interactive API docs (`/docs`, `/redoc`, `/openapi.json`) are off by default because EventLens has no authentication; start the API with `EVENTLENS_API_DOCS=1` to enable them during development.

The API reads these optional settings from its environment. `docker-compose.yml` passes them on from your shell or an `.env` file next to it:

| Variable | Default | Meaning |
| --- | --- | --- |
| `EVENTLENS_PARSE_CONCURRENCY` | 1 | Analyses at the same time (1–2). Each may use the memory below. |
| `EVENTLENS_PARSE_QUEUE` | 1 | Uploads that may wait for a slot (0–4). |
| `EVENTLENS_ANALYSIS_TIMEOUT` | 35 | Seconds before an analysis is stopped. |
| `EVENTLENS_ANALYSIS_MEMORY_MB` | 768 | Memory for one analysis, on Linux. Keep it below the container limit. |
| `EVENTLENS_NATIVE_NORMALIZER` | 1 | `0` forces the Python normalizer. |
| `EVENTLENS_CORS_ORIGINS` | local dev servers | Browser origins allowed to call the API, comma-separated. |

A `Makefile` provides `make api`, `make web`, `make test`, `make e2e` and `make build` shortcuts.

## Using EventLens

1. **Load the demo** from Analysis to explore with synthetic events, or drop an authorized `.evtx` file onto the start screen.
2. **Check the parse status** — partial results surface skipped records and parser issues instead of pretending completeness.
3. **Choose an incident or campaign** to inspect linked evidence. Open a campaign for all its windows, or expand it to inspect a single window. Drag across the activity chart or use **Select range** to review a time interval in Timeline.
4. **Narrow the search** by time, audit outcome, host, provider or event ID. Hunting accepts multiple IDs separated by commas or spaces. Its field search matches the field name and value within the same field.
5. **Bookmark records** from the Inspector. Open **Quick actions** with Ctrl+K or ⌘K to compare two bookmarks or jump to audit failures.
6. **Open Reports** to choose an export scope, compare masked records with originals and preview JSON or Markdown. The preview displays up to 64 KiB. Downloads include the complete selected output. Notes stay in the browser and are never part of a report. **Save investigation** keeps the analysis, bookmarks and notes in an unredacted `.eventlens` file that you can open again later.
7. **Clear investigation** in Settings to discard the current analysis, notes and bookmarks. Reloading the page also clears them, so save the investigation first if you want to continue later.

An empty filtered timeline does not prove that nothing happened: check the selected interval, filters and parse status.

## Development

Run the full validation suite from a clean checkout:

```bash
cd backend
python -m uv sync --locked --extra dev
python -m uv run --locked --extra dev pytest -q -W error::DeprecationWarning
python -m uv run --locked --extra dev ruff check .
python -m uv run --locked --extra dev pip-audit --strict

cd ../frontend
npm ci
npm test
npm run lint
npm run build
npx playwright install chromium
npm run test:e2e
npm audit --audit-level=moderate
```

`npm run test:e2e` builds the UI and tests it as the backend serves it in production. The README images are only refreshed with `EVENTLENS_UPDATE_ASSETS=1`.

The Docker image also builds an optional native normalizer (`backend/native`, Rust/PyO3, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#native-normalizer)). Without it the API uses the Python normalizer with identical results, so a plain `uv sync` is enough for development. To test the native path locally, install a Rust toolchain and run:

```bash
cd backend/native
python -m uv tool run --from maturin==1.9.6 maturin build --release --locked --out dist
python -m uv pip install --python ../.venv --no-deps dist/eventlens_native-*.whl
```

`EVENTLENS_NATIVE_NORMALIZER=0` forces the Python normalizer. `tests/test_native_parity.py` compares both paths record by record; point `EVENTLENS_PARITY_EVTX_DIR` at a folder of `.evtx` files to include them, and use `python native/bench.py [file.evtx ...]` to measure both paths.

The real-EVTX tests are skipped unless `EVENTLENS_EVTX_FIXTURE` points to the pinned public fixture; see [backend/tests/fixtures/README.md](backend/tests/fixtures/README.md). CI in the development repository runs all of the above, on every change and once a week; the GitHub mirror contains the released source without that workflow. CI also builds the image and checks it with [scripts/check-image.sh](scripts/check-image.sh): a smoke test, a Trivy scan and a CycloneDX SBOM.

## Project layout

```text
backend/     FastAPI service: EVTX parsing, normalization, correlation (Python, uv)
backend/native/  Optional Rust/PyO3 normalizer with a Python fallback
frontend/    React + Vite browser workspace, unit tests and Playwright journeys
samples/     Synthetic demo dataset
scripts/     Image check, run by CI and before a deployment
docs/        Architecture, correlation rules, privacy notes and screenshots
Dockerfile   Multi-stage production image
docker-compose.yml
```

Parsing, normalization, correlation and presentation are kept separate: correlation rules only consume normalized events. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Privacy and security

Event logs can contain usernames, hostnames, IP addresses, e-mail addresses, executable paths and application data. EventLens:

- processes uploads only for the current request, in a separate process, and never writes them to an application database or file;
- does not log event contents;
- never renders raw XML as markup and escapes untrusted values through React;
- bounds input size, parser records, fields, strings, normalized output, parse time and concurrent parses;
- stores only non-sensitive UI preferences in browser `localStorage`.

Redaction is a best-effort privacy aid, not a DLP engine — always review an export before sharing it. See [SECURITY.md](SECURITY.md) and [docs/PRIVACY.md](docs/PRIVACY.md).

## Limitations

- Correlation describes temporal and semantic relationships supported by evidence; it does not prove causality.
- Rules are intentionally small and Windows-focused. Custom rules, alerting and retention are out of scope — EventLens is not a SIEM.
- Parser limits and damaged files can produce partial results; missing records are counted and reported, not recovered.
- A real Windows EVTX file is needed for parser analysis; the bundled demo bypasses only the raw parser step.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Correlation rules](docs/CORRELATION.md)
- [Privacy](docs/PRIVACY.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)

## License

EventLens is released under the [MIT License](LICENSE). Third-party dependencies keep their own licenses.
