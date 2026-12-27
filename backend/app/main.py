import asyncio
import json
import logging
import os
import re
import shutil
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, BinaryIO

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.formparsers import MultiPartException
from starlette.requests import ClientDisconnect

from .combine import MAX_FILES, UploadedFile, combined_name
from .correlate import correlate_with_campaigns
from .demo import load_demo
from .isolation import AnalysisCancelled, AnalysisOutcome, bounded_env_int, run_analysis
from .layout import MAX_UPLOAD_BYTES
from .models import AnalysisResponse
from .version import VERSION, read_revision

logger = logging.getLogger(__name__)

def api_docs_enabled() -> bool:
    """Interactive API docs are opt-in: EventLens has no authentication, so a deployment does not advertise its API."""
    return os.environ.get("EVENTLENS_API_DOCS", "").strip().lower() in {"1", "true"}


_docs = api_docs_enabled()
app = FastAPI(
    title="EventLens API",
    version=VERSION,
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
)
cors_origins = [
    origin.strip()
    for origin in os.environ.get(
        "EVENTLENS_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://127.0.0.1:4173",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

MAX_MULTIPART_OVERHEAD_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; "
    "font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Frame-Options": "DENY",
}


PARSE_CONCURRENCY = bounded_env_int("EVENTLENS_PARSE_CONCURRENCY", 1, 1, 2)
PARSE_QUEUE_LIMIT = bounded_env_int("EVENTLENS_PARSE_QUEUE", 1, 0, 4)
# A waiting upload gets its turn after the current analysis instead of a refusal.
PARSE_QUEUE_TIMEOUT_SECONDS = 20.0
# An upload holds a slot while it is received, so a stalled one has to give it back.
UPLOAD_IDLE_SECONDS = 15.0
UPLOAD_TOTAL_SECONDS = 300.0
UPLOAD_BYTES_PER_SECOND = 32 * 1024
# An answer stays in memory until it is read, so a client that hardly reads is disconnected.
SEND_GRACE_SECONDS = 15.0
SEND_BYTES_PER_SECOND = 32 * 1024
SEND_PIECE_BYTES = 256 * 1024
MAX_ANSWERS_BEING_SENT = 4
_answers_being_sent = 0
_parse_slots = asyncio.Semaphore(PARSE_CONCURRENCY)
_parse_admission_lock = asyncio.Lock()
_parse_inflight = 0


TOO_LARGE = (413, "request_body_too_large", "Upload request exceeds the bounded request limit.")
TOO_SLOW = (408, "upload_timeout", "The upload stalled or took too long.")
CLIENT_LEFT = (400, "client_disconnected", "The client left before the analysis was finished.")


class RequestBodyLimitMiddleware:
    """Bound the size and the duration of an upload before the multipart parser expands it."""

    def __init__(
        self,
        app: Any,
        max_bytes: int,
        idle_seconds: float = UPLOAD_IDLE_SECONDS,
        total_seconds: float = UPLOAD_TOTAL_SECONDS,
        bytes_per_second: float = UPLOAD_BYTES_PER_SECOND,
    ) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.idle_seconds = idle_seconds
        self.total_seconds = total_seconds
        self.bytes_per_second = bytes_per_second

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("path") != "/api/analyze" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except (TypeError, ValueError):
                declared = 0
            if declared > self.max_bytes:
                await self._reject(send, *TOO_LARGE)
                return

        consumed = 0
        body_complete = False
        rejection: tuple[int, str, str] | None = None
        response_started = False
        started = time.monotonic()

        async def limited_receive() -> dict[str, Any]:
            nonlocal consumed, body_complete, rejection
            if rejection is not None:
                return {"type": "http.disconnect"}
            if body_complete:  # only waiting for the client to leave
                return await receive()
            try:
                # Next to a pause, a trickle must not keep the slot either.
                allowed = min(self.total_seconds, self.idle_seconds + consumed / self.bytes_per_second)
                remaining = max(0.0, started + allowed - time.monotonic())
                message = await asyncio.wait_for(receive(), timeout=min(self.idle_seconds, remaining))
            except TimeoutError:
                rejection = TOO_SLOW
                return {"type": "http.disconnect"}
            if message.get("type") == "http.request":
                consumed += len(message.get("body", b""))
                body_complete = not message.get("more_body", False)
                if consumed > self.max_bytes:
                    rejection = TOO_LARGE
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if rejection is not None:
                return  # answered below
            response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except ClientDisconnect:
            # Nobody reads this answer, but the outer middleware needs one.
            rejection = rejection or CLIENT_LEFT
        if rejection is not None and not response_started:
            await self._reject(send, *rejection)

    async def _reject(self, send: Any, status: int, code: str, message: str) -> None:
        body = json.dumps({"detail": {"code": code, "message": message}}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"),
            (b"pragma", b"no-cache"),
        ]
        headers.extend((name.lower().encode("ascii"), value.encode("ascii")) for name, value in SECURITY_HEADERS.items())
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})


app.add_middleware(RequestBodyLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)


class SecurityHeadersMiddleware:
    """Works on the messages themselves, so a slow client is noticed where the answer is sent."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.update(SECURITY_HEADERS)
                if scope["path"].startswith("/api/") or scope["path"] == "/health":
                    headers.update({"Cache-Control": "no-store", "Pragma": "no-cache"})
            await send(message)

        await self.app(scope, receive, send_with_headers)


app.add_middleware(SecurityHeadersMiddleware)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "evtx_ingestion": True,
        "version": VERSION,
        "revision": read_revision(),
    }


@app.get("/api/demo", response_model=AnalysisResponse)
def demo():
    events = load_demo()
    incidents, campaigns = correlate_with_campaigns(events)
    return AnalysisResponse(source="bundled-demo", events=events, incidents=incidents, campaigns=campaigns)


def _capacity_error(message: str) -> HTTPException:
    return HTTPException(
        503,
        detail={"code": "parse_capacity_exceeded", "message": message},
        headers={"Retry-After": "1"},
    )


@asynccontextmanager
async def _admission() -> AsyncIterator[None]:
    """Reserve an analysis slot before the multipart body is spooled.

    Starlette spools uploads to TMPDIR while parsing the form.  Admitting first
    bounds the number of concurrently spooled uploads to concurrency + queue,
    so a burst of large uploads gets a fast 503 instead of exhausting tmpfs.
    """
    global _parse_inflight
    async with _parse_admission_lock:
        if _answers_being_sent >= MAX_ANSWERS_BEING_SENT:
            raise _capacity_error("EventLens is still sending earlier results; retry shortly.")
        if _parse_inflight >= PARSE_CONCURRENCY + PARSE_QUEUE_LIMIT:
            raise _capacity_error("EventLens is already analyzing its maximum concurrent uploads; retry shortly.")
        _parse_inflight += 1
    try:
        yield
    finally:
        async with _parse_admission_lock:
            _parse_inflight -= 1


@asynccontextmanager
async def _parse_slot() -> AsyncIterator[None]:
    try:
        await asyncio.wait_for(_parse_slots.acquire(), timeout=PARSE_QUEUE_TIMEOUT_SECONDS)
    except TimeoutError as exc:
        raise _capacity_error("EventLens is busy analyzing another upload; retry shortly.") from exc
    try:
        yield
    finally:
        _parse_slots.release()


class AnswerTooSlow(RuntimeError):
    pass


class AnalysisAnswer(Response):
    """Send a result in pieces, at a minimum speed."""

    media_type = "application/json"

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        global _answers_being_sent
        _answers_being_sent += 1
        started = time.monotonic()
        try:
            await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
            for start in range(0, max(1, len(self.body)), SEND_PIECE_BYTES):
                piece = self.body[start : start + SEND_PIECE_BYTES]
                more = start + SEND_PIECE_BYTES < len(self.body)
                allowed = SEND_GRACE_SECONDS + start / SEND_BYTES_PER_SECOND
                await asyncio.wait_for(
                    send({"type": "http.response.body", "body": piece, "more_body": more}),
                    timeout=max(0.0, started + allowed - time.monotonic()),
                )
        except TimeoutError as exc:
            raise AnswerTooSlow("The client read the result too slowly and was disconnected.") from exc
        finally:
            _answers_being_sent -= 1


ANALYZE_OPENAPI = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {
                        "file": {
                            "type": "array",
                            "maxItems": MAX_FILES,
                            "items": {"type": "string", "format": "binary"},
                        }
                    },
                }
            }
        },
    }
}


async def _client_leaves(request: Request) -> None:
    # Not request.is_disconnected(): behind an HTTP middleware that never notices anything.
    while (await request.receive())["type"] != "http.disconnect":
        pass


async def _analyze(
    request: Request, upload: BinaryIO, source: str, compress: bool, files: list[UploadedFile]
) -> AnalysisOutcome:
    """Wait for the analysis process, and stop it when the client leaves."""
    cancelled = threading.Event()
    analysis = asyncio.ensure_future(
        asyncio.to_thread(run_analysis, upload, source, compress, files=files, cancelled=cancelled)
    )
    leaving = asyncio.ensure_future(_client_leaves(request))
    try:
        await asyncio.wait({analysis, leaving}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        # The upload may only be closed once the process no longer reads it.
        cancelled.set()
        leaving.cancel()
        await asyncio.wait({analysis, leaving})
    return analysis.result()


def _join_uploads(uploads: list[BinaryIO], names: list[str]) -> tuple[BinaryIO, list[UploadedFile]]:
    """Put all files behind the largest one, so temporary storage never holds more than 1.5 times the upload."""
    sizes = [upload.seek(0, os.SEEK_END) or upload.tell() for upload in uploads]
    largest = sizes.index(max(sizes))
    target = uploads[largest]
    offsets = {largest: 0}
    for index, upload in enumerate(uploads):
        if index == largest:
            continue
        offsets[index] = target.seek(0, os.SEEK_END) or target.tell()
        upload.seek(0)
        shutil.copyfileobj(upload, target, 1024 * 1024)
        upload.close()
    return target, [UploadedFile(name, offsets[index], sizes[index]) for index, name in enumerate(names)]


def _storage_error(exc: OSError) -> HTTPException:
    logger.error("Upload could not be stored exception_type=%s errno=%s", type(exc).__name__, exc.errno)
    return HTTPException(
        507,
        detail={
            "code": "upload_storage_failed",
            "message": "EventLens has no temporary storage left for this upload; retry later.",
        },
    )


@app.post("/api/analyze", response_model=AnalysisResponse, openapi_extra=ANALYZE_OPENAPI)
async def analyze(request: Request):
    compress = "gzip" in request.headers.get("accept-encoding", "").lower()
    async with _admission():
        try:
            form = await request.form(max_files=MAX_FILES, max_fields=4)
        except MultiPartException as exc:
            raise HTTPException(400, f"Upload up to {MAX_FILES} .evtx files as multipart form data") from exc
        except OSError as exc:
            raise _storage_error(exc) from exc
        try:
            uploads = form.getlist("file")
            if not uploads or not all(isinstance(upload, StarletteUploadFile) for upload in uploads):
                raise HTTPException(422, "Upload .evtx files in the 'file' form field")
            names = [_safe_source_name(upload.filename) for upload in uploads]
            async with _parse_slot():
                stream, files = await asyncio.to_thread(_join_uploads, [upload.file for upload in uploads], names)
                outcome = await _analyze(request, stream, combined_name(names), compress, files)
        except AnalysisCancelled as exc:
            raise ClientDisconnect from exc
        except OSError as exc:
            raise _storage_error(exc) from exc
        finally:
            await form.close()
    if outcome.status != 200:
        raise HTTPException(outcome.status, detail=outcome.detail)
    headers = {"Vary": "Accept-Encoding"}
    if compress:
        headers["Content-Encoding"] = "gzip"
    return AnalysisAnswer(content=outcome.payload, headers=headers)


def _safe_source_name(filename: str | None) -> str:
    """Return a short display/export name without path or control characters."""
    candidate = re.split(r"[\\/]", filename or "")[-1]
    candidate = "".join(char for char in candidate if char.isprintable()).strip()
    candidate = re.sub(r"[^A-Za-z0-9._ -]", "_", candidate) or "upload.evtx"
    stem, separator, extension = candidate.rpartition(".")
    if not separator or extension.lower() != "evtx":
        raise HTTPException(400, "Upload an .evtx file")
    return stem[:128 - len(".evtx")] + separator + extension


frontend_dir = os.environ.get("EVENTLENS_FRONTEND_DIR")
if frontend_dir:
    path = Path(frontend_dir)
    if path.is_dir():
        app.mount("/", StaticFiles(directory=str(path), html=True), name="frontend")
