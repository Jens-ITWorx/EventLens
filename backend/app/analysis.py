"""One upload in, one serialized analysis out.  Runs inside the worker process."""

import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from typing import Any, BinaryIO

from pydantic import TypeAdapter

from .combine import UploadedFile, UploadTooLarge, measure, parse_files
from .correlate import correlate_with_campaigns
from .models import (
    AnalysisResponse,
    NormalizedEvent,
    ParseIssue,
    ParseStats,
    ParseStatus,
)
from .parser import EvtxParseError, ParseResult, parse_evtx_source

MAX_REPORTED_ISSUES = 200
GZIP_LEVEL = 1
SERIALIZE_BATCH_EVENTS = 2_000


class AnalysisError(Exception):
    """An outcome the client should see: an HTTP status and its ``detail``."""

    def __init__(self, status: int, detail: Any) -> None:
        super().__init__(status)
        self.status = status
        self.detail = detail


def _stats(parsed: ParseResult, status: ParseStatus | None = None) -> ParseStats:
    counts = Counter(issue.code for issue in parsed.issues)
    return ParseStats(
        status=status or parsed.status,
        parsed_events=len(parsed.events) if status != "failed" else 0,
        records_seen=parsed.records_seen,
        skipped_records=parsed.skipped_records,
        expected_records=parsed.expected_records,
        missing_records=parsed.missing_records,
        missing_start=parsed.missing_start,
        missing_end=parsed.missing_end,
        issue_count=len(parsed.issues),
        truncated=parsed.truncated,
        truncation_reason=parsed.truncation_reason,
        duration_ms=parsed.duration_ms,
        issues=parsed.issues[:MAX_REPORTED_ISSUES],
        issues_truncated=len(parsed.issues) > MAX_REPORTED_ISSUES,
        issue_counts=dict(sorted(counts.items())),
    )


def _failed_parse_stats() -> ParseStats:
    return ParseStats(
        status="failed",
        parsed_events=0,
        records_seen=0,
        skipped_records=0,
        issue_count=1,
        truncated=False,
        truncation_reason=None,
        duration_ms=0,
        issues=[ParseIssue(code="parser_rejected_input", message="The EVTX parser rejected the input.")],
        issue_counts={"parser_rejected_input": 1},
    )


_EVENT_BATCH = TypeAdapter(list[NormalizedEvent])
_TEXT = TypeAdapter(str)


def response_json_chunks(response: AnalysisResponse, batch: int = SERIALIZE_BATCH_EVENTS) -> Iterator[bytes]:
    """Yield exactly ``response.model_dump_json()`` in bounded pieces.

    A 100,000-event analysis serializes to ~70 MB of JSON.  Emitting it per
    batch of events keeps only one batch uncompressed at a time instead of the
    whole document (and a second copy while encoding it).
    """
    yield b'{"source":' + _TEXT.dump_json(response.source) + b',"events":['
    events = response.events
    for start in range(0, len(events), batch):
        chunk = _EVENT_BATCH.dump_json(events[start : start + batch])[1:-1]
        yield chunk if start == 0 else b"," + chunk
    yield b"]," + response.model_dump_json(exclude={"source", "events"}).encode("utf-8")[1:]


def encode_response(response: AnalysisResponse, compress: bool) -> bytes:
    if not compress:
        return b"".join(response_json_chunks(response))
    # Event JSON is highly repetitive: level 1 shrinks a 100k-event response
    # ~20x for about a second of worker-thread CPU.  Compressing per chunk keeps
    # only the compressed output resident, never the full uncompressed document.
    compressor = zlib.compressobj(GZIP_LEVEL, zlib.DEFLATED, 31)
    parts = [compressor.compress(chunk) for chunk in response_json_chunks(response)]
    parts.append(compressor.flush())
    return b"".join(parts)


def analyze_upload(
    source: str,
    stream: BinaryIO,
    compress: bool = False,
    skip_chunks: Iterable[int] = (),
    on_chunk: Callable[[int], None] | None = None,
    files: list[UploadedFile] | None = None,
    skip_damaged: bool = False,
) -> bytes:
    """Hash, parse, correlate, serialize and optionally gzip one upload.

    ``files`` says where the parts are when the stream holds several files.

    The upload stays in Starlette's spooled temporary file; the parser streams
    from it, so no full in-memory copy of the EVTX file is made.
    """
    several = files is not None and len(files) > 1
    source_info, sources = None, []
    try:
        if several:
            parsed, sources = parse_files(stream, files, skip_chunks, on_chunk, skip_damaged)
        else:
            source_info = measure(stream)
            parsed = parse_evtx_source(
                stream, skip_chunks=skip_chunks, on_chunk=on_chunk, skip_damaged=skip_damaged
            )
    except UploadTooLarge as exc:
        raise AnalysisError(413, "The upload exceeds the 50 MiB limit") from exc
    except EvtxParseError as exc:
        raise AnalysisError(
            422,
            {
                "code": "parser_rejected_input",
                "message": str(exc),
                **({"file": exc.file} if exc.file else {}),
                "parse": _failed_parse_stats().model_dump(mode="json"),
            },
        ) from exc
    if on_chunk is not None:
        on_chunk(-1)  # from here on a failure is not the fault of one block
    if not parsed.events:
        raise AnalysisError(
            422,
            {
                "code": "no_readable_events",
                "message": "No readable Windows events were found in " + ("these files." if several else "this file."),
                "parse": _stats(parsed, "failed").model_dump(mode="json"),
            },
        )
    incidents, campaigns = correlate_with_campaigns(parsed.events)
    response = AnalysisResponse(
        source=source,
        events=parsed.events,
        incidents=incidents,
        campaigns=campaigns,
        parse=_stats(parsed),
        source_info=source_info,
        sources=sources,
    )
    return encode_response(response, compress)
