import hashlib
import io
import json
import logging
import os
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import BinaryIO

from evtx import PyEvtxParser

from .layout import MAX_UPLOAD_BYTES, ChunkView, scan_layout
from .models import NormalizedEvent, ParseIssue, ParseStatus, chronological_key
from .normalize import event_from_native, normalize_record

try:  # Optional native normalizer (backend/native); the Python path is the fallback.
    import eventlens_native as _native
except ImportError:  # pragma: no cover - depends on the build
    _native = None

logger = logging.getLogger(__name__)

MAX_EVENTS = 100_000
MAX_PARSE_SECONDS = 20.0
MAX_RECORD_JSON_BYTES = 2 * 1024 * 1024
MAX_NORMALIZED_CHARS = 64 * 1024 * 1024
MAX_SHARED_TEXTS = 50_000
MAX_SHARED_TEXT_CHARS = 128
MAX_ITERATION_FAILURES = 10_000
DUPLICATE_MARK = "-duplicate-"
PARSER_ERRORS = (OSError, ValueError, TypeError, UnicodeError, RuntimeError, EOFError, RecursionError)


_PYEVTX_PARSER = PyEvtxParser


def native_normalizer_active() -> bool:
    """Whether uploads are read and normalized by the native extension.

    It is used when it is installed, unless ``EVENTLENS_NATIVE_NORMALIZER=0``.
    A substituted ``PyEvtxParser`` (tests inject fake record streams) always
    takes the Python path, which the native path must match exactly.
    """
    return (
        _native is not None
        and PyEvtxParser is _PYEVTX_PARSER
        and os.environ.get("EVENTLENS_NATIVE_NORMALIZER", "1").strip() != "0"
    )


class EvtxParseError(ValueError):
    file: str | None = None
    """Name of the unreadable file, when there are several."""


class UnexpectedParserError(RuntimeError):
    pass


@dataclass
class ParseResult:
    events: list[NormalizedEvent]
    issues: list[ParseIssue]
    truncated: bool
    duration_ms: int
    status: ParseStatus = "complete"
    truncation_reason: str | None = None
    records_seen: int = 0
    skipped_records: int = 0
    # From the file structure; ``None`` when the structure is not recognisable.
    expected_records: int | None = None
    missing_records: int | None = None
    missing_start: datetime | None = None
    missing_end: datetime | None = None
    normalized_chars: int = 0


def _safe_record_id(value: object) -> int | None:
    try:
        parsed = int(value) if not isinstance(value, bool) else None
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed is not None and 0 <= parsed <= 9_223_372_036_854_775_807 else None


def _fingerprint(stage: str, exc: BaseException) -> str:
    return hashlib.sha256(f"{stage}:{type(exc).__name__}".encode("ascii", errors="replace")).hexdigest()[:12]


def _log_recovery(exc: BaseException) -> None:
    logger.warning(
        "EVTX parser recovered partially stage=%s exception_type=%s fingerprint=%s",
        "iterate",
        type(exc).__name__,
        _fingerprint("iterate", exc),
    )


def _normalize_pyevtx_record(record: dict, record_id: int | None, ordinal: int) -> NormalizedEvent | None:
    """Normalize one ``records_json()`` record; ``None`` when its JSON is over the limit."""
    raw_data = record["data"]
    if not isinstance(raw_data, str):
        raise TypeError("record data was not textual")
    # A str of n characters encodes to at most 4n UTF-8 bytes, so the
    # costly encode is only needed for records near the limit.
    if len(raw_data) > MAX_RECORD_JSON_BYTES or (
        len(raw_data) * 4 > MAX_RECORD_JSON_BYTES and len(raw_data.encode("utf-8")) > MAX_RECORD_JSON_BYTES
    ):
        return None
    return normalize_record(
        json.loads(raw_data),
        record_id=record_id,
        record_timestamp=record.get("timestamp"),
        record_ordinal=ordinal,
    )


def _normalize_native_record(record: tuple, record_id: int | None, ordinal: int) -> NormalizedEvent | None:
    """Turn one ``NativeRecords`` item into an event; ``None`` when its JSON is over the limit."""
    _, record_timestamp, kind, value = record
    if kind == _native.KIND_OVERSIZED:
        return None
    if kind == _native.KIND_NORMALIZED:
        return event_from_native(value)
    # Deferred: the native normalizer could not prove parity for this record,
    # so the Python normalizer decides, from the very same JSON text.
    return normalize_record(
        json.loads(value),
        record_id=record_id,
        record_timestamp=record_timestamp,
        record_ordinal=ordinal,
    )


def parse_evtx_bytes(
    data: bytes | bytearray,
    max_events: int = MAX_EVENTS,
    max_seconds: float = MAX_PARSE_SECONDS,
) -> ParseResult:
    if len(data) > MAX_UPLOAD_BYTES:
        raise EvtxParseError("EVTX file exceeds the 50 MiB MVP limit")
    # BytesIO shares an immutable bytes buffer instead of copying it.
    return parse_evtx_source(io.BytesIO(data if isinstance(data, bytes) else bytes(data)), max_events, max_seconds)


class _SharedTexts(dict[str, str]):
    """Keep one copy of texts that recur in many events, such as field names and hosts."""

    def __missing__(self, text: str) -> str:
        if len(self) < MAX_SHARED_TEXTS and len(text) <= MAX_SHARED_TEXT_CHARS:
            self[text] = text
        return text

    def apply(self, event: NormalizedEvent) -> None:
        event.provider = self[event.provider]
        event.channel = self[event.channel]
        event.computer = self[event.computer]
        event.level = self[event.level]
        event.fields = {self[key]: self[value] for key, value in event.fields.items()}


def _plural(count: int, noun: str) -> str:
    return f"{count:,} {noun}" if count == 1 else f"{count:,} {noun}s"


def parse_evtx_source(
    source: BinaryIO,
    max_events: int = MAX_EVENTS,
    max_seconds: float = MAX_PARSE_SECONDS,
    skip_chunks: Iterable[int] = (),
    on_chunk: Callable[[int], None] | None = None,
    max_chars: int | None = None,
    skip_damaged: bool = False,
) -> ParseResult:
    """Parse records straight from a seekable binary stream.

    The Rust parser reads the file chunk by chunk, so an upload spooled to disk
    is never held in memory as a whole.  The caller bounds the stream's size.

    The newest records are analyzed first, so a limit costs the oldest ones.
    Events are returned in time order.  ``skip_chunks`` leaves chunks out that
    crashed an earlier attempt, ``skip_damaged`` every chunk that fails its
    checksum; ``on_chunk`` is told which chunk is read next.
    """
    max_events = min(max(1, int(max_events)), MAX_EVENTS)
    max_seconds = min(max(0.1, float(max_seconds)), MAX_PARSE_SECONDS)
    max_chars = MAX_NORMALIZED_CHARS if max_chars is None else min(max_chars, MAX_NORMALIZED_CHARS)
    started = time.monotonic()
    events: list[NormalizedEvent] = []
    issues: list[ParseIssue] = []
    truncation_reason: str | None = None
    records_seen = 0
    skipped_records = 0
    normalized_chars = 0
    iteration_failures = 0
    first_failure: BaseException | None = None
    shared_texts = _SharedTexts()
    seen_ids: set[str] = set()
    analyzed_record_ids: set[int] = set()

    def add_issue(
        code: str,
        message: str,
        record_id: int | None = None,
        skipped_record: bool = False,
    ) -> None:
        nonlocal skipped_records
        issues.append(ParseIssue(code=code, record_id=record_id, message=message, skipped_record=skipped_record))
        if skipped_record:
            skipped_records += 1

    use_native = native_normalizer_active()
    skipped = sorted(set(skip_chunks))

    def read(reader: BinaryIO) -> Iterator[object]:
        """The records the parser finds; what it cannot read is counted from the file structure."""
        nonlocal iteration_failures, first_failure, truncation_reason
        if use_native:
            # Yields (event_record_id, timestamp, kind, value) tuples in the
            # order, and with the failure points, of records_json() below.
            records = iter(_native.NativeRecords(reader, MAX_RECORD_JSON_BYTES))
        else:
            records = iter(PyEvtxParser(reader, number_of_threads=1).records_json())
        while True:
            try:
                record = next(records)
            except StopIteration:
                return
            except PARSER_ERRORS as exc:
                # The parser moves on to the next record by itself.
                iteration_failures += 1
                if layout is None or iteration_failures > MAX_ITERATION_FAILURES:
                    if not records_seen:
                        raise
                    _log_recovery(exc)
                    add_issue("parser_partial_recovery", "Parser stopped after partial recovery.")
                    truncation_reason = "parser_partial_recovery"
                    return
                if first_failure is None:
                    first_failure = exc
                    _log_recovery(exc)
                continue
            yield record

    def newest_first() -> Iterator[tuple[int, object]]:
        """Every record with its position in reading order."""
        if layout is None:  # the parser decides what the input is
            yield from enumerate(read(source))
            return
        ordinal = 0
        # One block at a time: a block holds its oldest record first.
        for chunk in layout.newest_first(skipped) or [None]:
            block = list(read(ChunkView(source, [] if chunk is None else [chunk], on_chunk)))
            for position in range(len(block) - 1, -1, -1):
                yield ordinal + position, block[position]
            ordinal += len(block)
            if truncation_reason is not None:
                return

    try:
        layout = scan_layout(source)
        if skip_damaged and layout is not None:
            skipped = sorted({*skipped, *(chunk.index for chunk in layout.unverified)})
        unread = "later" if layout is None else "older"
        for ordinal, record in newest_first():
            records_seen += 1
            if use_native:
                raw_record_id = record[0]
            else:
                raw_record_id = record.get("event_record_id") if isinstance(record, dict) else None
            if len(events) >= max_events:
                truncation_reason = "event_limit_reached"
                add_issue(
                    "event_limit_reached",
                    f"Event limit reached ({max_events:,}); this record and {unread} records were not analyzed.",
                    _safe_record_id(raw_record_id),
                    skipped_record=True,
                )
                break
            if time.monotonic() - started > max_seconds:
                truncation_reason = "parse_time_budget_reached"
                add_issue(
                    "parse_time_budget_reached",
                    f"Parse time budget reached ({max_seconds:.1f}s); this record and {unread} records were not analyzed.",
                    _safe_record_id(raw_record_id),
                    skipped_record=True,
                )
                break
            if not use_native and not isinstance(record, dict):
                add_issue("malformed_record_skipped", "Skipped a malformed parser record.", skipped_record=True)
                continue
            record_id = _safe_record_id(raw_record_id)
            try:
                if use_native:
                    normalized = _normalize_native_record(record, record_id, ordinal)
                else:
                    normalized = _normalize_pyevtx_record(record, record_id, ordinal)
                if normalized is None:
                    add_issue(
                        "record_json_limit_exceeded",
                        "Skipped a parser record that exceeded the record JSON limit.",
                        record_id,
                        skipped_record=True,
                    )
                    continue
                normalized_size = len(normalized.provider) + len(normalized.channel) + len(normalized.computer)
                normalized_size += len(normalized.summary)
                normalized_size += sum(len(key) + len(value) for key, value in normalized.fields.items())
                if normalized_chars + normalized_size > max_chars:
                    truncation_reason = "normalized_output_budget_reached"
                    add_issue(
                        "normalized_output_budget_reached",
                        f"Normalized output budget reached; this record and {unread} records were not analyzed.",
                        record_id,
                        skipped_record=True,
                    )
                    break
                if normalized.id in seen_ids:
                    normalized.id = f"{normalized.id}{DUPLICATE_MARK}{ordinal}"[:128]
                seen_ids.add(normalized.id)
                normalized_chars += normalized_size
                shared_texts.apply(normalized)
                events.append(normalized)
                if record_id is not None:
                    analyzed_record_ids.add(record_id)
                if normalized.timestamp_source in {"invalid", "missing"}:
                    add_issue(
                        "invalid_timestamp" if normalized.timestamp_source == "invalid" else "missing_timestamp",
                        "Event timestamp is not reliable; the event remains evidence but is excluded from temporal correlation.",
                        record_id,
                    )
            except (KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
                add_issue("malformed_record_skipped", "Skipped a malformed record.", record_id, skipped_record=True)
        if first_failure is not None and not events:
            raise first_failure
        chunks = [] if layout is None or skipped else layout.chunks
        if chunks and not any(chunk.verified or chunk.expected for chunk in chunks):
            raise ValueError("no block of this file can be read")
    except PARSER_ERRORS as exc:
        logger.warning(
            "EVTX parser rejected input stage=%s exception_type=%s fingerprint=%s",
            "open_or_iterate",
            type(exc).__name__,
            _fingerprint("open_or_iterate", exc),
        )
        raise EvtxParseError("The EVTX parser rejected the file or could not read its records.") from exc
    except Exception as exc:
        logger.error(
            "Unexpected EVTX parser failure stage=%s exception_type=%s fingerprint=%s",
            "iterate",
            type(exc).__name__,
            _fingerprint("iterate", exc),
        )
        raise UnexpectedParserError("The EVTX parser encountered an unexpected internal failure.") from exc

    truncated = truncation_reason is not None
    expected = missing = missing_start = missing_end = None
    verified = True
    if layout is not None:
        expected = layout.expected_records
        missing = max(0, expected - len(events))
        if missing:
            missing_start, missing_end = layout.missing_period(analyzed_record_ids)
        for index in skipped:
            add_issue("chunk_skipped", f"Block {index + 1} of the file crashed the parser and was left out.")
        unreadable = expected - records_seen
        if unreadable > 0 and not truncated:
            skipped_records += unreadable
            add_issue("records_unreadable", f"{_plural(unreadable, 'record')} in this file could not be read.")
        for chunk in layout.unverified:
            add_issue(
                "chunk_checksum_mismatch",
                f"Block {chunk.index + 1} of the file does not match its checksum: it is damaged or was still being "
                "written when the log was copied. Its events may be incomplete or altered.",
            )
        if layout.truncated:
            add_issue("file_truncated", "The file ends before the last block its header announces; it was cut off.")
        verified = not (skipped or layout.unverified or layout.truncated)

    events.sort(key=chronological_key)
    # A warning about an unreliable timestamp does not mean that the record was
    # omitted.  Only truncation/recovery, a record that is not in the analysis or
    # a file that fails its own checksums makes the analysis partial.
    status: ParseStatus = "partial" if truncated or skipped_records or missing or not verified else "complete"
    return ParseResult(
        events=events,
        issues=issues,
        truncated=truncated,
        duration_ms=int((time.monotonic() - started) * 1000),
        status=status,
        truncation_reason=truncation_reason,
        records_seen=records_seen,
        skipped_records=skipped_records,
        expected_records=expected,
        missing_records=missing,
        missing_start=missing_start,
        missing_end=missing_end,
        normalized_chars=normalized_chars,
    )
