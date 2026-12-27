"""Read several EVTX files as one analysis.

The files lie one after the other in a single stream, so the analysis process
gets them through its standard input like a single upload.  They share the
limits of one analysis: the smallest file is read first and what it leaves is
divided over the others, so a large log does not crowd out a small one.
"""

import hashlib
import io
from collections.abc import Callable, Iterable
from dataclasses import replace
from typing import BinaryIO, NamedTuple

from .layout import MAX_UPLOAD_BYTES
from .models import NormalizedEvent, ParseIssue, SourceFile, SourceInfo, chronological_key
from .parser import (
    DUPLICATE_MARK,
    MAX_EVENTS,
    MAX_NORMALIZED_CHARS,
    MAX_PARSE_SECONDS,
    EvtxParseError,
    ParseResult,
    parse_evtx_source,
)

MAX_FILES = 8
UPLOAD_CHUNK_BYTES = 1024 * 1024
# Blocks of all files are numbered together: the file above these bits, its own block number below.
CHUNK_BITS = 20
MAX_ISSUE_MESSAGE = 256


class UploadedFile(NamedTuple):
    name: str
    offset: int
    size: int


class UploadTooLarge(ValueError):
    pass


class Section(io.RawIOBase):
    """One file inside a larger stream, read-only."""

    def __init__(self, source: BinaryIO, offset: int, size: int) -> None:
        super().__init__()
        self._source = source
        self._offset = offset
        self._size = size
        self._position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        self._position = max(0, base + offset)
        return self._position

    def read(self, size: int = -1) -> bytes:
        left = max(0, self._size - self._position)
        wanted = left if size is None or size < 0 else min(size, left)
        if not wanted:
            return b""
        self._source.seek(self._offset + self._position)
        data = self._source.read(wanted)
        self._position += len(data)
        return data

    def readall(self) -> bytes:
        return b"".join(iter(lambda: self.read(UPLOAD_CHUNK_BYTES), b""))

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def combined_name(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{names[0]} + {len(names) - 1} more"


def split_block(number: int) -> tuple[int, int]:
    """Which file, counted from 0, and which block of that file."""
    return number >> CHUNK_BITS, number & ((1 << CHUNK_BITS) - 1)


def measure(stream: BinaryIO) -> SourceInfo:
    """Hash and size-check a stream in bounded chunks, then rewind it."""
    digest = hashlib.sha256()
    size = 0
    stream.seek(0)
    while chunk := stream.read(UPLOAD_CHUNK_BYTES):
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES:
            raise UploadTooLarge
        digest.update(chunk)
    stream.seek(0)
    return SourceInfo(sha256=digest.hexdigest(), size_bytes=size)


def _record_key(event: NormalizedEvent) -> tuple | None:
    """What makes a record the same record in another copy of the log."""
    number = event.id.partition(DUPLICATE_MARK)[0]
    if not number.isdigit() or event.timestamp is None:
        return None
    return event.computer, event.channel, number, event.timestamp, event.provider, event.event_id


def _drop_duplicates(results: list[ParseResult]) -> None:
    """Overlapping exports of one log hold the same records; keep those of the first file."""
    seen: set[tuple] = set()
    for result in results:
        kept = []
        keys = set()
        for event in result.events:
            key = _record_key(event)
            if key is not None and key in seen:
                continue
            if key is not None:
                keys.add(key)
            kept.append(event)
        seen |= keys
        removed = len(result.events) - len(kept)
        if removed:
            result.events = kept
            records = "1 record is" if removed == 1 else f"{removed:,} records are"
            result.issues.append(
                ParseIssue(
                    code="duplicate_records_removed",
                    message=f"{records} also in an earlier file; every record is shown once.",
                )
            )


def _total(values: Iterable[int | None]) -> int | None:
    known = [value for value in values if value is not None]
    return sum(known) if known else None


def _merge(results: list[ParseResult]) -> ParseResult:
    events: list[NormalizedEvent] = []
    issues: list[ParseIssue] = []
    for number, result in enumerate(results, 1):
        for event in result.events:
            event.id = f"{number}:{event.id}"[:128]
        events.extend(result.events)
        issues.extend(
            issue.model_copy(update={"message": f"File {number}: {issue.message}"[:MAX_ISSUE_MESSAGE]})
            for issue in result.issues
        )
    events.sort(key=chronological_key)
    return ParseResult(
        events=events,
        issues=issues,
        truncated=any(result.truncated for result in results),
        duration_ms=sum(result.duration_ms for result in results),
        status="partial" if any(result.status == "partial" for result in results) else "complete",
        truncation_reason=next((r.truncation_reason for r in results if r.truncation_reason), None),
        records_seen=sum(result.records_seen for result in results),
        skipped_records=sum(result.skipped_records for result in results),
        expected_records=_total(result.expected_records for result in results),
        missing_records=_total(result.missing_records for result in results),
        missing_start=min((r.missing_start for r in results if r.missing_start), default=None),
        missing_end=max((r.missing_end for r in results if r.missing_end), default=None),
        normalized_chars=sum(result.normalized_chars for result in results),
    )


def parse_files(
    stream: BinaryIO,
    files: list[UploadedFile],
    skip_chunks: Iterable[int] = (),
    on_chunk: Callable[[int], None] | None = None,
    skip_damaged: bool = False,
) -> tuple[ParseResult, list[SourceFile]]:
    """Parse every file and merge the records; an unreadable file is reported by name."""
    if sum(file.size for file in files) > MAX_UPLOAD_BYTES:
        raise UploadTooLarge
    skipped = [split_block(number) for number in skip_chunks]
    events, chars, milliseconds = MAX_EVENTS, MAX_NORMALIZED_CHARS, int(MAX_PARSE_SECONDS * 1000)
    results: dict[int, ParseResult] = {}
    order = sorted(range(len(files)), key=lambda index: files[index].size)
    for done, index in enumerate(order):
        left = len(files) - done
        file = files[index]
        report = None if on_chunk is None else (lambda chunk, base=index << CHUNK_BITS: on_chunk(base | chunk))
        try:
            result = parse_evtx_source(
                Section(stream, file.offset, file.size),
                max_events=events // left,
                max_seconds=milliseconds / left / 1000,
                skip_chunks=[chunk for owner, chunk in skipped if owner == index],
                on_chunk=report,
                skip_damaged=skip_damaged,
                max_chars=chars // left,
            )
        except EvtxParseError as exc:
            exc.file = file.name
            raise
        results[index] = result
        events -= len(result.events)
        chars -= result.normalized_chars
        milliseconds = max(0, milliseconds - result.duration_ms)
    ordered = [replace(results[index]) for index in range(len(files))]
    _drop_duplicates(ordered)
    sources = [
        SourceFile(
            name=file.name,
            parsed_events=len(result.events),
            status=result.status,
            **measure(Section(stream, file.offset, file.size)).model_dump(),
        )
        for file, result in zip(files, ordered, strict=True)
    ]
    return _merge(ordered), sources
