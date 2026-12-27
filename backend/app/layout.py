"""Structural view of an EVTX file, independent of the parser.

The ``evtx`` parser skips records it cannot read without saying so and gives up
on the rest of a chunk after one damaged record header.  This module reads only
the container (chunk headers, record headers and their CRC32 checksums), so
EventLens knows how many records a file holds, when they were written and which
chunks no longer match their checksum.  ``ChunkView`` then hands the parser the
same bytes chunk by chunk, newest first, with broken record and chunk *headers*
rebuilt so that one damaged record costs one record.  Record contents are never
changed.
"""

import io
import struct
import zlib
from array import array
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import BinaryIO

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
FILE_MAGIC = b"ElfFile\0"
CHUNK_MAGIC = b"ElfChnk\0"
RECORD_MAGIC = b"**\0\0"
FILE_HEADER_BYTES = 4_096
CHUNK_BYTES = 65_536
RECORDS_OFFSET = 512
RECORD_OVERHEAD_BYTES = 28  # 24-byte header plus the trailing copy of the size
MAX_RECORDS_PER_CHUNK = (CHUNK_BYTES - RECORDS_OFFSET) // RECORD_OVERHEAD_BYTES
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_RECORD_HEADER = struct.Struct("<4sIQQ")
_CHUNK_HEADER = struct.Struct("<8sQQQQIII")
_U32 = struct.Struct("<I")


def filetime_to_datetime(value: int) -> datetime | None:
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


@dataclass(slots=True)
class Chunk:
    index: int
    verified: bool
    """Both checksums match, so the chunk is exactly what Windows wrote."""
    expected: int
    """Number of records the chunk holds, readable or not."""
    offsets: array
    sizes: array
    ids: array
    filetimes: array
    rebuild: bool = False
    """The header is damaged or older than the records behind it, so the parser needs a new one."""

    @property
    def order(self) -> int:
        return self.ids[0] if self.ids else -1


@dataclass(slots=True)
class Layout:
    chunks: list[Chunk] = field(default_factory=list)
    truncated: bool = False
    """The file ends before the last chunk its header announces."""

    @property
    def expected_records(self) -> int:
        return sum(chunk.expected for chunk in self.chunks)

    @property
    def unverified(self) -> list[Chunk]:
        return [chunk for chunk in self.chunks if not chunk.verified]

    def newest_first(self, skip: Iterable[int] = ()) -> list[Chunk]:
        skipped = set(skip)
        kept = [chunk for chunk in self.chunks if chunk.index not in skipped]
        return sorted(kept, key=lambda chunk: (chunk.order, chunk.index), reverse=True)

    def missing_period(self, analyzed: set[int]) -> tuple[datetime | None, datetime | None]:
        """First and last write time of the records that are not in ``analyzed``."""
        missing = [
            filetime
            for chunk in self.chunks
            for record_id, filetime in zip(chunk.ids, chunk.filetimes, strict=True)
            if record_id not in analyzed
        ]
        if not missing:
            return None, None
        return filetime_to_datetime(min(missing)), filetime_to_datetime(max(missing))


def _record_at(data: bytes, offset: int) -> tuple[int, int, int] | None:
    """``(size, record id, filetime)`` when a structurally sound record starts here."""
    if offset + RECORD_OVERHEAD_BYTES > CHUNK_BYTES:
        return None
    magic, size, record_id, filetime = _RECORD_HEADER.unpack_from(data, offset)
    if magic != RECORD_MAGIC or size < RECORD_OVERHEAD_BYTES or offset + size > CHUNK_BYTES:
        return None
    if _U32.unpack_from(data, offset + size - 4)[0] != size:
        return None
    return size, record_id, filetime


def _next_record(data: bytes, offset: int, end: int) -> int | None:
    """Offset of the next sound record after damage, or ``None``."""
    position = data.find(RECORD_MAGIC, offset, end)
    while position != -1:
        if _record_at(data, position) is not None:
            return position
        position = data.find(RECORD_MAGIC, position + 1, end)
    return None


def scan_chunk(index: int, data: bytes) -> Chunk | None:
    """Describe one 64 KiB chunk, or ``None`` when it is unused."""
    magic, first_number, last_number, first_id, last_id, _, _, free_offset = _CHUNK_HEADER.unpack_from(data)
    header_ok = (
        magic == CHUNK_MAGIC
        and RECORDS_OFFSET <= free_offset <= CHUNK_BYTES
        and zlib.crc32(data[128:RECORDS_OFFSET], zlib.crc32(data[:120])) == _U32.unpack_from(data, 124)[0]
    )
    verified = header_ok and zlib.crc32(data[RECORDS_OFFSET:free_offset]) == _U32.unpack_from(data, 52)[0]
    end = free_offset if header_ok else CHUNK_BYTES
    offsets, sizes, ids, filetimes = array("I"), array("I"), array("Q"), array("Q")
    position = RECORDS_OFFSET
    while position < CHUNK_BYTES:
        record = _record_at(data, position)
        if position >= end and (record is None or not ids or record[1] != ids[-1] + 1):
            break  # behind the recorded end only a direct successor belongs to this chunk
        if record is None:
            found = _next_record(data, position + 1, end)
            if found is None:
                break
            position = found
            continue
        size, record_id, filetime = record
        offsets.append(position)
        sizes.append(size)
        ids.append(record_id)
        filetimes.append(filetime)
        position += size
    if magic != CHUNK_MAGIC and not ids and not any(data):
        return None
    announced = last_number - first_number + 1
    expected = len(ids)
    # A header that fails its checksum still counts when it agrees with the records that were found.
    trusted = header_ok or (bool(ids) and (first_id == ids[0] or last_id == ids[-1]))
    if trusted and 0 <= announced <= MAX_RECORDS_PER_CHUNK:
        expected = max(expected, announced)
    return Chunk(index, verified, expected, offsets, sizes, ids, filetimes, rebuild=not verified or position > end)


def _read_chunk(source: BinaryIO, index: int) -> bytes:
    source.seek(FILE_HEADER_BYTES + index * CHUNK_BYTES)
    parts, missing = [], CHUNK_BYTES
    while missing and (part := source.read(missing)):
        parts.append(part)
        missing -= len(part)
    return b"".join(parts) + bytes(missing)


def scan_layout(source: BinaryIO) -> Layout | None:
    """Describe the whole file; ``None`` when it does not look like an EVTX file.

    The stream is rewound afterwards.
    """
    size = source.seek(0, io.SEEK_END)
    source.seek(0)
    header = source.read(FILE_HEADER_BYTES)
    source.seek(0)
    if size < FILE_HEADER_BYTES or not header.startswith(FILE_MAGIC):
        return None
    body = size - FILE_HEADER_BYTES
    announced = struct.unpack_from("<H", header, 42)[0]
    layout = Layout(truncated=body % CHUNK_BYTES != 0 or announced > -(-body // CHUNK_BYTES))
    for index in range(-(-body // CHUNK_BYTES)):
        chunk = scan_chunk(index, _read_chunk(source, index))
        if chunk is not None:
            layout.chunks.append(chunk)
    source.seek(0)
    return layout


def _repaired(data: bytes, chunk: Chunk) -> bytes:
    """Rebuild the chunk header and broken record headers around the sound records.

    Damaged stretches become one record each, which the parser rejects by
    itself, so it can continue with the next sound record.
    """
    fixed = bytearray(data)
    position = RECORDS_OFFSET
    for offset, size in zip(chunk.offsets, chunk.sizes, strict=True):
        if offset - position >= RECORD_OVERHEAD_BYTES:
            _RECORD_HEADER.pack_into(fixed, position, RECORD_MAGIC, offset - position, 0, 0)
            fixed[position + 24 : position + 28] = b"\xff" * 4
            _U32.pack_into(fixed, offset - 4, offset - position)
        position = offset + size
    first, last = (chunk.ids[0], chunk.ids[-1]) if chunk.ids else (0, 0)
    last_offset = chunk.offsets[-1] if chunk.offsets else RECORDS_OFFSET
    _CHUNK_HEADER.pack_into(fixed, 0, CHUNK_MAGIC, first, last, first, last, 128, last_offset, position)
    return bytes(fixed)


class ChunkView(io.RawIOBase):
    """A read-only EVTX file made of the given chunks, in the given order."""

    def __init__(
        self,
        source: BinaryIO,
        chunks: list[Chunk],
        on_chunk: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__()
        self._source = source
        self._chunks = chunks
        self._on_chunk = on_chunk
        self._position = 0
        self._size = FILE_HEADER_BYTES + len(chunks) * CHUNK_BYTES
        self._cached: tuple[int, bytes] = (-1, b"")
        source.seek(0)
        header = bytearray(source.read(FILE_HEADER_BYTES))
        struct.pack_into("<H", header, 42, min(len(chunks), 0xFFFF))
        self._header = bytes(header)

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

    def _chunk(self, slot: int) -> bytes:
        if self._cached[0] != slot:
            chunk = self._chunks[slot]
            if self._on_chunk is not None:
                self._on_chunk(chunk.index)
            data = _read_chunk(self._source, chunk.index)
            self._cached = (slot, _repaired(data, chunk) if chunk.rebuild else data)
        return self._cached[1]

    def read(self, size: int = -1) -> bytes:
        if self._position >= self._size:
            return b""
        if self._position < FILE_HEADER_BYTES:
            block, start = self._header, self._position
        else:
            slot, start = divmod(self._position - FILE_HEADER_BYTES, CHUNK_BYTES)
            block = self._chunk(slot)
        data = block[start:] if size is None or size < 0 else block[start : start + size]
        self._position += len(data)
        return data

    def readall(self) -> bytes:
        return b"".join(iter(lambda: self.read(CHUNK_BYTES), b""))

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)
