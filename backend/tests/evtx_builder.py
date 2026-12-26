"""Build small, valid EVTX files so parser tests need neither private logs nor a download.

Only what the tests need: template-free BinXml elements, attributes and text
values, in chunks with correct record numbers and CRC32 checksums.
"""

import struct
import zlib
from datetime import UTC, datetime, timedelta

CHUNK_BYTES = 65_536
FILE_HEADER_BYTES = 4_096
RECORDS_OFFSET = 512
_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

Element = tuple[str, dict[str, str], "str | list[Element]"]


def filetime(moment: datetime) -> int:
    return (moment - _EPOCH) // timedelta(microseconds=1) * 10


class _BinXml:
    """Serialize elements at a fixed chunk offset (names are stored inline, at their first use)."""

    def __init__(self, chunk_offset: int) -> None:
        self.base = chunk_offset
        self.data = bytearray()

    def _u(self, fmt: str, *values: int) -> None:
        self.data += struct.pack("<" + fmt, *values)

    def _name(self, name: str) -> None:
        offset = self.base + len(self.data) + 4
        self._u("I", offset)
        digest = 0
        for char in name:
            digest = (digest * 65_599 + ord(char)) & 0xFFFFFFFF
        self._u("IHH", 0, digest & 0xFFFF, len(name))
        self.data += name.encode("utf-16-le") + b"\0\0"

    def _text(self, text: str) -> None:
        self._u("BBH", 0x05, 0x01, len(text))
        self.data += text.encode("utf-16-le")

    def element(self, element: Element) -> None:
        name, attributes, content = element
        self._u("B", 0x41 if attributes else 0x01)  # records outside a template carry no dependency id
        size_at = len(self.data)
        self._u("I", 0)
        self._name(name)
        if attributes:
            list_at = len(self.data)
            self._u("I", 0)
            for index, (key, value) in enumerate(attributes.items()):
                self._u("B", 0x46 if index < len(attributes) - 1 else 0x06)
                self._name(key)
                self._text(value)
            struct.pack_into("<I", self.data, list_at, len(self.data) - list_at - 4)
        self._u("B", 0x02)
        if isinstance(content, str):
            if content:
                self._text(content)
        else:
            for child in content:
                self.element(child)
        self._u("B", 0x04)
        struct.pack_into("<I", self.data, size_at, len(self.data) - size_at - 4)


def event(
    record_id: int,
    moment: datetime,
    *,
    provider: str = "Test Provider",
    event_id: int = 1,
    level: int = 4,
    channel: str = "Application",
    computer: str = "LAB-PC",
    data: list[tuple[str | None, str]] | None = None,
) -> Element:
    """An ``<Event>`` element; ``data`` holds (name, value) pairs, ``None`` for an unnamed Data element."""
    return (
        "Event",
        {},
        [
            (
                "System",
                {},
                [
                    ("Provider", {"Name": provider}, ""),
                    ("EventID", {}, str(event_id)),
                    ("Level", {}, str(level)),
                    ("TimeCreated", {"SystemTime": moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}, ""),
                    ("EventRecordID", {}, str(record_id)),
                    ("Channel", {}, channel),
                    ("Computer", {}, computer),
                ],
            ),
            ("EventData", {}, [("Data", {"Name": name} if name else {}, value) for name, value in data or []]),
        ],
    )


def _record(record_id: int, moment: datetime, element: "Element | bytes", offset: int) -> bytes:
    xml = _BinXml(offset + 24)
    xml.data += b"\x0f\x01\x01\x00"
    if isinstance(element, bytes):
        xml.data += element
    else:
        xml.element(element)
    xml.data += b"\x00"
    xml.data += b"\0" * (-(len(xml.data) + 28) % 8)
    size = len(xml.data) + 28
    return struct.pack("<4sIQQ", b"**\0\0", size, record_id, filetime(moment)) + bytes(xml.data) + struct.pack("<I", size)


def seal(chunk: bytearray) -> None:
    """Recompute both checksums of a chunk after changing it on purpose."""
    free = struct.unpack_from("<I", chunk, 48)[0]
    struct.pack_into("<I", chunk, 52, zlib.crc32(chunk[RECORDS_OFFSET:free]))
    struct.pack_into("<I", chunk, 124, zlib.crc32(chunk[128:RECORDS_OFFSET], zlib.crc32(chunk[:120])))


# A template instance that claims 4 billion substitutions: the evtx crate reserves memory for all of
# them up front and the Rust runtime then aborts the whole process.  Real logs reach this state when
# a few bytes of a record are damaged.
ALLOCATION_BOMB = b"\x0c\x01" + struct.pack("<III", 0, 0, 0xFFFFFFF0)

Entry = tuple[int, datetime, "Element | bytes"]


def build_chunk(entries: list[Entry]) -> bytes:
    chunk = bytearray(CHUNK_BYTES)
    offset = last = RECORDS_OFFSET
    for record_id, moment, element in entries:
        record = _record(record_id, moment, element, offset)
        if offset + len(record) > CHUNK_BYTES:
            raise ValueError("entries do not fit in one chunk")
        chunk[offset : offset + len(record)] = record
        last, offset = offset, offset + len(record)
    first_id, last_id = entries[0][0], entries[-1][0]
    struct.pack_into("<8sQQQQIII", chunk, 0, b"ElfChnk\0", first_id, last_id, first_id, last_id, 128, last, offset)
    seal(chunk)
    return bytes(chunk)


def build_evtx(chunks: list[list[Entry]]) -> bytes:
    """One EVTX file with the given chunks, in the given physical order."""
    header = bytearray(FILE_HEADER_BYTES)
    next_id = max((entry[0] for chunk in chunks for entry in chunk), default=0) + 1
    struct.pack_into(
        "<8sQQQIHHHH", header, 0, b"ElfFile\0", 0, max(0, len(chunks) - 1), next_id, 128, 1, 3, FILE_HEADER_BYTES, len(chunks)
    )
    struct.pack_into("<I", header, 124, zlib.crc32(header[:120]))
    return bytes(header) + b"".join(build_chunk(chunk) for chunk in chunks)


def wrapped_log_with_duplicate(*, damaged: bool) -> bytes:
    """Two chunks, tied times, and a repeated EventRecordID across the chunk boundary."""
    start = datetime(2026, 1, 1, tzinfo=UTC)

    def row(number: int, second: int, logical_id: int) -> Entry:
        moment = start + timedelta(seconds=second)
        return number, moment, event(logical_id, moment, data=[("Item", str(number))])

    # Keep a valid record header and checksums around the invalid BinXml token.
    second = (2, start, b"\xff") if damaged else row(2, 0, 8)
    return build_evtx([[row(3, 2, 9), row(4, 2, 10)], [row(1, 1, 9), second]])


def mixed_log(count: int) -> bytes:
    """Security, service and application records, including Python deferrals."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    chunks: list[list[Entry]] = []
    for index in range(count):
        if index % 40 == 0:
            chunks.append([])
        moment = start + timedelta(seconds=index // 3)
        if index % 10 == 0:
            provider, channel, kind = "Application Error", "Application", 1000
            data = [("AppName", "sample.exe"), ("ExceptionCode", "c0000005")]
        elif index % 5 == 0:
            provider, channel, kind = "Service Control Manager", "System", 7031
            data = [("param1", "Example Service"), ("param2", "1")]
        else:
            provider, channel = "Microsoft-Windows-Security-Auditing", "Security"
            kind = 4624 if index % 4 == 0 else 4625
            data = [
                ("TargetUserName", f"user{index % 50}"),
                ("IpAddress", f"192.0.2.{1 + index % 250}"),
                ("LogonType", "3"),
                ("AuthenticationPackageName", "NTLM"),
            ]
        item = event(
            index + 1, moment, provider=provider, channel=channel, event_id=kind,
            computer=f"HOST-{index % 7}.example.test", data=data,
        )
        chunks[-1].append((index + 1, moment, item))
    return build_evtx(chunks)


def simple_log(chunks: int = 3, per_chunk: int = 10, *, start: datetime | None = None) -> bytes:
    """``chunks * per_chunk`` records, one second apart, ids from 1."""
    begin = start or datetime(2026, 1, 1, tzinfo=UTC)
    entries = [
        (index + 1, begin + timedelta(seconds=index), event(index + 1, begin + timedelta(seconds=index), data=[("Note", f"n{index + 1}")]))
        for index in range(chunks * per_chunk)
    ]
    return build_evtx([entries[index : index + per_chunk] for index in range(0, len(entries), per_chunk)])
