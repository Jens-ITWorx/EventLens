"""Lost records are recovered where possible and otherwise counted, never hidden behind "complete"."""

import io
import struct
import threading
from datetime import UTC, datetime, timedelta

import pytest
from evtx_builder import (
    CHUNK_BYTES,
    FILE_HEADER_BYTES,
    RECORDS_OFFSET,
    build_evtx,
    event,
    seal,
    simple_log,
    wrapped_log_with_duplicate,
)

from app import parser
from app.normalize import normalize_record
from app.parser import EvtxParseError, parse_evtx_bytes

START = datetime(2026, 1, 1, tzinfo=UTC)


def codes(result) -> set[str]:
    return {issue.code for issue in result.issues}


def record_offsets(data: bytes, chunk: int) -> list[int]:
    base = FILE_HEADER_BYTES + chunk * CHUNK_BYTES
    offsets, position = [], base + RECORDS_OFFSET
    while data[position : position + 4] == b"**\0\0":
        offsets.append(position)
        position += struct.unpack_from("<I", data, position + 4)[0]
    return offsets


def test_an_intact_log_is_complete_and_states_how_many_records_the_file_holds():
    result = parse_evtx_bytes(simple_log(chunks=3, per_chunk=10))
    assert result.status == "complete"
    assert (len(result.events), result.expected_records, result.missing_records) == (30, 30, 0)
    assert result.issues == []


def test_a_record_with_damaged_content_is_counted_as_missing():
    data = bytearray(simple_log(chunks=2, per_chunk=10))
    offset = record_offsets(bytes(data), 0)[4]
    data[offset + 28 : offset + 44] = b"\xff" * 16
    result = parse_evtx_bytes(bytes(data))
    assert result.status == "partial"
    assert (len(result.events), result.expected_records, result.missing_records) == (19, 20, 1)
    assert "5" not in {item.id for item in result.events}
    assert result.missing_start == result.missing_end == START + timedelta(seconds=4)
    assert "records_unreadable" in codes(result)
    assert "chunk_checksum_mismatch" in codes(result)


@pytest.mark.parametrize("field", [slice(0, 4), slice(4, 8)], ids=["magic", "size"])
def test_a_damaged_record_header_loses_one_record_not_the_rest_of_the_chunk(field):
    data = bytearray(simple_log(chunks=2, per_chunk=10))
    offset = record_offsets(bytes(data), 0)[4]
    data[offset + field.start : offset + field.stop] = b"\xee" * 4
    result = parse_evtx_bytes(bytes(data))
    assert result.status == "partial"
    assert (len(result.events), result.missing_records) == (19, 1)


def test_a_damaged_chunk_header_does_not_lose_its_records_or_later_chunks():
    data = bytearray(simple_log(chunks=3, per_chunk=10))
    chunk = FILE_HEADER_BYTES + CHUNK_BYTES
    data[chunk : chunk + 60] = b"\xee" * 60
    result = parse_evtx_bytes(bytes(data))
    assert len(result.events) == 30
    assert result.missing_records == 0
    assert result.status == "partial"  # the chunk cannot be verified any more
    assert "chunk_checksum_mismatch" in codes(result)


def test_damage_across_the_chunk_header_and_first_record_is_still_counted():
    data = bytearray(simple_log(chunks=1, per_chunk=10))
    chunk = FILE_HEADER_BYTES
    data[chunk + 500 : chunk + 540] = b"\xee" * 40
    result = parse_evtx_bytes(bytes(data))
    assert (len(result.events), result.expected_records, result.missing_records) == (9, 10, 1)


def test_an_altered_value_is_reported_even_when_no_record_is_lost():
    data = bytearray(simple_log(chunks=1, per_chunk=3))
    position = bytes(data).index("n2".encode("utf-16-le"))
    data[position : position + 4] = "zz".encode("utf-16-le")
    result = parse_evtx_bytes(bytes(data))
    assert len(result.events) == 3
    assert result.status == "partial"
    assert "chunk_checksum_mismatch" in codes(result)


def test_a_file_cut_off_in_the_middle_is_partial():
    data = simple_log(chunks=3, per_chunk=10)
    result = parse_evtx_bytes(data[: FILE_HEADER_BYTES + 2 * CHUNK_BYTES + 4_000])
    assert result.status == "partial"
    assert "file_truncated" in codes(result)
    assert len(result.events) > 20  # the readable part of the last chunk is kept


def test_a_record_added_after_the_header_was_written_is_still_read():
    """A log copied while Windows writes to it has records behind the recorded end of the chunk."""
    data = bytearray(simple_log(chunks=1, per_chunk=5))
    fourth = record_offsets(bytes(data), 0)[3]
    for position, value in ((16, 3), (32, 3)):
        struct.pack_into("<Q", data, FILE_HEADER_BYTES + position, value)
    struct.pack_into("<I", data, FILE_HEADER_BYTES + 48, fourth - FILE_HEADER_BYTES)
    result = parse_evtx_bytes(bytes(data))
    assert [item.id for item in result.events] == ["1", "2", "3", "4", "5"]


def test_a_record_behind_an_intact_older_header_is_still_read():
    """Windows seals the header now and then; records written after that are behind a valid checksum."""
    data = bytearray(simple_log(chunks=1, per_chunk=5))
    fourth = record_offsets(bytes(data), 0)[3]
    chunk = bytearray(data[FILE_HEADER_BYTES : FILE_HEADER_BYTES + CHUNK_BYTES])
    for position in (16, 32):
        struct.pack_into("<Q", chunk, position, 3)
    struct.pack_into("<I", chunk, 48, fourth - FILE_HEADER_BYTES)
    seal(chunk)
    data[FILE_HEADER_BYTES : FILE_HEADER_BYTES + CHUNK_BYTES] = chunk
    result = parse_evtx_bytes(bytes(data))
    assert [item.id for item in result.events] == ["1", "2", "3", "4", "5"]
    assert (result.status, result.issues) == ("complete", [])


def test_a_limit_inside_a_block_also_costs_the_oldest_records():
    result = parse_evtx_bytes(simple_log(chunks=3, per_chunk=10), max_events=14)
    assert [int(item.id) for item in result.events] == list(range(17, 31))


def test_the_text_budget_costs_the_oldest_records():
    data = simple_log(chunks=1, per_chunk=10)
    size = parse_evtx_bytes(data).normalized_chars
    result = parser.parse_evtx_source(io.BytesIO(data), max_chars=size // 2)
    assert result.truncation_reason == "normalized_output_budget_reached"
    kept = [int(item.id) for item in result.events]
    assert kept and kept == list(range(11 - len(kept), 11))


def test_the_event_limit_keeps_the_newest_records_and_states_what_is_missing():
    result = parse_evtx_bytes(simple_log(chunks=3, per_chunk=10), max_events=10)
    assert [int(item.id) for item in result.events] == list(range(21, 31))
    assert result.truncation_reason == "event_limit_reached"
    assert (result.expected_records, result.missing_records) == (30, 20)
    assert (result.missing_start, result.missing_end) == (START, START + timedelta(seconds=19))
    assert "older" in result.issues[0].message


def test_events_are_returned_in_time_order_for_a_wrapped_log():
    """A raw copy of a full circular log stores its newest chunks in front of its oldest ones."""
    chunks = [
        [(number, START + timedelta(hours=number), event(number, START + timedelta(hours=number))) for number in group]
        for group in ((5, 6), (1, 2), (3, 4))
    ]
    result = parse_evtx_bytes(build_evtx(chunks))
    assert [item.id for item in result.events] == ["1", "2", "3", "4", "5", "6"]
    assert result.status == "complete"


def test_events_with_the_same_time_keep_their_record_order():
    entries = [(number, START, event(number, START)) for number in (9, 10, 11)]
    assert [item.id for item in parse_evtx_bytes(build_evtx([entries])).events] == ["9", "10", "11"]


@pytest.mark.parametrize("damaged", [False, True])
def test_duplicate_ids_follow_read_order_before_chronological_sort(damaged):
    result = parse_evtx_bytes(wrapped_log_with_duplicate(damaged=damaged))
    expected = [("9-duplicate-2", "1"), ("9", "3"), ("10", "4")]
    if not damaged:
        expected.insert(0, ("8", "2"))
    assert [(e.id, e.fields["EventData.Item"]) for e in result.events] == expected
    assert (result.expected_records, result.records_seen) == (4, len(expected))
    assert result.status == ("partial" if damaged else "complete")
    assert result.skipped_records == result.missing_records == int(damaged)
    assert codes(result) == ({"records_unreadable"} if damaged else set())
    assert result.missing_start == result.missing_end == (START if damaged else None)


def test_a_file_without_any_readable_chunk_is_rejected():
    with pytest.raises(EvtxParseError):
        parse_evtx_bytes(b"ElfFile\0" + b"\x11" * 200_000)


def test_the_record_limit_check_does_not_apply_to_an_empty_log():
    data = bytearray(build_evtx([]))
    result = parse_evtx_bytes(bytes(data) + bytes(CHUNK_BYTES))
    assert result.events == []
    assert result.expected_records == 0


def run_with_deadline(function, seconds: float = 10.0):
    """An endless loop must fail the test instead of hanging the suite."""
    outcome: list = []
    thread = threading.Thread(target=lambda: outcome.append(function()), daemon=True)
    thread.start()
    thread.join(seconds)
    assert outcome, f"no result within {seconds} s"
    return outcome[0]


@pytest.mark.parametrize(
    "data",
    [
        {"N" * 300 + "a": "first", "N" * 300 + "b": "second", "N" * 300 + "c": "third"},
        {"N" * 300: ["first", "second", "third"]},
    ],
    ids=["siblings", "array"],
)
def test_field_names_that_collide_after_truncation_keep_every_value(data):
    payload = {"Event": {"System": {"Provider": "P", "EventID": 1, "EventRecordID": 1}, "EventData": data}}
    fields = run_with_deadline(lambda: normalize_record(payload).fields)
    assert sorted(fields.values()) == ["first", "second", "third"]
    assert all(len(key) <= 256 for key in fields)


def test_a_real_log_with_very_long_field_names_is_analyzed():
    names = ["N" * 300 + suffix for suffix in "abc"]
    log = build_evtx([[(1, START, event(1, START, data=[(name, "value") for name in names]))]])
    result = run_with_deadline(lambda: parse_evtx_bytes(log))
    assert len(result.events[0].fields) == 3


def test_an_unrecognised_structure_makes_no_claim_about_missing_records(monkeypatch):
    class FakeParser:
        def __init__(self, *_args, **_kwargs):
            pass

        def records_json(self):
            yield {"event_record_id": 1, "timestamp": "2026-09-09T08:00:00Z", "data": '{"Event":{"System":{"EventID":1}}}'}

    monkeypatch.setattr(parser, "PyEvtxParser", FakeParser)
    result = parse_evtx_bytes(b"ElfFile\x00synthetic")
    assert result.expected_records is None
    assert result.missing_records is None
    assert result.status == "complete"


def test_equal_texts_are_stored_once_so_large_logs_fit_in_memory():
    events = parse_evtx_bytes(simple_log(chunks=2, per_chunk=10)).events
    first, last = events[0], events[-1]
    assert first.computer is last.computer
    assert first.provider is last.provider
    assert all(a is b for a, b in zip(first.fields, last.fields, strict=True))


def test_a_full_size_security_log_fits_within_the_limits():
    """A 50 MiB log holds about 60,000 sign-in events of roughly 1,000 characters each."""
    assert parser.MAX_NORMALIZED_CHARS >= 60_000 * 1_000
    assert parser.MAX_EVENTS >= 60_000
