"""Several logs in one upload become one timeline, with every record traceable to its file."""

import asyncio
import json
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from evtx_builder import build_evtx, event, simple_log, wrapped_log_with_duplicate

from app import combine, isolation, main, parser
from app.combine import CHUNK_BITS, UploadedFile
from app.isolation import run_analysis
from app.main import app
from app.models import NormalizedEvent, chronological_key

START = datetime(2026, 1, 1, tzinfo=UTC)


def log(first: int, count: int, start: datetime = START, **options) -> bytes:
    entries = [
        (number, at, event(number, at, **options))
        for number in range(first, first + count)
        for at in [start + timedelta(seconds=number)]
    ]
    return build_evtx([entries])


def post(*files: tuple[str, bytes]):
    async def send():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/api/analyze", files=[("file", item) for item in files])

    return asyncio.run(send())


def test_records_of_several_files_share_one_timeline():
    later = START + timedelta(hours=1)
    response = post(("System.evtx", log(1, 3, later, channel="System")), ("Security.evtx", log(1, 2, channel="Security")))
    assert response.status_code == 200, response.text
    body = response.json()
    assert [item["id"] for item in body["events"]] == ["2:1", "2:2", "1:1", "1:2", "1:3"]
    assert body["source"] == "System.evtx + 1 more"
    assert body["source_info"] is None
    assert [(item["name"], item["parsed_events"], item["status"]) for item in body["sources"]] == [
        ("System.evtx", 3, "complete"),
        ("Security.evtx", 2, "complete"),
    ]
    assert all(len(item["sha256"]) == 64 and item["size_bytes"] > 0 for item in body["sources"])
    assert (body["parse"]["status"], body["parse"]["parsed_events"], body["parse"]["expected_records"]) == ("complete", 5, 5)


def test_one_file_keeps_its_own_record_numbers():
    body = post(("System.evtx", log(1, 2))).json()
    assert [item["id"] for item in body["events"]] == ["1", "2"]
    assert body["sources"] == []
    assert body["source_info"]["size_bytes"] > 0


def test_a_repeated_record_number_in_two_files_is_shown_once_too():
    copy = wrapped_log_with_duplicate(damaged=False)
    body = post(("one.evtx", copy), ("two.evtx", copy)).json()
    assert len(body["events"]) == 4
    assert {item["id"].partition(":")[0] for item in body["events"]} == {"1"}


def test_a_record_that_is_in_two_files_is_shown_once():
    body = post(("morning.evtx", log(1, 4)), ("evening.evtx", log(3, 4))).json()
    assert [item["id"] for item in body["events"]] == ["1:1", "1:2", "1:3", "1:4", "2:5", "2:6"]
    assert [item["parsed_events"] for item in body["sources"]] == [4, 2]
    parse = body["parse"]
    assert (parse["status"], parse["parsed_events"], parse["skipped_records"]) == ("complete", 6, 0)
    assert [item["code"] for item in parse["issues"]] == ["duplicate_records_removed"]
    assert parse["issues"][0]["message"].startswith("File 2: 2 records")


def test_equal_record_numbers_of_other_computers_are_no_duplicates():
    body = post(("a.evtx", log(1, 2, computer="PC-A")), ("b.evtx", log(1, 2, computer="PC-B"))).json()
    assert len(body["events"]) == 4


def test_an_empty_log_among_others_is_accepted():
    body = post(("System.evtx", log(1, 2)), ("Empty.evtx", build_evtx([]))).json()
    assert [item["parsed_events"] for item in body["sources"]] == [2, 0]


def test_only_empty_logs_are_rejected():
    response = post(("a.evtx", build_evtx([])), ("b.evtx", build_evtx([])))
    assert response.status_code == 422
    assert response.json()["detail"]["code"] in {"no_readable_events", "parser_rejected_input"}


def test_an_unreadable_file_is_named():
    response = post(("good.evtx", log(1, 2)), ("bad.evtx", b"not an event log"))
    assert response.status_code == 422
    assert response.json()["detail"]["file"] == "bad.evtx"


def test_a_damaged_file_makes_the_whole_partial_and_says_which_file():
    damaged = bytearray(log(1, 3))
    damaged[4096 + 700] ^= 0xFF
    body = post(("good.evtx", log(1, 2, computer="OTHER")), ("damaged.evtx", bytes(damaged))).json()
    assert body["parse"]["status"] == "partial"
    assert [item["status"] for item in body["sources"]] == ["complete", "partial"]
    assert all(item["message"].startswith("File 2: ") for item in body["parse"]["issues"])


def test_more_files_than_allowed_are_refused():
    files = [(f"{number}.evtx", b"x") for number in range(combine.MAX_FILES + 1)]
    response = post(*files)
    assert response.status_code == 400
    assert "8" in response.json()["detail"]


def test_every_file_needs_the_right_extension():
    assert post(("good.evtx", log(1, 1)), ("notes.txt", b"x")).status_code == 400


def test_a_small_file_is_not_crowded_out_by_a_large_one(monkeypatch):
    monkeypatch.setattr(combine, "MAX_EVENTS", 10)
    body = post(("large.evtx", simple_log(3, 10)), ("small.evtx", log(1, 3, computer="OTHER"))).json()
    assert [item["parsed_events"] for item in body["sources"]] == [7, 3]
    assert body["parse"]["truncation_reason"] == "event_limit_reached"


def test_the_text_budget_is_shared(monkeypatch):
    monkeypatch.setattr(combine, "MAX_NORMALIZED_CHARS", 600)
    monkeypatch.setattr(parser, "MAX_NORMALIZED_CHARS", 600)
    body = post(("a.evtx", log(1, 40, computer="PC-A")), ("b.evtx", log(1, 40, computer="PC-B"))).json()
    sizes = [
        len(e["provider"]) + len(e["channel"]) + len(e["computer"]) + len(e["summary"])
        + sum(len(k) + len(v) for k, v in e["fields"].items())
        for e in body["events"]
    ]
    assert sum(sizes) <= 600
    assert all(item["parsed_events"] > 0 for item in body["sources"])


def test_the_files_together_stay_within_the_upload_limit(monkeypatch):
    data = log(1, 2)
    monkeypatch.setattr(combine, "MAX_UPLOAD_BYTES", len(data) * 2 - 1)
    assert post(("a.evtx", data), ("b.evtx", data)).status_code == 413


def test_equal_times_keep_the_order_of_each_file():
    ids = ["1:9", "1:10", "2:2", "2:11"]
    events = [NormalizedEvent(id=item, timestamp=START) for item in reversed(ids)]
    assert [item.id for item in sorted(events, key=chronological_key)] == ids


def spooled(*parts: bytes):
    stream = tempfile.SpooledTemporaryFile(max_size=1024)  # noqa: SIM115
    files = []
    for number, data in enumerate(parts, 1):
        files.append(UploadedFile(f"{number}.evtx", stream.tell(), len(data)))
        stream.write(data)
    return stream, files


def test_a_crash_in_one_file_leaves_the_others_whole(monkeypatch):
    worker = str(Path(__file__).with_name("faulty_worker.py"))
    monkeypatch.setattr(isolation, "WORKER_COMMAND", [sys.executable, worker, "crash", "15"])
    stream, files = spooled(log(1, 5, computer="OTHER"), simple_log(chunks=3, per_chunk=10))
    outcome = run_analysis(stream, "1.evtx + 1 more", False, files=files, timeout=120)
    assert outcome.status == 200, outcome.detail
    body = json.loads(outcome.payload)
    assert [item["parsed_events"] for item in body["sources"]] == [5, 20]


def test_a_file_without_a_readable_block_leaves_the_others_whole(monkeypatch):
    worker = str(Path(__file__).with_name("faulty_worker.py"))
    monkeypatch.setattr(isolation, "WORKER_COMMAND", [sys.executable, worker, "crash", "500"])
    stream, files = spooled(log(1, 5), build_evtx([[(500, START, event(500, START))]]))
    outcome = run_analysis(stream, "x", False, files=files, timeout=120)
    # The only block of that file is left out, so the other file is still analyzed.
    assert outcome.status == 200
    assert [item["parsed_events"] for item in json.loads(outcome.payload)["sources"]] == [5, 0]


def test_a_file_that_keeps_crashing_the_parser_is_named(monkeypatch):
    worker = str(Path(__file__).with_name("faulty_worker.py"))
    monkeypatch.setattr(isolation, "WORKER_COMMAND", [sys.executable, worker, "crash", "-1"])
    stream, files = spooled(simple_log(8, 2), log(1, 1, computer="OTHER"))
    outcome = run_analysis(stream, "x", False, files=files, timeout=120)
    assert (outcome.status, outcome.detail["code"], outcome.detail["file"]) == (422, "analysis_crashed", "1.evtx")


def test_block_numbers_of_the_largest_file_fit():
    assert (main.MAX_UPLOAD_BYTES // 65_536) < 1 << CHUNK_BITS
