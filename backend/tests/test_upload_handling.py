"""Slow, concurrent, cancelled and unstorable uploads each get a fitting answer and give their slot back."""

import asyncio
import errno
import json
import threading
import time
import traceback

import httpx
import pytest
from evtx_builder import simple_log
from starlette.datastructures import UploadFile

from app import main
from app.isolation import AnalysisCancelled, AnalysisOutcome

BOUNDARY = b"XBOUNDARYX"
HEAD = (
    b"--" + BOUNDARY + b'\r\nContent-Disposition: form-data; name="file"; filename="a.evtx"\r\n'
    b"Content-Type: application/octet-stream\r\n\r\n"
)
TAIL = b"\r\n--" + BOUNDARY + b"--\r\n"


async def call(app, parts, *, then_leave=False, read_pause=0.0):
    """Send one upload as raw ASGI messages; ``parts`` holds body chunks and pauses in seconds."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "path": "/api/analyze",
        "raw_path": b"/api/analyze",
        "query_string": b"",
        "root_path": "",
        "scheme": "http",
        "client": ("127.0.0.1", 1),
        "server": ("testserver", 80),
        "headers": [(b"host", b"testserver"), (b"content-type", b"multipart/form-data; boundary=" + BOUNDARY)],
    }
    queue = iter(parts)
    sent: list[dict] = []

    async def receive():
        for part in queue:
            if isinstance(part, bytes):
                return {"type": "http.request", "body": part, "more_body": part != TAIL}
            await asyncio.sleep(part)
        if then_leave:
            return {"type": "http.disconnect"}
        await asyncio.sleep(3600)

    async def send(message):
        if message["type"] == "http.response.body":
            await asyncio.sleep(read_pause)
        sent.append(message)

    started = time.monotonic()
    await app(scope, receive, send)
    status = next((message["status"] for message in sent if message["type"] == "http.response.start"), None)
    body = b"".join(message.get("body", b"") for message in sent)
    return status, body, time.monotonic() - started


def code(body: bytes) -> str:
    return json.loads(body)["detail"]["code"]


def limited(**seconds):
    return main.RequestBodyLimitMiddleware(main.app, main.MAX_REQUEST_BYTES, **seconds)


def test_a_stalled_upload_is_ended_and_releases_its_slot():
    status, body, seconds = asyncio.run(call(limited(idle_seconds=0.3), [HEAD, b"ElfFile", 3600]))
    assert (status, code(body)) == (408, "upload_timeout")
    assert seconds < 5
    assert main._parse_inflight == 0


def test_an_upload_that_only_drips_is_ended_after_its_total_time():
    drip = [part for _ in range(200) for part in (b"x", 0.05)]
    status, body, seconds = asyncio.run(call(limited(idle_seconds=2, total_seconds=0.5), [HEAD, *drip, TAIL]))
    assert (status, code(body)) == (408, "upload_timeout")
    assert seconds < 5


def test_an_upload_below_the_minimum_speed_gives_its_slot_back_early():
    drip = [part for _ in range(200) for part in (b"x", 0.05)]
    middleware = limited(idle_seconds=0.5, total_seconds=60, bytes_per_second=1_000)
    status, body, seconds = asyncio.run(call(middleware, [HEAD, *drip, TAIL]))
    assert (status, code(body)) == (408, "upload_timeout")
    assert seconds < 3


def answer(monkeypatch, payload):
    monkeypatch.setattr(main, "run_analysis", lambda *_args, **_options: AnalysisOutcome(200, payload))


def test_an_answer_is_sent_in_pieces(monkeypatch):
    payload = bytes(range(256)) * 4_096
    answer(monkeypatch, payload)
    status, body, _ = asyncio.run(call(main.app, [HEAD, b"x", TAIL]))
    assert (status, body) == (200, payload)
    assert main._answers_being_sent == 0


def test_a_client_that_hardly_reads_the_answer_is_disconnected(monkeypatch):
    answer(monkeypatch, bytes(1024 * 1024))
    monkeypatch.setattr(main, "SEND_GRACE_SECONDS", 0.2)
    monkeypatch.setattr(main, "SEND_BYTES_PER_SECOND", 100 * 1024 * 1024)
    started = time.monotonic()
    with pytest.raises(BaseException) as failure:
        asyncio.run(call(main.app, [HEAD, b"x", TAIL], read_pause=5))
    assert "too slowly" in "".join(traceback.format_exception(failure.value))
    assert time.monotonic() - started < 4
    assert main._answers_being_sent == 0


def test_answers_that_are_still_being_read_are_bounded(monkeypatch):
    monkeypatch.setattr(main, "_answers_being_sent", main.MAX_ANSWERS_BEING_SENT)
    status, body, _ = asyncio.run(call(main.app, [HEAD, b"x", TAIL]))
    assert (status, code(body)) == (503, "parse_capacity_exceeded")


def test_a_slow_but_steady_upload_is_accepted():
    data = simple_log(1, 2)
    parts = [HEAD, data[:1000], 0.1, data[1000:], 0.1, TAIL]
    status, body, _ = asyncio.run(call(limited(idle_seconds=5), parts))
    assert status == 200, body


def test_waiting_for_the_analysis_is_not_mistaken_for_a_stalled_upload(monkeypatch):
    def slow(*_args, **_options):
        time.sleep(0.8)
        return AnalysisOutcome(200, b"{}")

    monkeypatch.setattr(main, "run_analysis", slow)
    status, _, _ = asyncio.run(call(limited(idle_seconds=0.3), [HEAD, b"x", TAIL]))
    assert status == 200


def test_a_second_upload_waits_for_its_turn(monkeypatch):
    def slow(*_args, **_options):
        time.sleep(1.0)
        return AnalysisOutcome(200, b"{}")

    monkeypatch.setattr(main, "run_analysis", slow)

    async def scenario():
        return await asyncio.gather(*(call(main.app, [HEAD, b"x", TAIL]) for _ in range(2)))

    first, second = asyncio.run(scenario())
    assert (first[0], second[0]) == (200, 200)


def test_a_full_disk_is_reported_as_a_storage_problem(monkeypatch, caplog):
    async def no_space(self, _data):
        raise OSError(errno.ENOSPC, "No space left on device", "/tmp/private-name")

    monkeypatch.setattr(UploadFile, "write", no_space)
    status, body, _ = asyncio.run(call(main.app, [HEAD, b"x", TAIL]))
    assert (status, code(body)) == (507, "upload_storage_failed")
    assert "private-name" not in caplog.text
    assert main._parse_inflight == 0


def test_an_analysis_stops_when_the_client_leaves(monkeypatch):
    stopped = threading.Event()

    def until_cancelled(*_args, cancelled, **_options):
        if cancelled.wait(5):
            stopped.set()
        raise AnalysisCancelled

    monkeypatch.setattr(main, "run_analysis", until_cancelled)
    _, _, seconds = asyncio.run(call(main.app, [HEAD, b"x", TAIL, 0.2], then_leave=True))
    assert stopped.is_set()
    assert seconds < 4
    assert main._parse_inflight == 0


def test_a_client_that_leaves_during_the_upload_causes_no_server_error():
    status, _, _ = asyncio.run(call(main.app, [HEAD, b"x"], then_leave=True))
    assert status != 500
    assert main._parse_inflight == 0


@pytest.mark.parametrize("size", [0, 5_000])
def test_a_later_upload_still_works(size):
    async def send():
        transport = httpx.ASGITransport(app=main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/api/analyze", files={"file": ("a.evtx", simple_log(1, 2) + bytes(size))})

    assert asyncio.run(send()).status_code == 200
