"""Uploads are analyzed in a separate process, so no file can take the server down."""

import asyncio
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from evtx_builder import ALLOCATION_BOMB, build_evtx, event, simple_log

from app import analysis, isolation, main
from app.isolation import AnalysisCancelled, run_analysis

SLOW_PC = 120.0  # these tests are about crashes; starting processes may take long on a busy machine

START = datetime(2026, 1, 1, tzinfo=UTC)
FAULTY = str(Path(__file__).with_name("faulty_worker.py"))


def upload(data: bytes):
    stream = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)  # noqa: SIM115 - as Starlette hands it over
    stream.write(data)
    stream.seek(0)
    return stream


def faulty(monkeypatch, mode: str, record_id: int) -> None:
    monkeypatch.setattr(isolation, "WORKER_COMMAND", [sys.executable, FAULTY, mode, str(record_id)])


def body(outcome) -> dict:
    assert outcome.status == 200, outcome.detail
    return json.loads(outcome.payload)


@pytest.mark.parametrize("compress", [False, True])
def test_the_worker_returns_the_same_analysis_as_an_in_process_run(compress):
    data = simple_log(chunks=2, per_chunk=5)
    outcome = run_analysis(upload(data), "sample.evtx", compress)
    payload = outcome.payload
    if compress:
        import gzip

        payload = gzip.decompress(payload)
    in_process = json.loads(analysis.analyze_upload("sample.evtx", io.BytesIO(data)))
    result = json.loads(payload)
    result["parse"].pop("duration_ms"), in_process["parse"].pop("duration_ms")
    assert result == in_process
    assert result["source"] == "sample.evtx"


def test_a_file_name_with_special_characters_reaches_the_worker():
    outcome = run_analysis(upload(simple_log(1, 1)), 'caf\u00e9 "quoted".evtx', False)
    assert body(outcome)["source"] == 'caf\u00e9 "quoted".evtx'


@pytest.mark.parametrize("mode", ["crash", "panic"])
def test_a_crash_costs_one_block_and_the_rest_is_analyzed(monkeypatch, mode, capfd):
    faulty(monkeypatch, mode, 15)
    result = body(run_analysis(upload(simple_log(chunks=3, per_chunk=10)), "sample.evtx", False, timeout=SLOW_PC))
    assert [int(item["id"]) for item in result["events"]] == [*range(1, 11), *range(21, 31)]
    parse = result["parse"]
    assert (parse["status"], parse["expected_records"], parse["missing_records"]) == ("partial", 30, 10)
    assert "chunk_skipped" in parse["issue_counts"]
    assert "private record content" not in capfd.readouterr().err


def test_a_file_that_keeps_crashing_the_parser_is_rejected(monkeypatch):
    faulty(monkeypatch, "crash", -1)
    outcome = run_analysis(upload(simple_log(chunks=8, per_chunk=2)), "sample.evtx", False, timeout=SLOW_PC)
    assert outcome.status == 422
    assert outcome.detail["code"] == "analysis_crashed"


def test_a_hanging_analysis_is_stopped(monkeypatch):
    faulty(monkeypatch, "hang", 1)
    started = time.monotonic()
    outcome = run_analysis(upload(simple_log(1, 2)), "sample.evtx", False, timeout=4)
    assert time.monotonic() - started < 15
    assert outcome.status == 422
    assert outcome.detail["code"] == "analysis_timeout"


def test_a_cancelled_analysis_stops_its_process(monkeypatch):
    faulty(monkeypatch, "hang", 1)
    cancelled = threading.Event()
    threading.Timer(1.0, cancelled.set).start()
    started = time.monotonic()
    with pytest.raises(AnalysisCancelled):
        run_analysis(upload(simple_log(1, 2)), "sample.evtx", False, cancelled=cancelled)
    assert time.monotonic() - started < 15


def test_a_record_that_claims_absurd_memory_does_not_end_the_analysis():
    """Depending on the free memory the parser aborts or rejects the record; both must end well."""
    chunks = [
        [(1, START, event(1, START)), (2, START, event(2, START))],
        [(3, START, ALLOCATION_BOMB), (4, START, event(4, START))],
    ]
    parse = body(run_analysis(upload(build_evtx(chunks)), "sample.evtx", False))["parse"]
    assert parse["status"] == "partial"
    assert parse["expected_records"] == 4
    assert parse["parsed_events"] >= 2
    assert parse["missing_records"] == 4 - parse["parsed_events"]


def test_a_rejected_file_keeps_its_explanation():
    outcome = run_analysis(upload(b"not an evtx file"), "sample.evtx", False)
    assert outcome.status == 422
    assert outcome.detail["code"] == "parser_rejected_input"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX resource limits")
def test_the_worker_may_use_its_memory_budget_and_no_more():
    probe = """
from app import worker
worker.limit_resources(300)
print(open("/proc/self/oom_score_adj").read().strip())
print(len(bytearray(200 << 20)) >> 20)
try:
    bytearray(400 << 20)
except MemoryError:
    print("refused")
"""
    result = subprocess.run(
        [sys.executable, "-c", probe], cwd=isolation.BACKEND_DIR, capture_output=True, text=True, check=False
    )
    assert result.stdout.split() == ["1000", "200", "refused"], result.stderr


def test_the_server_answers_the_next_upload_after_a_crash(monkeypatch):
    async def scenario():
        transport = httpx.ASGITransport(app=main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            files = {"file": ("a.evtx", simple_log(1, 3), "application/octet-stream")}
            faulty(monkeypatch, "crash", -1)
            first = await client.post("/api/analyze", files=files)
            monkeypatch.undo()
            return first, await client.post("/api/analyze", files=files)

    first, second = asyncio.run(scenario())
    assert (first.status_code, first.json()["detail"]["code"]) == (422, "analysis_crashed")
    assert first.headers["cache-control"] == "no-store"
    assert (second.status_code, second.json()["parse"]["parsed_events"]) == (200, 3)


def test_the_server_never_scans_the_file_itself(monkeypatch):
    """A scan in the server process has no deadline; the last attempt leaves that to the worker."""
    jobs = []

    def crashing(_upload, job, _deadline, _cancelled):
        jobs.append(job)
        return isolation._Attempt(last_chunk=len(jobs))

    monkeypatch.setattr(isolation, "_run_once", crashing)
    outcome = run_analysis(upload(simple_log(chunks=1, per_chunk=1)), "a.evtx", False)
    assert outcome.detail["code"] == "analysis_crashed"
    assert not hasattr(isolation, "scan_layout")
    assert [job["skip_damaged"] for job in jobs] == [False, False, True]
