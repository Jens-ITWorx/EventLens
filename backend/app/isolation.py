"""Run one analysis in its own process, with a time and a memory limit.

A damaged EVTX file can make the native parser abort or loop.  That ends the
worker process, never the server.  The worker reports which 64 KiB block it is
reading, so after a crash the analysis is repeated without that block.
"""

import json
import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .combine import CHUNK_BITS, Section, UploadedFile, split_block
from .layout import scan_layout
from .worker import JOB_VARIABLE

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[1]
WORKER_COMMAND = [sys.executable, "-m", "app.worker"]
MAX_ATTEMPTS = 3
POLL_SECONDS = 0.25


def bounded_env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return min(max(value, minimum), maximum)


# Together with the wait for a free slot this stays below the 60 s after which
# a reverse proxy commonly gives up on a request.
ANALYSIS_TIMEOUT_SECONDS = bounded_env_int("EVENTLENS_ANALYSIS_TIMEOUT", 35, 10, 600)
ANALYSIS_MEMORY_MB = bounded_env_int("EVENTLENS_ANALYSIS_MEMORY_MB", 768, 256, 8192)


class AnalysisCancelled(Exception):
    """The client went away; nobody is waiting for the result."""


@dataclass(frozen=True)
class AnalysisOutcome:
    status: int
    payload: bytes = b""
    detail: Any = None


@dataclass
class _Attempt:
    outcome: AnalysisOutcome | None = None
    last_chunk: int = -1
    timed_out: bool = False


def _rejected(code: str, message: str, **extra: str) -> AnalysisOutcome:
    return AnalysisOutcome(422, detail={"code": code, "message": message, **extra})


def _run_once(stream: BinaryIO, job: dict, deadline: float, cancelled: threading.Event | None) -> _Attempt:
    attempt = _Attempt()
    stream.seek(0)
    process = subprocess.Popen(
        WORKER_COMMAND,
        cwd=BACKEND_DIR,
        # Looking for pydantic plugins would make every start slower; there are none.
        env={**os.environ, "PYDANTIC_DISABLE_PLUGINS": "__all__", JOB_VARIABLE: json.dumps(job)},
        stdin=stream,
        stdout=subprocess.PIPE,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    finished = threading.Event()

    def supervise() -> None:
        while not finished.wait(POLL_SECONDS):
            attempt.timed_out = time.monotonic() > deadline
            if attempt.timed_out or (cancelled is not None and cancelled.is_set()):
                process.kill()
                return

    supervisor = threading.Thread(target=supervise, daemon=True)
    supervisor.start()
    try:
        with process:
            for line in process.stdout:
                kind, _, value = line.rstrip(b"\r\n").partition(b" ")
                if kind == b"C":
                    attempt.last_chunk = int(value)
                elif kind == b"R":
                    header = json.loads(value)
                    payload = process.stdout.read()
                    if len(payload) == header.get("size", 0):
                        attempt.outcome = AnalysisOutcome(header["status"], payload, header.get("detail"))
                    break
    finally:
        process.kill()
        finished.set()
        supervisor.join()
    return attempt


def run_analysis(
    upload: BinaryIO,
    source: str,
    compress: bool,
    *,
    files: list[UploadedFile] | None = None,
    timeout: float | None = None,
    cancelled: threading.Event | None = None,
) -> AnalysisOutcome:
    """Analyze ``upload`` and return what to answer.  Blocks; call it from a thread."""
    deadline = time.monotonic() + (ANALYSIS_TIMEOUT_SECONDS if timeout is None else timeout)
    if hasattr(upload, "rollover"):
        upload.rollover()  # the worker needs a real file, also for a small upload
    upload.flush()
    files = files or []
    skip: set[int] = set()
    for number in range(1, MAX_ATTEMPTS + 1):
        job = {
            "source": source,
            "files": files,
            "compress": compress,
            "skip": sorted(skip),
            "memory_mb": ANALYSIS_MEMORY_MB,
        }
        attempt = _run_once(upload, job, deadline, cancelled)
        if cancelled is not None and cancelled.is_set():
            raise AnalysisCancelled
        if attempt.outcome is not None:
            if skip and attempt.outcome.status == 422:
                break  # nothing readable is left once the crashing blocks are out
            return attempt.outcome
        logger.error(
            "EVTX analysis process ended without a result attempt=%d timed_out=%s block=%d",
            number,
            attempt.timed_out,
            attempt.last_chunk,
        )
        if attempt.timed_out:
            return _rejected("analysis_timeout", "The analysis took too long and was stopped.")
        if attempt.last_chunk < 0:
            break  # not the fault of one block, so leaving one out does not help
        skip.add(attempt.last_chunk)
        if number == MAX_ATTEMPTS - 1:  # last try: leave out everything that is known to be damaged
            parts = [Section(upload, file.offset, file.size) for file in files] or [upload]
            for index, part in enumerate(parts):
                layout = scan_layout(part)
                if layout is not None:
                    skip.update(index << CHUNK_BITS | chunk.index for chunk in layout.unverified)
    message = "This file crashes the EVTX parser, also without its damaged parts."
    if len(files) > 1 and attempt.last_chunk >= 0:
        return _rejected("analysis_crashed", message, file=files[split_block(attempt.last_chunk)[0]].name)
    return _rejected("analysis_crashed", message)
