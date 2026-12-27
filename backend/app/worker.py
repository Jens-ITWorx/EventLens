"""Entry point of the analysis process: ``python -m app.worker``.

stdin is the upload itself (a seekable file), ``EVENTLENS_JOB`` holds the job as
JSON.  stdout carries ``C <block>`` before each block is read, so the server
knows which one was being parsed when this process dies, and at the end
``R <json>`` followed by the serialized analysis.
"""

import json
import os
import sys
from contextlib import suppress

from .analysis import AnalysisError, analyze_upload
from .combine import UploadedFile
from .parser import UnexpectedParserError

JOB_VARIABLE = "EVENTLENS_JOB"
EXIT_FAILED = 70


def _data_bytes() -> int:
    """Writable memory this process has mapped, which is what RLIMIT_DATA counts."""
    with open("/proc/self/status", encoding="ascii") as status:
        return next(int(line.split()[1]) * 1024 for line in status if line.startswith("VmData:"))


def limit_resources(memory_mb: int) -> None:
    """Refuse absurd allocations here, and be the first victim when memory still runs out."""
    try:
        import resource
    except ImportError:  # Windows: development only
        return
    with suppress(OSError, ValueError, StopIteration):
        # On top of what is mapped already: the native module's allocator
        # reserves 1 GiB of address space when it is loaded.
        limit = _data_bytes() + memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_DATA, (limit, limit))
    with suppress(OSError, ValueError):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with suppress(OSError), open("/proc/self/oom_score_adj", "w", encoding="ascii") as score:
        score.write("1000")


def main() -> int:
    job = json.loads(os.environ.pop(JOB_VARIABLE))
    output = os.fdopen(os.dup(1), "wb")

    def send(line: str) -> None:
        output.write(line.encode("ascii") + b"\n")
        output.flush()

    limit_resources(job["memory_mb"])
    payload = b""
    try:
        with os.fdopen(os.dup(0), "rb") as stream:
            payload = analyze_upload(
                job["source"],
                stream,
                job["compress"],
                skip_chunks=job["skip"],
                skip_damaged=job["skip_damaged"],
                on_chunk=lambda index: send(f"C {index}"),
                files=[UploadedFile(*file) for file in job["files"]],
            )
        header = {"status": 200, "size": len(payload)}
    except AnalysisError as exc:
        header = {"status": exc.status, "detail": exc.detail}
    except UnexpectedParserError:
        header = {
            "status": 500,
            "detail": {
                "code": "parser_internal_error",
                "message": "EVTX analysis failed unexpectedly; retry the request.",
            },
        }
    except BaseException as exc:  # noqa: BLE001 - includes Rust panics; never print record content
        print(f"EventLens analysis worker failed exception_type={type(exc).__name__}", file=sys.stderr)
        return EXIT_FAILED
    send("R " + json.dumps(header))
    output.write(payload)
    output.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
