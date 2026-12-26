"""Compare the Python and native normalizers.

Run from backend/ with the extension installed:

    python native/bench.py                      # 100,000 synthetic Security records
    python native/bench.py path/to/file.evtx    # plus end-to-end parses of real files
    python native/bench.py --batches            # synthetic EVTX only, production limits, wall p95

The synthetic part times only "JSON text -> NormalizedEvent" (the work the
extension replaces).  The EVTX part times parse_evtx_source end to end with
the parser time budget lifted, then correlation of the result. Both paths run in
interleaved rounds (BENCH_ROUNDS, default 5); times are median CPU seconds of
this process and the speedup is the median per-round ratio.  BENCH_PAUSE_GC=1
pauses Python's cyclic garbage collector while timing.
"""

import gc
import io
import json
import math
import os
import statistics
import sys
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import parser
from app.correlate import correlate_with_campaigns
from app.normalize import event_from_native, normalize_record

USERS = [f"user{index}" for index in range(50)]
# BENCH_PAUSE_GC=1 times every step with Python's cyclic GC paused.  Events
# are acyclic, so the GC only rescans the growing list of live events.
PAUSE_GC = os.environ.get("BENCH_PAUSE_GC") == "1"
ROUNDS = int(os.environ.get("BENCH_ROUNDS", "5"))


def synthetic_records(count: int) -> list[str]:
    records = []
    for index in range(count):
        event_id = (4625, 4624, 4672, 4688, 4634)[index % 5]
        payload = {
            "Event": {
                "#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
                "System": {
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing", "Guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}"}},
                    "EventID": event_id,
                    "Version": 0,
                    "Level": 0,
                    "Task": 12544,
                    "Opcode": 0,
                    "Keywords": "0x8010000000000000" if event_id == 4625 else "0x8020000000000000",
                    "TimeCreated": {"#attributes": {"SystemTime": f"2026-11-20T08:{index // 60 % 60:02d}:{index % 60:02d}.{index % 1_000_000:06d}Z"}},
                    "EventRecordID": index + 1,
                    "Correlation": {"#attributes": {"ActivityID": "{0e5f4bd6-0000-0000-0000-000000000000}"}},
                    "Execution": {"#attributes": {"ProcessID": 640, "ThreadID": 712}},
                    "Channel": "Security",
                    "Computer": f"HOST-{index % 7}.example.test",
                    "Security": None,
                },
                "EventData": {
                    "SubjectUserSid": "S-1-5-18",
                    "SubjectUserName": "HOST$",
                    "SubjectDomainName": "EXAMPLE",
                    "SubjectLogonId": "0x3e7",
                    "TargetUserSid": "S-1-0-0",
                    "TargetUserName": USERS[index % 50],
                    "TargetDomainName": "EXAMPLE",
                    "Status": "0xc000006d",
                    "FailureReason": "%%2313",
                    "SubStatus": "0xc000006a",
                    "LogonType": 3,
                    "LogonProcessName": "NtLmSsp ",
                    "AuthenticationPackageName": "NTLM",
                    "WorkstationName": "ATTACKER",
                    "TransmittedServices": "-",
                    "LmPackageName": "-",
                    "KeyLength": 0,
                    "ProcessId": "0x0",
                    "ProcessName": "-",
                    "IpAddress": f"192.0.2.{index % 250}",
                    "IpPort": str(40_000 + index % 20_000),
                },
            }
        }
        # Same shape as evtx's default (indented) rendering.
        records.append(json.dumps(payload, indent=2, ensure_ascii=False))
    return records


def timed(function) -> tuple[float, object]:
    """CPU seconds of one call: steadier than wall time on a shared host."""
    gc.collect()
    if PAUSE_GC:
        gc.disable()
    try:
        started = time.process_time()
        result = function()
        return time.process_time() - started, result
    finally:
        gc.enable()


def compare(python_function, native_function, rounds: int = ROUNDS):
    """Interleave the two paths so load changes on the host hit both alike.

    Returns the median Python and native times, the median per-round ratio
    and the last results of both.
    """
    python_times, native_times, ratios = [], [], []
    python_result = native_result = None
    for _ in range(rounds):
        python_seconds, python_result = timed(python_function)
        native_seconds, native_result = timed(native_function)
        python_times.append(python_seconds)
        native_times.append(native_seconds)
        ratios.append(python_seconds / native_seconds)
    return (
        statistics.median(python_times),
        statistics.median(native_times),
        statistics.median(ratios),
        python_result,
        native_result,
    )


def bench_synthetic(count: int = 100_000) -> None:
    import eventlens_native as native

    texts = synthetic_records(count)

    def python_path():
        return [normalize_record(json.loads(text), record_id=None, record_timestamp=None, record_ordinal=i) for i, text in enumerate(texts)]

    def native_path():
        return [event_from_native(native.normalize_json(text)) for text in texts]

    python_seconds, native_seconds, ratio, python_events, native_events = compare(python_path, native_path)
    assert [e.model_dump_json() for e in native_events] == [e.model_dump_json() for e in python_events]
    correlate_seconds, _ = timed(lambda: correlate_with_campaigns(python_events))
    print(f"synthetic Security records: {count:,}")
    print(f"  normalize (json.loads + normalize_record): {python_seconds:6.2f} s")
    print(f"  normalize (native, incl. NormalizedEvent):  {native_seconds:6.2f} s  -> {ratio:4.1f}x")
    print(f"  correlate (unchanged):                      {correlate_seconds:6.2f} s")


def bench_evtx(path: Path) -> None:
    import eventlens_native as native

    data = path.read_bytes()
    parser.MAX_PARSE_SECONDS = 600.0  # measure the whole file, not the budget

    def run(flag: str):
        os.environ["EVENTLENS_NATIVE_NORMALIZER"] = flag
        return parser.parse_evtx_source(io.BytesIO(data), max_events=100_000, max_seconds=600.0)

    python_seconds, native_seconds, ratio, python_result, native_result = compare(lambda: run("0"), lambda: run("1"))
    assert [e.model_dump_json() for e in native_result.events] == [e.model_dump_json() for e in python_result.events]
    assert native_result.issues == python_result.issues
    deferred = sum(1 for item in native.NativeRecords(io.BytesIO(data), parser.MAX_RECORD_JSON_BYTES) if item[2] != native.KIND_NORMALIZED)
    correlate_seconds, _ = timed(lambda: correlate_with_campaigns(python_result.events))
    events = len(python_result.events)
    print(f"{path.name}: {len(data) / 2**20:.1f} MiB, {events:,} events, {deferred:,} deferred to Python")
    print(f"  parse_evtx_source, Python normalizer: {python_seconds:6.2f} s ({events / python_seconds:,.0f} events/s)")
    print(f"  parse_evtx_source, native normalizer: {native_seconds:6.2f} s ({events / native_seconds:,.0f} events/s) -> {ratio:4.1f}x")
    print(f"  correlate (unchanged):                {correlate_seconds:6.2f} s")


def p95(samples: list[float]) -> float:
    """Nearest rank, without interpolating between slow batches."""
    return sorted(samples)[math.ceil(0.95 * len(samples)) - 1]


def bench_batch(data: bytes, count: int, rounds: int) -> None:
    """Time one parse per sample. Verify every output outside the timed interval."""
    wall = {"0": [], "1": []}
    cpu = {"0": [], "1": []}
    reference = None
    for pair in range(-2, rounds):
        for flag in ("01" if pair % 2 == 0 else "10"):
            gc.collect()
            with patch.dict(os.environ, EVENTLENS_NATIVE_NORMALIZER=flag):
                if parser.native_normalizer_active() != (flag == "1"):
                    raise RuntimeError("Requested normalizer unavailable")
                started = time.perf_counter()
                cpu_start = time.process_time()
                result = parser.parse_evtx_bytes(data)
                cpu_seconds = time.process_time() - cpu_start
                seconds = time.perf_counter() - started
            if result.status != "complete" or len(result.events) != count or result.issues:
                raise RuntimeError(f"Incomplete batch: {result.status}, {result.truncation_reason}")
            output = (
                replace(result, events=[], duration_ms=0),
                [event.model_dump_json() for event in result.events],
            )
            if reference is None:
                reference = output
            elif reference != output:
                raise RuntimeError("Batch output differs from Python reference")
            del result, output
            if pair >= 0:
                wall[flag].append(seconds)
                cpu[flag].append(cpu_seconds)

    print(f"{count:,} events, {len(data) / 2**20:.1f} MiB, {rounds} pairs after 2 warmups, 0 errors")
    for flag, name in (("0", "Python"), ("1", "native")):
        median = statistics.median(wall[flag])
        print(
            f"  {name}: wall median {median:.4f} s, p95 {p95(wall[flag]):.4f} s, "
            f"median CPU {statistics.median(cpu[flag]):.4f} s, {count / median:,.0f} events/s"
        )
    ratios = [a / b for a, b in zip(wall["0"], wall["1"], strict=True)]
    print(f"  paired wall speedup {statistics.median(ratios):.2f}x, p95 ratio {p95(wall['0']) / p95(wall['1']):.2f}x")


def bench_batches() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
    from evtx_builder import mixed_log

    rounds = int(os.environ.get("BENCH_ROUNDS", "40"))
    if rounds < 20 or PAUSE_GC:
        raise SystemExit("Batch p95 needs BENCH_ROUNDS >= 20 and normal GC")
    for count in (40, 2_000, 20_000):
        bench_batch(mixed_log(count), count, rounds)


if __name__ == "__main__":
    with patch.dict(os.environ, EVENTLENS_NATIVE_NORMALIZER="1"):
        if not parser.native_normalizer_active():
            raise SystemExit("The eventlens_native extension is required for comparison")
    if "--batches" in sys.argv[1:]:
        if sys.argv[1:] != ["--batches"]:
            raise SystemExit("--batches accepts no files or other arguments")
        bench_batches()
        sys.exit(0)
    print(f"cyclic GC {'paused' if PAUSE_GC else 'enabled'}; medians of {ROUNDS} interleaved rounds, CPU seconds")
    bench_synthetic()
    for argument in sys.argv[1:]:
        bench_evtx(Path(argument))
