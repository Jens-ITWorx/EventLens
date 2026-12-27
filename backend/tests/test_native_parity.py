"""Byte-for-byte parity between the native normalizer (backend/native) and
``app.normalize.normalize_record``.

The native extension may only *speed up* parsing: for every record it
normalizes itself, the result must equal the Python normalizer's result
exactly (values, types, field order, fields-set); every other record is
deferred to Python.  These tests skip when the extension is not installed.
"""

import io
import json
import os
import random
from dataclasses import replace
from datetime import UTC
from pathlib import Path

import pytest
from evtx_builder import mixed_log, wrapped_log_with_duplicate

from app import parser
from app.normalize import event_from_native, normalize_record

native = pytest.importorskip("eventlens_native")

FIXTURE = os.environ.get("EVENTLENS_EVTX_FIXTURE")
# Optional local corpus of .evtx files (e.g. the evtx crate's samples/), never committed.
CORPUS_DIR = os.environ.get("EVENTLENS_PARITY_EVTX_DIR")
# A record timestamp the native path never uses: a native result must not depend on it.
SENTINEL_RECORD_TIME = "2001-02-03 04:05:06.000007 UTC"


def assert_identical(native_event, python_event) -> None:
    assert native_event.model_dump_json() == python_event.model_dump_json()
    assert list(native_event.fields.items()) == list(python_event.fields.items())
    assert native_event.model_fields_set == python_event.model_fields_set
    for name in type(python_event).model_fields:
        native_value, python_value = getattr(native_event, name), getattr(python_event, name)
        assert type(native_value) is type(python_value), name
        assert native_value == python_value, name
    if python_event.timestamp is not None:
        assert native_event.timestamp.tzinfo is python_event.timestamp.tzinfo is UTC


def check(text: str, record_id: int | None = None) -> bool:
    """Assert parity for one JSON text; return whether the native path handled it."""
    values = native.normalize_json(text, record_id)
    if values is None:
        return False
    python_event = normalize_record(json.loads(text), record_id=record_id, record_timestamp=SENTINEL_RECORD_TIME, record_ordinal=5)
    assert_identical(event_from_native(values), python_event)
    return True


def security(event_id=4625, **system_overrides):
    system = {
        "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing", "Guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}"}},
        "EventID": event_id,
        "Version": 0,
        "Level": 0,
        "Task": 12544,
        "Opcode": 0,
        "Keywords": "0x8010000000000000",
        "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00.123456Z"}},
        "EventRecordID": 4242,
        "Correlation": None,
        "Execution": {"#attributes": {"ProcessID": 640, "ThreadID": 712}},
        "Channel": "Security",
        "Computer": "LAB-PC.example.test",
        "Security": None,
    }
    system.update(system_overrides)
    return {"Event": {"#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}, "System": system, "EventData": {"TargetUserName": "alice", "IpAddress": "192.0.2.9", "Status": "0xc000006d", "LogonType": 3}}}


ERROR_REPORTERS = {"Application Error", "Windows Error Reporting"}

# Records from the existing normalizer tests plus the shapes evtx emits.
RECORDS = [
    security(),
    security(4624, Keywords="0x8020000000000000"),
    security(4740),
    security(4720),
    security(4732),
    security(4769, Keywords=9241386435364257792),
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}}, "EventID": 4625, "Level": 0, "Channel": "Security", "Computer": "LAB-PC", "EventRecordID": 77, "TimeCreated": {"#attributes": {"SystemTime": "2026-09-09T08:32:11.000000Z"}}}, "EventData": {"TargetUserName": "alice", "Status": "0xc000006d"}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Service Control Manager"}}, "EventID": {"#text": 7031, "#attributes": {"Qualifiers": 49152}}, "Level": 2, "Channel": "System", "Computer": "LAB-PC", "EventRecordID": 9, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00.123456Z"}}}, "EventData": {"param1": "Sync", "param2": 1, "flag": True, "none": None}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Service Control Manager"}}, "EventID": 7045, "Channel": "System", "EventRecordID": 10, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"ServiceName": "Updater", "ImagePath": "C:\\Temp\\u.exe"}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}}, "EventID": 1102, "Channel": "Security", "Computer": "LAB-PC", "EventRecordID": 11, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "UserData": {"LogFileCleared": {"SubjectUserName": "admin"}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Eventlog"}}, "EventID": 104, "Channel": "System", "EventRecordID": 12, "TimeCreated": {"#attributes": {"SystemTime": "2024-02-29T23:59:59.9Z"}}}, "UserData": {"LogFileCleared": {"Channel": "Application", "BackupPath": ""}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Application Error"}}, "EventID": 1000, "Level": 2, "Channel": "Application", "EventRecordID": 13, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"Data": ["app.exe", "1.0", ""]}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Windows Error Reporting"}}, "EventID": 1001, "Channel": "Application", "EventRecordID": 14, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"Data": ["x", "", ["nested", {"deep": [1, None]}]]}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Kernel-General"}}, "EventID": 12, "Channel": "System", "EventRecordID": 15, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Kernel-Power"}}, "EventID": 41, "Level": 1, "Channel": "System", "EventRecordID": 16, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "EventLog"}}, "EventID": 6008, "Channel": " System ", "EventRecordID": 17, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-DNS-Client"}}, "EventID": 1014, "Channel": "System", "EventRecordID": 18, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Dhcp-Client"}}, "EventID": 1001, "Channel": "Microsoft-Windows-Dhcp-Client/Admin", "EventRecordID": 19, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": {"Name": "Legacy"}, "EventID": 1, "EventRecordID": 20, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": ""}, "Name": "Fallback"}, "EventID": "0042", "Level": "Weird", "EventRecordID": "21", "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}},
    {"Event": {"System": {"Provider": "P" * 400, "EventID": "not-a-number", "Level": "weird", "Channel": "C" * 400, "Computer": "H" * 400, "EventRecordID": 22, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "UserData": {"Nested": {"List": [{"a": "x" * 5000}, [1, [2, [3]]]]}}}},
    {"Event": {"System": {"EventID": 4294967296, "Keywords": "0x8010000000000000", "EventRecordID": 23, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"huge": 10**30, **{f"k{index}": index for index in range(400)}}}},
    {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}}, "EventID": 1102, "Channel": "Security", "EventRecordID": 24, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}},
    {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}}, "EventID": 4625, "Channel": "Security", "Computer": "HOST-1", "EventRecordID": 25, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"TargetUserName": "user\u00e9\"1", "Note": "line\nbreak \u2028 \U0001f600"}}},
    {"Event": {"System": {"Provider": True, "EventID": True, "Level": True, "Channel": False, "Computer": 7, "EventRecordID": 26, "Keywords": -1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": None, "UserData": []}},
    {"Event": {"System": {"Provider": None, "Level": 9, "Keywords": "0", "EventRecordID": 27, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"": "empty key", "#attributes": {"skipped": 1}, "a": {"#attributes": {"x": 1}, "#text": "t"}}}},
]


@pytest.mark.parametrize("index", range(len(RECORDS)))
def test_known_records_match_python_exactly(index):
    text = json.dumps(RECORDS[index], ensure_ascii=False)
    for record_id in (None, 0, 31337, 2**63 - 1, 2**63, 2**64 - 1):
        check(text, record_id)
    # Compact, indented and ASCII-escaped spellings parse to the same payload.
    check(json.dumps(RECORDS[index], indent=2))
    check(json.dumps(RECORDS[index], ensure_ascii=True, separators=(",", ":")), 5)


def test_common_shapes_take_the_native_path():
    """Guard against a native normalizer that silently defers everything."""
    for payload in RECORDS[:19]:
        if payload["Event"]["System"]["Provider"].get("#attributes", {}).get("Name") not in ERROR_REPORTERS:
            assert check(json.dumps(payload), 1), payload


@pytest.mark.parametrize(
    ("provider", "event_id", "channel"),
    [
        ("Application Error", 1000, "Application"),
        ("Windows Error Reporting", 1001, "Application"),
        ("Application Hang", 1002, "Application"),
        ("Microsoft-Windows-WER-SystemErrorReporting", 1001, "System"),
        ("Microsoft-Windows-Security-Auditing", 4697, "Security"),
        ("Microsoft-Windows-Security-Auditing", 4698, "Security"),
        ("Microsoft-Windows-Security-Auditing", 4719, "Security"),
        ("Microsoft-Windows-TaskScheduler", 106, "Microsoft-Windows-TaskScheduler/Operational"),
    ],
)
def test_error_and_task_records_are_told_apart_in_python_only(provider, event_id, channel):
    payload = security(event_id, Provider={"#attributes": {"Name": provider}}, Channel=channel)
    assert native.normalize_json(json.dumps(payload), 1) is None
    payload = security(event_id + 5, Provider={"#attributes": {"Name": provider}}, Channel=channel)
    assert check(json.dumps(payload), 1)


@pytest.mark.parametrize("digits", ["3460000", "1234569", "123456789", "9", "999999999"])
def test_times_as_windows_stores_them_take_the_native_path(digits):
    moment = {"#attributes": {"SystemTime": f"2026-11-20T08:00:00.{digits}Z"}}
    assert check(json.dumps(security(TimeCreated=moment)), 1)


@pytest.mark.parametrize("event_id", [4768, 4771, 4776])
def test_domain_sign_in_checks_take_the_native_path(event_id):
    for status in ("0x0", "0x6", "0x12", "0x18", "0x25", "0xc000006a", "0xc0000071", "0xC0000224", ""):
        record = security(event_id)
        record["Event"]["EventData"] = {"TargetUserName": "alice", "Status": status}
        assert check(json.dumps(record), 1), status
    for status in ("24", "0x", "0x1_8", " 0x18", "zz"):
        record["Event"]["EventData"]["Status"] = status
        check(json.dumps(record), 1)


def test_every_defender_record_is_left_to_python():
    provider = {"#attributes": {"Name": "Microsoft-Windows-Windows Defender"}}
    channel = "Microsoft-Windows-Windows Defender/Operational"
    for event_id in (1116, 5001, 1000):
        assert native.normalize_json(json.dumps(security(event_id, Provider=provider, Channel=channel)), 1) is None


@pytest.mark.parametrize(
    "text",
    [
        '{"Event": {"System": {"EventID": 1.5, "EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20 08:00:00"}}}}}',
        '{"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-02-30T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventRecordID": 1}}}',
        '{"Event": {"System": {"Provider": {"#attributes": "x"}, "EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"Provider": "Caf\u00c9", "EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventID": " 7", "EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventID": "1_000", "EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"ratio": 0.1}}}',
        '{"Event": {"System": {"Keywords": "0x_10", "EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventRecordID": -1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}}}',
        '{"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"x": NaN}}}',
        '{"Event": "not an object"}',
        "[1, 2]",
        '{"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"x": "\\ud800"}}}',
    ],
)
def test_hard_cases_defer_to_python(text):
    assert native.normalize_json(text, None) is None


def test_duplicate_json_keys_keep_first_position_and_last_value_like_json_loads():
    text = '{"Event": {"System": {"EventRecordID": 3, "EventRecordID": 4, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {"a": "1", "b": "2", "a": "3"}}}'
    assert check(text)
    assert list(event_from_native(native.normalize_json(text)).fields.items()) == [("EventData.a", "3"), ("EventData.b", "2")]


def test_field_names_that_collide_after_truncation_match_python():
    key = "k" * 256
    pairs = ", ".join(f'"{key}{index}": "v{index}"' for index in range(12))
    text = '{"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": {' + pairs + "}}}"
    assert check(text)
    fields = event_from_native(native.normalize_json(text)).fields
    assert list(fields.values()) == [f"v{index}" for index in range(12)]


def colliding_record(key_length: int) -> str:
    """Three different paths flatten to one field key of ``key_length`` characters."""
    stem = "k" * (key_length - len("EventData.") - len("[0][0]"))
    data = {stem: [["a"]], f"{stem}[0]": ["b"], f"{stem}[0][0]": "c"}
    payload = {"Event": {"System": {"EventRecordID": 1, "TimeCreated": {"#attributes": {"SystemTime": "2026-11-20T08:00:00Z"}}}, "EventData": data}}
    return json.dumps(payload)


def test_suffix_keys_that_just_fit_match_python():
    text = colliding_record(254)  # "#2" and "#3" suffixes end exactly at 256 characters
    assert check(text)
    assert [len(key) for key in event_from_native(native.normalize_json(text)).fields] == [254, 256, 256]


def test_suffix_keys_at_the_length_limit_match_python():
    assert check(colliding_record(255))
    assert check(colliding_record(256))


# ------------------------------------------------------------- generated cases

KEYS = ["#text", "Value", "value", "#attributes", "Name", "Data", "param1", "TargetUserName", "", "a", "a#2", "x.y", "ü", "Data[0]"]
STRINGS = ["", "0", "7", "-3", "+5", "007", " 7", "0x8010000000000000", "0X20000000000000", "0x", "1e3", "true", "Security", "System", "Application", "security", " Application ", "Microsoft-Windows-Security-Auditing", "Service Control Manager", "x" * 300, "ünïcode", "line\nbreak", "\x1c\x1fSystem\x0b", "٣", "2026-11-20T08:00:00Z", "2026-11-20T08:00:00.1234567Z", "2026-11-20T08:00:00+00:00"]


def random_value(rng: random.Random, depth: int):
    roll = rng.random()
    if depth > 0 and roll < 0.18:
        return {rng.choice(KEYS): random_value(rng, depth - 1) for _ in range(rng.randint(0, 4))}
    if depth > 0 and roll < 0.30:
        return [random_value(rng, depth - 1) for _ in range(rng.randint(0, 4))]
    return rng.choice([None, True, False, 0, 1, 3, 5, 6, -1, 2**53, 2**63 - 1, 2**64 - 1, -(2**63), 1.0, 0.5, rng.choice(STRINGS), rng.choice(STRINGS)])


def random_record(rng: random.Random) -> dict:
    system = {}
    for key in ("Provider", "EventID", "Level", "Channel", "Computer", "Keywords", "EventRecordID", "TimeCreated"):
        if rng.random() < 0.85:
            system[key] = random_value(rng, 2)
    if rng.random() < 0.7:
        system["TimeCreated"] = {"#attributes": {"SystemTime": rng.choice(["2026-11-20T08:00:00Z", "2026-11-20T08:00:00.5Z", "2028-02-29T23:59:59.999999Z", "1601-01-01T00:00:00.000000Z", "garbage"])}}
    if rng.random() < 0.6:
        system["Provider"] = {"#attributes": {"Name": rng.choice(STRINGS)}}
    if rng.random() < 0.6:
        system["EventID"] = rng.choice([4625, 4624, 4740, 1102, 104, 7045, 7031, 1000, 1001, 12, 41, 6005, 4720, 4732, {"#text": 7034}, "4625"])
    if rng.random() < 0.5:
        system["Channel"] = rng.choice(["Security", "System", "Application", "Setup"])
    if rng.random() < 0.7:
        system["EventRecordID"] = rng.randint(0, 10**6)
    event = {"System": system if rng.random() < 0.95 else random_value(rng, 1)}
    for section in ("EventData", "UserData"):
        if rng.random() < 0.6:
            event[section] = random_value(rng, 18 if rng.random() < 0.1 else 4)
    return {"Event": event} if rng.random() < 0.95 else event


def test_generated_records_match_python_exactly():
    rng = random.Random(20261221)
    handled = 0
    for _ in range(6_000):
        text = json.dumps(random_record(rng), ensure_ascii=rng.random() < 0.5)
        record_id = rng.choice([None, 1, 2**63 - 1, 2**63])
        try:
            handled += check(text, record_id)
        except (AttributeError, TypeError) as exc:  # the Python normalizer raised
            assert native.normalize_json(text, record_id) is None, (text, exc)
    assert handled > 500  # the native path is exercised, not just deferred


# ----------------------------------------------------------- EVTX end to end


def evtx_files() -> list[Path]:
    files = [Path(FIXTURE)] if FIXTURE else []
    if CORPUS_DIR:
        files += sorted(Path(CORPUS_DIR).glob("*.evtx"))
    return files


def parse_both(data: bytes, monkeypatch, **limits):
    def run(native_enabled: str):
        monkeypatch.setenv("EVENTLENS_NATIVE_NORMALIZER", native_enabled)
        assert parser.native_normalizer_active() is (native_enabled == "1")
        try:
            return parser.parse_evtx_source(io.BytesIO(data), **limits)
        except (parser.EvtxParseError, parser.UnexpectedParserError) as exc:  # compared below
            return exc

    return run("1"), run("0")


def assert_same_parse(native_result, python_result) -> None:
    if isinstance(python_result, Exception):
        assert type(native_result) is type(python_result)
        return
    assert not isinstance(native_result, Exception), native_result
    assert len(native_result.events) == len(python_result.events)
    for native_event, python_event in zip(native_result.events, python_result.events, strict=True):
        assert_identical(native_event, python_event)
    # Compare all parse metadata, including missing intervals and normalized size.
    assert replace(native_result, events=[], duration_ms=0) == replace(python_result, events=[], duration_ms=0)


@pytest.mark.parametrize("damaged", [False, True])
def test_synthetic_wrapped_log_matches_python(damaged, monkeypatch):
    data = wrapped_log_with_duplicate(damaged=damaged)
    assert_same_parse(*parse_both(data, monkeypatch))
    assert_same_parse(*parse_both(data, monkeypatch, max_events=2))


def test_benchmark_mix_exercises_native_and_deferred_records(monkeypatch):
    data = mixed_log(40)
    kinds = [item[2] for item in native.NativeRecords(io.BytesIO(data), parser.MAX_RECORD_JSON_BYTES)]
    assert kinds.count(native.KIND_NORMALIZED) == 36
    assert kinds.count(native.KIND_RAW) == 4
    assert_same_parse(*parse_both(data, monkeypatch))


def test_malformed_header_is_rejected_on_both_paths(monkeypatch):
    for outcome in parse_both(b"bad", monkeypatch):
        assert isinstance(outcome, parser.EvtxParseError)


@pytest.mark.skipif(not evtx_files(), reason="needs EVENTLENS_EVTX_FIXTURE or EVENTLENS_PARITY_EVTX_DIR")
@pytest.mark.parametrize("path", evtx_files(), ids=lambda path: path.name)
def test_evtx_files_parse_identically(path, monkeypatch):
    data = path.read_bytes()
    native_result, python_result = parse_both(data, monkeypatch, max_events=100_000, max_seconds=8.0)
    if not isinstance(python_result, Exception) and python_result.truncation_reason == "parse_time_budget_reached":
        pytest.skip("the Python path hit the time budget; record counts are not comparable")
    assert_same_parse(native_result, python_result)


@pytest.mark.skipif(not evtx_files(), reason="needs EVENTLENS_EVTX_FIXTURE or EVENTLENS_PARITY_EVTX_DIR")
@pytest.mark.parametrize("path", evtx_files(), ids=lambda path: path.name)
def test_native_records_mirror_pyevtx_records(path):
    """Same records, ids, timestamps and JSON text as PyEvtxParser.records_json()."""
    data = path.read_bytes()

    def drain(iterator):
        items = []
        while True:
            try:
                item = next(iterator)
            except StopIteration:
                return items
            except (RuntimeError, OSError) as exc:  # the parser's error types (NotImplementedError included)
                return [*items, type(exc)]
            items.append(item)

    python_items = drain(iter(parser.PyEvtxParser(io.BytesIO(data), number_of_threads=1).records_json()))
    native_items = drain(iter(native.NativeRecords(io.BytesIO(data), parser.MAX_RECORD_JSON_BYTES)))
    assert len(native_items) == len(python_items)
    for ordinal, (native_item, python_item) in enumerate(zip(native_items, python_items, strict=True)):
        if isinstance(python_item, type):
            assert native_item is python_item
            continue
        record_id, timestamp, kind, value = native_item
        assert record_id == python_item["event_record_id"]
        assert timestamp == python_item["timestamp"]
        if kind == native.KIND_RAW:
            assert value == python_item["data"]
        elif kind == native.KIND_NORMALIZED:
            python_event = normalize_record(json.loads(python_item["data"]), record_id=parser._safe_record_id(record_id), record_timestamp=timestamp, record_ordinal=ordinal)
            assert_identical(event_from_native(value), python_event)
        else:
            assert len(python_item["data"].encode()) > parser.MAX_RECORD_JSON_BYTES


@pytest.mark.skipif(not FIXTURE, reason="EVENTLENS_EVTX_FIXTURE is only supplied by CI/release qualification")
def test_ci_fixture_is_normalized_natively():
    kinds = [item[2] for item in native.NativeRecords(FIXTURE, parser.MAX_RECORD_JSON_BYTES)]
    assert kinds == [native.KIND_NORMALIZED] * 7


@pytest.mark.skipif(not FIXTURE, reason="EVENTLENS_EVTX_FIXTURE is only supplied by CI/release qualification")
def test_limits_and_damaged_files_behave_identically(monkeypatch):
    data = Path(FIXTURE).read_bytes()
    assert_same_parse(*parse_both(data, monkeypatch, max_events=3))
    monkeypatch.setattr(parser, "MAX_RECORD_JSON_BYTES", 1_500)
    assert_same_parse(*parse_both(data, monkeypatch))
    monkeypatch.undo()
    rng = random.Random(7)
    variants = [data[:size] for size in (8, 4096, 4096 + 600, 4096 + 9000, len(data) - 100)]
    for _ in range(40):
        damaged = bytearray(data)
        for _ in range(rng.randint(1, 12)):
            damaged[rng.randrange(4096, len(damaged))] = rng.randrange(256)
        variants.append(bytes(damaged))
    for variant in variants:
        assert_same_parse(*parse_both(variant, monkeypatch))


def test_python_path_is_used_when_disabled_or_when_the_parser_is_substituted(monkeypatch):
    monkeypatch.setenv("EVENTLENS_NATIVE_NORMALIZER", "0")
    assert not parser.native_normalizer_active()
    monkeypatch.setenv("EVENTLENS_NATIVE_NORMALIZER", "1")
    assert parser.native_normalizer_active()
    monkeypatch.setattr(parser, "PyEvtxParser", object)
    assert not parser.native_normalizer_active()
