"""Windows Error Reporting 1001 covers far more than crashes; only real crashes may be called one."""

from datetime import UTC, datetime, timedelta

import pytest

from app.correlate import correlate
from app.normalize import normalize_record

START = datetime(2026, 1, 1, tzinfo=UTC)


def record(provider, event_id, data, *, channel="Application", level=4, number=1, seconds=0):
    return normalize_record(
        {
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": provider}},
                    "EventID": event_id,
                    "Level": level,
                    "Channel": channel,
                    "Computer": "LAB-PC",
                    "EventRecordID": number,
                    "TimeCreated": {"#attributes": {"SystemTime": (START + timedelta(seconds=seconds)).isoformat()}},
                },
                "EventData": data,
            }
        }
    )


def report(kind, first_parameter="notepad.exe", *, named=True, **options):
    """A WER 1001 record as Windows 11 (named) or older versions (unnamed) write it."""
    if named:
        data = {"Bucket": "123", "BucketType": "5", "EventName": kind, "Response": "Not available", "CabId": "0"}
        data["P1"] = first_parameter
    else:
        data = {"Data": {"#text": ["123", "5", kind, "Not available", "0", first_parameter, "1.0"]}}
    return record("Windows Error Reporting", 1001, data, **options)


@pytest.mark.parametrize("named", [True, False], ids=["named", "unnamed"])
@pytest.mark.parametrize("kind", ["APPCRASH", "BEX", "BEX64", "CLR20r3", "InPageError", "MoAppCrash"])
def test_a_crash_report_names_the_program(kind, named):
    event = report(kind, named=named)
    assert event.category == "crash"
    assert event.summary == "Crash report for notepad.exe"
    [incident] = correlate([event])
    assert incident.rule_id == "windows.crash.application-report"
    assert incident.title == "Crash report recorded: notepad.exe"


@pytest.mark.parametrize("named", [True, False], ids=["named", "unnamed"])
def test_a_crash_and_its_report_form_one_incident_per_program(named):
    crash = {"AppName": "notepad.exe"} if named else {"Data": {"#text": ["notepad.exe", "1.0"]}}
    events = [
        record("Application Error", 1000, crash, level=2, number=1),
        report("APPCRASH", named=named, number=2, seconds=5),
        report("APPCRASH", "calc.exe", named=named, number=3, seconds=6),
    ]
    assert events[0].summary == "notepad.exe crashed"
    incidents = {tuple(item.evidence_event_ids): item.title for item in correlate(events)}
    assert incidents == {
        ("1", "2"): "Application crash and reporting sequence: notepad.exe",
        ("3",): "Crash report recorded: calc.exe",
    }


@pytest.mark.parametrize("kind", ["crashpad_log", "StoreAgentInstallFailure1", "CbsPackageServicingFailure2", "RADAR_PRE_LEAK_64", "MpTelemetry", "PowerShell"])
@pytest.mark.parametrize("named", [True, False], ids=["named", "unnamed"])
def test_a_report_that_is_no_crash_does_not_become_an_incident(kind, named):
    event = report(kind, named=named)
    assert event.category == "application"
    assert event.summary == f"Windows Error Reporting: {kind}"
    assert correlate([event]) == []


@pytest.mark.parametrize("named", [True, False], ids=["named", "unnamed"])
def test_a_hanging_program_is_a_warning_not_a_crash(named):
    hang = {"AppName": "explorer.exe"} if named else {"Data": {"#text": ["explorer.exe", "10.0"]}}
    events = [
        record("Application Hang", 1002, hang, level=2, number=1),
        report("AppHangB1", "explorer.exe", named=named, number=2, seconds=3),
    ]
    assert [event.category for event in events] == ["application", "application"]
    assert [event.summary for event in events] == ["explorer.exe stopped responding", "Hang report for explorer.exe"]
    [incident] = correlate(events)
    assert (incident.rule_id, incident.severity) == ("windows.application.hang", "warning")
    assert incident.title == "Program stopped responding: explorer.exe"
    assert incident.evidence_event_ids == ["1", "2"]


def test_a_blue_screen_report_is_a_system_incident_with_its_code():
    [incident] = correlate([report("BlueScreen", "9f")])
    assert (incident.rule_id, incident.category, incident.severity) == ("windows.system.bugcheck", "system", "critical")
    assert incident.title == "Blue screen recorded: 9f"
    assert "may be later" in incident.reasons[0]


def test_the_system_log_bugcheck_record_uses_the_same_rule():
    data = {"param1": "0x0000009f (0x0000000000000003, 0xffffe00000000000)", "param2": "C:\\Windows\\MEMORY.DMP"}
    event = record("Microsoft-Windows-WER-SystemErrorReporting", 1001, data, channel="System", level=2)
    assert event.category == "system"
    assert event.summary == "Blue screen recorded (code 9f)"
    [incident] = correlate([event])
    assert (incident.rule_id, incident.title) == ("windows.system.bugcheck", "Blue screen recorded: 9f")


def test_a_live_kernel_report_is_not_called_a_crash():
    [incident] = correlate([report("LiveKernelEvent", "141")])
    assert (incident.rule_id, incident.category, incident.severity) == ("windows.system.live-kernel", "system", "warning")
    assert incident.title == "Kernel error report without a restart: 141"


def test_reports_of_different_kinds_never_share_a_verdict():
    """The kind of report is part of what a rule decides on, not only provider and event ID."""
    events = [report(kind, number=index, seconds=index) for index, kind in enumerate(["crashpad_log", "APPCRASH", "PowerShell", "BlueScreen"], 1)]
    assert {item.rule_id: item.evidence_event_ids for item in correlate(events)} == {
        "windows.crash.application-report": ["2"],
        "windows.system.bugcheck": ["4"],
    }


def test_a_report_without_a_kind_keeps_the_crash_rule():
    event = record("Windows Error Reporting", 1001, {"process": "demo.exe"})
    assert event.category == "crash"
    assert event.summary == "Crash report recorded"
