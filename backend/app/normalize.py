import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Literal

from .models import AuditOutcome, Category, NormalizedEvent, TimestampSource

ReportKind = Literal["crash", "hang", "bugcheck", "live-kernel", "other"]

AUTH_EVENT_IDS = {4624, 4625, 4634, 4647, 4648, 4672, 4740, 4768, 4769, 4771, 4776}
ACCOUNT_CHANGE_EVENT_IDS = {4720, 4728, 4732, 4756}
TASK_REGISTERED_AUDIT = 4698
SERVICE_INSTALLED_AUDIT = 4697
AUDIT_POLICY_CHANGED = 4719
AUDIT_FAILURE_KEYWORD = 0x0010_0000_0000_0000
AUDIT_SUCCESS_KEYWORD = 0x0020_0000_0000_0000
LEVELS = {0: "information", 1: "critical", 2: "error", 3: "warning", 4: "information", 5: "verbose"}
MAX_EVENT_ID = 4_294_967_295
MAX_RECORD_ID = 9_223_372_036_854_775_807
MAX_FIELDS = 200
MAX_FIELD_KEY_CHARS = 256
MAX_FIELD_VALUE_CHARS = 1000
MAX_NESTING_DEPTH = 16
MAX_PROVIDER_CHARS = 256
MAX_CHANNEL_CHARS = 256
MAX_COMPUTER_CHARS = 256
MAX_SUMMARY_CHARS = 512


def _bounded_text(value: Any, limit: int, fallback: str = "") -> str:
    if value is None:
        return fallback
    return str(value)[:limit]


def _attributes(value: Any) -> dict[str, Any]:
    return value.get("#attributes", {}) if isinstance(value, dict) else {}


def _scalar(value: Any) -> Any:
    if isinstance(value, dict):
        for key in ("#text", "Value", "value"):
            if key in value:
                return value[key]
    return value


def _integer(value: Any, minimum: int = 0, maximum: int = MAX_RECORD_ID) -> int | None:
    value = _scalar(value)
    if isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if minimum <= parsed <= maximum else None


def _coerce_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _timestamp(system: dict[str, Any], fallback: Any) -> tuple[datetime | None, TimestampSource]:
    event_raw = _attributes(system.get("TimeCreated")).get("SystemTime")
    if event_raw is not None:
        parsed = _coerce_timestamp(event_raw)
        if parsed is not None:
            return parsed, "event"
        record_parsed = _coerce_timestamp(fallback)
        return (record_parsed, "record" if record_parsed is not None else "invalid")
    if fallback is not None:
        record_parsed = _coerce_timestamp(fallback)
        return (record_parsed, "record" if record_parsed is not None else "invalid")
    return None, "missing"


def _provider(system: dict[str, Any]) -> str:
    value = system.get("Provider")
    if isinstance(value, dict):
        return _bounded_text(_attributes(value).get("Name") or value.get("Name"), MAX_PROVIDER_CHARS, "Unknown provider")
    return _bounded_text(value, MAX_PROVIDER_CHARS, "Unknown provider")


def _outcome(system: dict[str, Any]) -> AuditOutcome | None:
    raw = _scalar(system.get("Keywords"))
    if raw is None or isinstance(raw, bool):
        return None
    try:
        value = int(raw, 0) if isinstance(raw, str) else int(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if value & AUDIT_FAILURE_KEYWORD:
        return "failure"
    if value & AUDIT_SUCCESS_KEYWORD:
        return "success"
    return None


def _store_field(output: dict[str, str], key: str, value: str, limit: int) -> None:
    bounded_key = _bounded_text(key or "value", MAX_FIELD_KEY_CHARS)
    if bounded_key not in output:
        output[bounded_key] = value
        return
    # The number replaces the end of a key at the length limit; appending it there
    # would cut it off again and never yield a free key.
    number = 2
    while len(output) < limit:
        suffix = f"#{number}"
        suffix_key = bounded_key[: MAX_FIELD_KEY_CHARS - len(suffix)] + suffix
        if suffix_key not in output:
            output[suffix_key] = value
            return
        number += 1


def _flatten(
    prefix: str,
    value: Any,
    output: dict[str, str],
    limit: int = MAX_FIELDS,
    depth: int = 0,
) -> None:
    if len(output) >= limit:
        return
    if depth > MAX_NESTING_DEPTH:
        _store_field(output, prefix or "value", "[nested value truncated]", limit)
        return
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "#attributes":
                continue
            next_prefix = f"{prefix}.{key}" if prefix else str(key)
            _flatten(next_prefix, child, output, limit, depth + 1)
            if len(output) >= limit:
                return
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            _flatten(f"{prefix}[{index}]", child, output, limit, depth + 1)
            if len(output) >= limit:
                return
        return
    _store_field(output, prefix or "value", _render_scalar(value)[:MAX_FIELD_VALUE_CHARS], limit)


def _render_scalar(value: Any) -> str:
    """Render a scalar exactly like ``json.dumps`` would, with fast paths for common types."""
    if isinstance(value, str):
        return value
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        return str(value)
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return "[unrenderable value]"


def _fold(value: str) -> str:
    return value.strip().casefold()


EVENTLOG_PROVIDERS = frozenset({"eventlog", "microsoft-windows-eventlog"})


def _channel_matches(channel: str, *accepted: str) -> bool:
    folded = _fold(channel)
    return any(folded == value.casefold() for value in accepted)


def is_security_audit(provider: str, channel: str) -> bool:
    return _fold(provider) == "microsoft-windows-security-auditing" and _fold(channel) == "security"


# Status codes of domain sign-in checks that mean a wrong name or password, or an account that may not
# sign in.  Expired passwords and clock differences are ordinary and left out.
KERBEROS_REFUSED = frozenset({0x6, 0x12, 0x18})
NTLM_ORDINARY = frozenset({0xC0000071, 0xC0000224})


def _status(fields: dict[str, str]) -> int | None:
    try:
        return int(fields.get("EventData.Status", "").strip(), 0)
    except ValueError:
        return None


def sign_in_result(provider: str, channel: str, event_id: int | None, fields: dict[str, str]) -> AuditOutcome | None:
    """Whether a record is a failed or successful sign-in; a domain controller logs its own kinds."""
    if event_id not in {4624, 4625, 4768, 4771, 4776} or not is_security_audit(provider, channel):
        return None
    if event_id in {4624, 4625}:
        return "success" if event_id == 4624 else "failure"
    status = _status(fields)
    if status is None:
        return None
    if status == 0:
        return None if event_id == 4771 else "success"
    if event_id == 4776:
        return None if status in NTLM_ORDINARY else "failure"
    return "failure" if status in KERBEROS_REFUSED else None


def is_service_control_manager(provider: str, channel: str) -> bool:
    return _fold(provider) == "service control manager" and _fold(channel) == "system"


def is_dns_client(provider: str, channel: str) -> bool:
    return _fold(provider) == "microsoft-windows-dns-client" and _fold(channel) == "system"


def is_application_error(provider: str, channel: str, event_id: int | None) -> bool:
    return event_id == 1000 and _fold(provider) == "application error" and _fold(channel) == "application"


def is_windows_error_reporting(provider: str, channel: str, event_id: int | None) -> bool:
    return event_id == 1001 and _fold(provider) == "windows error reporting" and _fold(channel) == "application"


def is_application_hang(provider: str, channel: str, event_id: int | None) -> bool:
    return event_id == 1002 and _fold(provider) == "application hang" and _fold(channel) == "application"


def is_bugcheck_record(provider: str, channel: str, event_id: int | None) -> bool:
    return (
        event_id == 1001
        and _fold(provider) == "microsoft-windows-wer-systemerrorreporting"
        and _fold(channel) == "system"
    )


# Windows Error Reporting 1001 covers crashes, hangs, kernel errors, failed
# updates and plain telemetry; its event name says which.
CRASH_REPORTS = frozenset(
    {"appcrash", "bex", "bex64", "clr20r3", "inpageerror", "moappcrash", "mobex", "mobex64", "crashpad_exp"}
)
HANG_REPORT_PREFIXES = ("apphang", "moapphang")
KERNEL_REPORTS: dict[str, ReportKind] = {"bluescreen": "bugcheck", "livekernelevent": "live-kernel"}


def data_value(fields: dict[str, str], name: str, index: int) -> str:
    """An ``EventData`` value by name, or by position in records that do not name their values."""
    for key in (f"EventData.{name}", f"EventData.Data.#text[{index}]", f"EventData.Data[{index}]"):
        if value := fields.get(key, "").strip():
            return value
    return fields.get("EventData.Data.#text", "").strip() if index == 0 else ""


def report_kind(provider: str, channel: str, event_id: int | None, fields: dict[str, str]) -> ReportKind | None:
    """What an error record is about; ``None`` when it is not an error record at all."""
    if is_application_error(provider, channel, event_id):
        return "crash"
    if is_application_hang(provider, channel, event_id):
        return "hang"
    if is_bugcheck_record(provider, channel, event_id):
        return "bugcheck"
    if not is_windows_error_reporting(provider, channel, event_id):
        return None
    name = data_value(fields, "EventName", 2).casefold()
    if not name or name in CRASH_REPORTS:
        return "crash"
    if name.startswith(HANG_REPORT_PREFIXES):
        return "hang"
    return KERNEL_REPORTS.get(name, "other")


def report_subject(provider: str, channel: str, event_id: int | None, fields: dict[str, str]) -> str:
    """The program, or the stop code of a kernel error, that an error record is about."""
    if is_windows_error_reporting(provider, channel, event_id):
        return data_value(fields, "P1", 5) or fields.get("process", "").strip()
    if is_bugcheck_record(provider, channel, event_id):
        code = data_value(fields, "param1", 0).split(" ")[0].casefold()
        return code.removeprefix("0x").lstrip("0") or code
    return data_value(fields, "AppName", 0) or fields.get("process", "").strip()


def report_id(provider: str, channel: str, event_id: int | None, fields: dict[str, str]) -> str:
    """The identity of an error report.  Windows can log the same report again for weeks."""
    if is_windows_error_reporting(provider, channel, event_id):
        value = data_value(fields, "ReportId", 19)
    elif is_bugcheck_record(provider, channel, event_id):
        value = data_value(fields, "param3", 2)
    elif is_application_error(provider, channel, event_id):
        value = data_value(fields, "IntegratorReportId", 12)
    else:
        value = fields.get("EventData.ReportId", "")
    value = value.strip().strip("{}").casefold()
    return value if value.strip("0-") else ""


def is_task_registered(provider: str, channel: str, event_id: int | None) -> bool:
    """Security 4698 (audited) or TaskScheduler 106: a scheduled task was registered."""
    if event_id == TASK_REGISTERED_AUDIT:
        return is_security_audit(provider, channel)
    return (
        event_id == 106
        and _fold(provider) == "microsoft-windows-taskscheduler"
        and _fold(channel) == "microsoft-windows-taskscheduler/operational"
    )


DEFENDER_DETECTIONS = frozenset({1116, 1117, 1118, 1119})
DEFENDER_FAILED_ACTIONS = frozenset({1118, 1119})
DEFENDER_DISABLED = {
    5001: "Defender real-time protection was turned off",
    5010: "Defender scanning for malware was turned off",
    5012: "Defender scanning for viruses was turned off",
}


DEFENDER_SETTING_CHANGED = 5007


def is_defender_exclusion(provider: str, channel: str, event_id: int | None, fields: dict[str, str]) -> bool:
    return (
        event_id == DEFENDER_SETTING_CHANGED
        and is_defender(provider, channel)
        and "\\exclusions\\" in fields.get("EventData.New Value", "").casefold()
    )


def is_defender(provider: str, channel: str) -> bool:
    return (
        _fold(provider) == "microsoft-windows-windows defender"
        and _fold(channel) == "microsoft-windows-windows defender/operational"
    )


def is_script_block(provider: str, channel: str, event_id: int | None) -> bool:
    return event_id == 4104 and (_fold(provider), _fold(channel)) in {
        ("microsoft-windows-powershell", "microsoft-windows-powershell/operational"),
        ("powershellcore", "powershellcore/operational"),
    }


def is_event_log(provider: str, channel: str) -> bool:
    return _fold(provider) in EVENTLOG_PROVIDERS and _fold(channel) == "system"


def is_log_cleared(provider: str, channel: str, event_id: int | None) -> bool:
    """Security 1102 (audit log cleared) or System 104 (an event log was cleared)."""
    if event_id not in {1102, 104} or _fold(provider) not in EVENTLOG_PROVIDERS:
        return False
    return (event_id == 1102 and _channel_matches(channel, "Security")) or (
        event_id == 104 and _channel_matches(channel, "System")
    )


def is_kernel_general(provider: str, channel: str) -> bool:
    return _fold(provider) == "microsoft-windows-kernel-general" and _fold(channel) == "system"


def is_kernel_power(provider: str, channel: str) -> bool:
    return _fold(provider) == "microsoft-windows-kernel-power" and _fold(channel) == "system"


REPORT_CATEGORIES: dict[ReportKind, Category] = {
    "crash": "crash",
    "hang": "application",
    "bugcheck": "system",
    "live-kernel": "system",
    "other": "application",
}


def classify(
    provider: str, event_id: int | None, channel: str, fields: dict[str, str] | None = None
) -> Category:
    provider_lower = provider.casefold()
    channel_lower = channel.casefold()
    if is_service_control_manager(provider, channel):
        return "service"
    if is_security_audit(provider, channel) and event_id == SERVICE_INSTALLED_AUDIT:
        return "service"
    if is_dns_client(provider, channel) or any(
        token in provider_lower for token in ("networkprofile", "tcpip", "dhcp", "nlasvc")
    ):
        return "network"
    if is_security_audit(provider, channel) and event_id in AUTH_EVENT_IDS:
        return "authentication"
    if is_log_cleared(provider, channel, event_id) or (
        is_security_audit(provider, channel) and event_id in ACCOUNT_CHANGE_EVENT_IDS | {AUDIT_POLICY_CHANGED}
    ):
        return "security"
    if is_task_registered(provider, channel, event_id) or is_defender(provider, channel):
        return "security"
    if kind := report_kind(provider, channel, event_id, fields or {}):
        return REPORT_CATEGORIES[kind]
    if (
        (is_kernel_general(provider, channel) and event_id in {12, 13})
        or (is_kernel_power(provider, channel) and event_id == 41)
        or (is_event_log(provider, channel) and event_id in {6005, 6006, 6008})
    ):
        return "system"
    if "application" in channel_lower:
        return "application"
    return "other"


def _summarize_report(event_id: int | None, kind: ReportKind, subject: str, fields: dict[str, str]) -> str:
    if kind == "bugcheck":
        return f"Blue screen recorded (code {subject})" if subject else "Blue screen recorded"
    if kind == "live-kernel":
        return f"Kernel error report without a restart (code {subject})" if subject else "Kernel error report without a restart"
    if kind == "other":
        return f"Windows Error Reporting: {data_value(fields, 'EventName', 2)}"
    if event_id == 1000:
        return f"{subject} crashed" if subject else "Application crash recorded"
    if event_id == 1002:
        return f"{subject} stopped responding" if subject else "Program stopped responding"
    name = "Crash report" if kind == "crash" else "Hang report"
    return f"{name} for {subject}" if subject else f"{name} recorded"


def summarize(
    provider: str, event_id: int | None, category: Category, fields: dict[str, str], channel: str = ""
) -> str:
    if kind := report_kind(provider, channel, event_id, fields):
        return _summarize_report(event_id, kind, report_subject(provider, channel, event_id, fields), fields)
    if is_task_registered(provider, channel, event_id):
        task = fields.get("EventData.TaskName")
        return f"Scheduled task registered: {task}" if task else "Scheduled task registered"
    if is_defender(provider, channel):
        if event_id in DEFENDER_DISABLED:
            return DEFENDER_DISABLED[event_id]
        if event_id in DEFENDER_DETECTIONS:
            threat = fields.get("EventData.Threat Name") or "a threat"
            action = {1116: "detected", 1117: "acted on"}.get(event_id, "could not act on")
            return f"Defender {action} {threat}"
        if is_defender_exclusion(provider, channel, event_id, fields):
            return "Defender exclusion added or changed"
    if category == "security" and event_id == AUDIT_POLICY_CHANGED:
        return "Audit policy changed"
    if category == "authentication" and event_id == 4624:
        account = fields.get("EventData.TargetUserName") or fields.get("TargetUserName")
        return f"Successful sign-in for {account}" if account else "Successful sign-in recorded"
    if category == "service" and event_id in {7045, SERVICE_INSTALLED_AUDIT}:
        service = fields.get("EventData.ServiceName") or fields.get("service")
        return f"Service installed: {service}" if service else "Service installed"
    if category == "security" and event_id == 1102:
        return "Security audit log cleared"
    if category == "security" and event_id == 104:
        cleared = fields.get("UserData.LogFileCleared.Channel")
        return f"Event log cleared: {cleared}" if cleared else "Event log cleared"
    if category == "security" and event_id == 4720:
        account = fields.get("EventData.TargetUserName")
        return f"User account created: {account}" if account else "User account created"
    if category == "security" and event_id in {4728, 4732, 4756}:
        group = fields.get("EventData.TargetUserName")
        return f"Member added to security group {group}" if group else "Member added to a security group"
    if category == "authentication" and event_id == 4740:
        account = fields.get("EventData.TargetUserName")
        return f"Account locked out: {account}" if account else "Account locked out"
    if category == "service" and event_id in {7023, 7024, 7031, 7034}:
        service = fields.get("EventData.param1") or fields.get("UserData.param1") or fields.get("service")
        return f"{service} terminated unexpectedly" if service else "Service failure recorded"
    if category == "authentication" and sign_in_result(provider, channel, event_id, fields) == "failure":
        account = fields.get("EventData.TargetUserName") or fields.get("TargetUserName")
        return f"Failed sign-in for {account}" if account else "Failed sign-in recorded"
    return f"{provider} event {event_id}" if event_id is not None else f"{provider} event"


def normalize_record(
    payload: dict[str, Any],
    record_id: Any = None,
    record_timestamp: Any = None,
    record_ordinal: int | None = None,
) -> NormalizedEvent:
    if not isinstance(payload, dict):
        raise TypeError("Record does not contain an Event object")
    event = payload.get("Event", payload)
    if not isinstance(event, dict):
        raise TypeError("Record does not contain an Event object")
    system = event.get("System") if isinstance(event.get("System"), dict) else {}
    event_id = _integer(system.get("EventID"), maximum=MAX_EVENT_ID)
    provider = _provider(system)
    channel = _bounded_text(_scalar(system.get("Channel")), MAX_CHANNEL_CHARS)
    computer = _bounded_text(_scalar(system.get("Computer")), MAX_COMPUTER_CHARS)
    level_value = _integer(system.get("Level"), maximum=5)
    level = LEVELS.get(level_value, str(_scalar(system.get("Level")) or "information").lower())
    fields: dict[str, str] = {}
    if "EventData" in event:
        _flatten("EventData", event.get("EventData"), fields)
    if "UserData" in event:
        _flatten("UserData", event.get("UserData"), fields)
    category = classify(provider, event_id, channel, fields)
    normalized_record_id = _integer(system.get("EventRecordID"))
    if normalized_record_id is None:
        normalized_record_id = _integer(record_id)
    if normalized_record_id is not None:
        stable_id = str(normalized_record_id)
    else:
        canonical_event = json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        ordinal = "" if record_ordinal is None else str(record_ordinal)
        seed = f"{provider}|{event_id}|{record_timestamp}|{ordinal}|{canonical_event}".encode(
            "utf-8", errors="replace"
        )
        stable_id = f"event-{hashlib.sha256(seed).hexdigest()[:16]}"
    timestamp, timestamp_source = _timestamp(system, record_timestamp)
    summary = summarize(provider, event_id, category, fields, channel)[:MAX_SUMMARY_CHARS]
    # Every value above is already bounded and typed exactly as NormalizedEvent
    # requires (see tests/test_performance.py, which re-validates the output),
    # so skip per-event pydantic validation on this hot path.
    return NormalizedEvent.model_construct(
        id=stable_id,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        timestamp_valid=timestamp is not None and timestamp_source in {"event", "record"},
        provider=provider,
        event_id=event_id,
        level=level[:32],
        channel=channel,
        computer=computer,
        category=category,
        summary=summary,
        outcome=_outcome(system),
        fields=fields,
    )


def event_from_native(values: tuple) -> NormalizedEvent:
    """Build the event the native normalizer computed (backend/native).

    It only returns events whose timestamp came from ``TimeCreated`` and that
    match ``normalize_record`` exactly (tests/test_native_parity.py); every
    other record is deferred to ``normalize_record``.
    """
    stable_id, timestamp, provider, event_id, level, channel, computer, category, summary, outcome, fields = values
    return NormalizedEvent.model_construct(
        id=stable_id,
        timestamp=timestamp,
        timestamp_source="event",
        timestamp_valid=True,
        provider=provider,
        event_id=event_id,
        level=level,
        channel=channel,
        computer=computer,
        category=category,
        summary=summary,
        outcome=outcome,
        fields=fields,
    )
