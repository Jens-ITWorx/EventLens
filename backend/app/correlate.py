import hashlib
from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .models import (
    Campaign,
    Category,
    IncidentCluster,
    NormalizedEvent,
    Severity,
    chronological_key,
)
from .normalize import (
    DEFENDER_DETECTIONS,
    DEFENDER_DISABLED,
    DEFENDER_FAILED_ACTIONS,
    ReportKind,
    is_defender,
    is_defender_exclusion,
    is_dns_client,
    is_event_log,
    is_kernel_general,
    is_kernel_power,
    is_log_cleared,
    is_security_audit,
    is_service_control_manager,
    is_task_registered,
    report_id,
    report_kind,
    report_subject,
    sign_in_result,
)
from .scripts import marked_by_powershell, script_techniques, suspicious_script

TitleBuilder = Callable[[list[NormalizedEvent]], str]
ReasonBuilder = Callable[[list[NormalizedEvent]], str]
Group = tuple[str | None, list[NormalizedEvent]]

MAX_TITLE_CHARS = 256
FALLBACK_RULE_ID = "windows.generic.attention"
FALLBACK_WINDOW_SECONDS = 300
SPRAY_MIN_DISTINCT_ACCOUNTS = 3
GUESSES_BEFORE_SUCCESS = 5
SERIOUS_FAILURES = 10
RECURRING_MIN_WINDOWS = 5
SAME_ATTEMPT = timedelta(seconds=2)
# Many accounts can share one source; findings after the first repeat only its latest failures.
REPEATED_EVIDENCE = 200
SERVICE_LOGON_TYPES = frozenset({"0", "4", "5"})
CONSOLE_LOGON_TYPES = frozenset({"2", "7", "11"})
LOCAL_ADDRESSES = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})
SEVERITY_RANK: dict[str, int] = {"info": 0, "warning": 1, "error": 2, "critical": 3}
# An unexplained record says little by itself, so it ranks below what a specific rule recognises.
LEVEL_SEVERITY: dict[str, Severity] = {"critical": "error", "error": "warning", "warning": "warning"}
HARMLESS = {
    ("microsoft-windows-distributedcom", 10016): "Microsoft describes this DCOM permission message as harmless and by design."
}


@dataclass(frozen=True)
class Rule:
    id: str
    category: Category
    severity: Severity
    window_seconds: int
    predicate: Callable[[NormalizedEvent], bool]
    key: Callable[[NormalizedEvent], str | None]
    title_for: TitleBuilder
    reason_for: ReasonBuilder
    severity_for: Callable[[list[NormalizedEvent]], Severity] | None = None
    # Replaces grouping by key and window for a rule that looks for an order of events.
    groups_for: Callable[[list[NormalizedEvent], int], list[Group]] | None = None
    # Removes records of the same thing before they are grouped.
    prepare: Callable[[list[NormalizedEvent]], list[NormalizedEvent]] | None = None
    # A later record with the same known identity is a repeat, not something new.
    identity: Callable[[NormalizedEvent], str | None] | None = None
    # Background activity: what keeps coming back is summarised once, also when hours lie in between.
    recurring: bool = False


def _count(number: int, singular: str, plural: str | None = None) -> str:
    return f"{number} {singular if number == 1 else plural or singular + 's'}"


def _field(event: NormalizedEvent, *names: str) -> str:
    for name in names:
        value = event.fields.get(name, "").strip()
        if value:
            return value
    return ""


def _dimension(value: str) -> str | None:
    normalized = value.strip()
    if not normalized or normalized.casefold() in {
        "unknown",
        "unknown-account",
        "unknown-host",
        "unknown-process",
        "unknown-service",
        "n/a",
        "-",
    }:
        return None
    return normalized


def _host(event: NormalizedEvent) -> str | None:
    return _dimension(event.computer)


def _report_kind(event: NormalizedEvent) -> ReportKind | None:
    return report_kind(event.provider, event.channel, event.event_id, event.fields)


def _report_identity(event: NormalizedEvent) -> str | None:
    identity = report_id(event.provider, event.channel, event.event_id, event.fields)
    return _group_key(_host(event), identity) if identity else None


def _report_subject(event: NormalizedEvent) -> str | None:
    return _dimension(report_subject(event.provider, event.channel, event.event_id, event.fields))


def _service(event: NormalizedEvent) -> str | None:
    return _dimension(_field(event, "service", "EventData.param1", "UserData.param1"))


def _new_service(event: NormalizedEvent) -> str | None:
    return _dimension(_field(event, "EventData.ServiceName", "service"))


def _account(event: NormalizedEvent) -> str | None:
    r"""The account name alone: CORP\alice and alice@corp.example are both alice."""
    name = _field(event, "EventData.TargetUserName", "TargetUserName")
    return _dimension(name.rpartition("\\")[2].partition("@")[0])


def _source_address(event: NormalizedEvent) -> str | None:
    """An address, or the computer name that is all an NTLM check (4776) records."""
    address = _field(event, "EventData.IpAddress", "IpAddress")
    if not address and event.event_id == 4776:
        address = _field(event, "EventData.Workstation").lstrip("\\")
    return _dimension(address.casefold().removeprefix("::ffff:"))


def _logon_type(event: NormalizedEvent) -> str:
    return _field(event, "EventData.LogonType")


def _uses_password(event: NormalizedEvent) -> bool:
    """Leaves out null sessions, computer accounts, services and tasks."""
    account = (_account(event) or "").casefold()
    return account != "anonymous logon" and not account.endswith("$") and _logon_type(event) not in SERVICE_LOGON_TYPES


def _group_key(*dimensions: str | None) -> str | None:
    if any(value is None for value in dimensions):
        return None
    return "|".join(value.casefold() for value in dimensions if value is not None)


def _bounded_title(value: str, fallback: str) -> str:
    text = " ".join(value.split()) or fallback
    return text if len(text) <= MAX_TITLE_CHARS else f"{text[: MAX_TITLE_CHARS - 1]}…"


def _distinct_accounts(evidence: list[NormalizedEvent]) -> int:
    return len({account.casefold() for event in evidence if (account := _account(event))})


# --- predicates -------------------------------------------------------------


def _crash(event: NormalizedEvent) -> bool:
    return _report_kind(event) == "crash"


def _hang(event: NormalizedEvent) -> bool:
    return _report_kind(event) == "hang"


def _bugcheck(event: NormalizedEvent) -> bool:
    return _report_kind(event) == "bugcheck"


def _live_kernel(event: NormalizedEvent) -> bool:
    return _report_kind(event) == "live-kernel"


def _service_failure(event: NormalizedEvent) -> bool:
    return is_service_control_manager(event.provider, event.channel) and event.event_id in {7023, 7024, 7031, 7034}


def _service_installed(event: NormalizedEvent) -> bool:
    return (is_service_control_manager(event.provider, event.channel) and event.event_id == 7045) or (
        is_security_audit(event.provider, event.channel) and event.event_id == 4697
    )


def _dns_timeout(event: NormalizedEvent) -> bool:
    return is_dns_client(event.provider, event.channel) and event.event_id == 1014


def _sign_in_result(event: NormalizedEvent) -> str | None:
    return sign_in_result(event.provider, event.channel, event.event_id, event.fields)


def _failed_logon(event: NormalizedEvent) -> bool:
    return _sign_in_result(event) == "failure"


def _sign_in(event: NormalizedEvent) -> bool:
    return _sign_in_result(event) is not None


def _audit_policy(event: NormalizedEvent) -> bool:
    return is_security_audit(event.provider, event.channel) and event.event_id == 4719


def _defender_exclusion(event: NormalizedEvent) -> bool:
    return is_defender_exclusion(event.provider, event.channel, event.event_id, event.fields)


def _task_registered(event: NormalizedEvent) -> bool:
    return is_task_registered(event.provider, event.channel, event.event_id)


def _defender_detection(event: NormalizedEvent) -> bool:
    return is_defender(event.provider, event.channel) and event.event_id in DEFENDER_DETECTIONS


def _defender_disabled(event: NormalizedEvent) -> bool:
    return is_defender(event.provider, event.channel) and event.event_id in DEFENDER_DISABLED


def _account_lockout(event: NormalizedEvent) -> bool:
    return is_security_audit(event.provider, event.channel) and event.event_id == 4740


def _account_change(event: NormalizedEvent) -> bool:
    return is_security_audit(event.provider, event.channel) and event.event_id in {4720, 4728, 4732, 4756}


def _log_cleared(event: NormalizedEvent) -> bool:
    return is_log_cleared(event.provider, event.channel, event.event_id)


def _normal_startup(event: NormalizedEvent) -> bool:
    return (is_kernel_general(event.provider, event.channel) and event.event_id == 12) or (
        is_event_log(event.provider, event.channel) and event.event_id == 6005
    )


def _normal_shutdown(event: NormalizedEvent) -> bool:
    return (is_kernel_general(event.provider, event.channel) and event.event_id == 13) or (
        is_event_log(event.provider, event.channel) and event.event_id == 6006
    )


def _unexpected_shutdown(event: NormalizedEvent) -> bool:
    return (is_kernel_power(event.provider, event.channel) and event.event_id == 41) or (
        is_event_log(event.provider, event.channel) and event.event_id == 6008
    )


# --- titles and reasons -----------------------------------------------------


def _about(title: str, evidence: list[NormalizedEvent]) -> str:
    """Name the program or stop code when the whole group is about the same one."""
    subject = _report_subject(evidence[0])
    return f"{title}: {subject}" if subject else title


def _crash_title(evidence: list[NormalizedEvent]) -> str:
    ids = {event.event_id for event in evidence}
    if {1000, 1001}.issubset(ids):
        return _about("Application crash and reporting sequence", evidence)
    if 1000 in ids:
        return _about("Application crash recorded", evidence)
    return _about("Crash report recorded", evidence)


def _crash_reason(evidence: list[NormalizedEvent]) -> str:
    ids = {event.event_id for event in evidence}
    if {1000, 1001}.issubset(ids):
        return "Application Error and Windows Error Reporting records were temporally related; no causal claim is made."
    return "A crash-related provider record was observed; a reporting sequence is not established by this evidence."


def _hang_title(evidence: list[NormalizedEvent]) -> str:
    return _about("Program stopped responding", evidence)


def _hang_reason(evidence: list[NormalizedEvent]) -> str:
    return "Application Hang or Windows Error Reporting recorded that a program stopped responding; the logs do not establish why."


REPORT_TIME_NOTE = "The time is that of the report, which may be later than the error itself."


def _bugcheck_title(evidence: list[NormalizedEvent]) -> str:
    return _about("Blue screen recorded", evidence)


def _bugcheck_reason(evidence: list[NormalizedEvent]) -> str:
    return f"Windows recorded that it stopped with a kernel error (blue screen) and this stop code. {REPORT_TIME_NOTE}"


def _live_kernel_title(evidence: list[NormalizedEvent]) -> str:
    return _about("Kernel error report without a restart", evidence)


def _live_kernel_reason(evidence: list[NormalizedEvent]) -> str:
    return (
        "Windows reported a kernel or driver error (LiveKernelEvent) that it recovered from without a restart; "
        f"this is not an application crash. {REPORT_TIME_NOTE}"
    )


def _service_title(evidence: list[NormalizedEvent]) -> str:
    return "Service failure window" if len(evidence) > 1 else "Service failure recorded"


def _service_reason(evidence: list[NormalizedEvent]) -> str:
    service = _service(evidence[0])
    if service is None or _host(evidence[0]) is None:
        return "Service Control Manager reported a service failure; no service/host grouping was applied because a grouping dimension was unavailable."
    return "Service Control Manager reported an abnormal service termination for the same known service and host."


def _service_installed_key(event: NormalizedEvent) -> str | None:
    return _group_key(_host(event), _new_service(event))


def _service_installed_title(evidence: list[NormalizedEvent]) -> str:
    return "New service installed" if len(evidence) == 1 else "New service installation activity"


def _service_installed_reason(evidence: list[NormalizedEvent]) -> str:
    if _service_installed_key(evidence[0]) is None:
        return "Windows recorded a service installation (7045/4697); no service/host grouping was applied because a grouping dimension was unavailable."
    return "Windows recorded installation of the same known service on the same host (7045/4697); installation alone is not evidence of malice."


def _dns_title(evidence: list[NormalizedEvent]) -> str:
    return "DNS timeout activity" if len(evidence) > 1 else "DNS timeout recorded"


def _dns_reason(evidence: list[NormalizedEvent]) -> str:
    if _host(evidence[0]) is None:
        return "DNS Client reported a timeout; no host grouping was applied because the computer identity was unavailable."
    return "DNS Client timeout events were observed in the same bounded window on the same known host."


def _auth_title(evidence: list[NormalizedEvent]) -> str:
    if len(evidence) >= 3:
        return "Failed sign-in burst"
    if len(evidence) == 2:
        return "Repeated failed sign-ins"
    return "Failed sign-in recorded"


def _auth_reason(evidence: list[NormalizedEvent]) -> str:
    if _group_key(_host(evidence[0]), _account(evidence[0])) is None:
        return "Security Auditing reported a failed sign-in; no account/host grouping was applied because a grouping dimension was unavailable."
    return "Security Auditing reported failed sign-ins for the same known account and host; this is evidence of activity, not proof of cause."


def _ids(evidence: list[NormalizedEvent]) -> str:
    return "/".join(str(number) for number in sorted({event.event_id or 0 for event in evidence}))


def _failure_severity(evidence: list[NormalizedEvent]) -> Severity:
    """One mistyped password is ordinary, a long row of them is not."""
    if len(evidence) >= SERIOUS_FAILURES:
        return "error"
    return "warning" if len(evidence) > 1 else "info"


def _account_key(event: NormalizedEvent) -> str | None:
    return _group_key(_host(event), _account(event))


def _attempts(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Count an attempt once when the sign-in and the password check behind it are both logged."""
    signed: dict[tuple[str | None, str], list[datetime]] = {}
    for event in events:
        if event.event_id in {4624, 4625} and event.timestamp is not None and (key := _account_key(event)):
            signed.setdefault((_sign_in_result(event), key), []).append(event.timestamp)

    def repeated(event: NormalizedEvent) -> bool:
        if event.event_id in {4624, 4625} or event.timestamp is None:
            return False
        moments = signed.get((_sign_in_result(event), _account_key(event) or ""), [])
        nearest = bisect_left(moments, event.timestamp - SAME_ATTEMPT)
        return nearest < len(moments) and moments[nearest] <= event.timestamp + SAME_ATTEMPT

    return [event for event in events if not repeated(event)]


def _forget(counts: Counter[str], name: str) -> None:
    counts[name] -= 1
    if counts[name] <= 0:
        del counts[name]


def _spray_groups(events: list[NormalizedEvent], window_seconds: int) -> list[Group]:
    """Start a window as soon as enough accounts failed from one source within the window length.

    The look-back slides, so an unrelated earlier failure cannot split a spray in two harmless halves.
    """
    window = timedelta(seconds=window_seconds)
    sources: dict[str, list[NormalizedEvent]] = {}
    for event in events:
        key = _group_key(_host(event), _remote_address(event), "" if _account(event) else None)
        if key is not None and event.timestamp is not None and event.timestamp_valid:
            sources.setdefault(key, []).append(event)
    groups: list[Group] = []
    for key in sorted(sources):
        recent: deque[NormalizedEvent] = deque()
        accounts: Counter[str] = Counter()
        current: list[NormalizedEvent] = []
        for event in sources[key]:
            if current and event.timestamp - current[0].timestamp <= window:
                current.append(event)
                continue
            if current:
                groups.append((key, current))
                current = []
            recent.append(event)
            accounts[(_account(event) or "").casefold()] += 1
            while event.timestamp - recent[0].timestamp > window:
                _forget(accounts, (_account(recent.popleft()) or "").casefold())
            if len(accounts) >= SPRAY_MIN_DISTINCT_ACCOUNTS:
                current = list(recent)
                recent.clear()
                accounts.clear()
        if current:
            groups.append((key, current))
    return groups


def _spray_title(evidence: list[NormalizedEvent]) -> str:
    return "Failed sign-ins across multiple accounts from one source"


def _spray_reason(evidence: list[NormalizedEvent]) -> str:
    return (
        f"Security Auditing reported failed sign-ins ({_ids(evidence)}) for {_distinct_accounts(evidence)} distinct accounts "
        "from the same known source address on the same host; this pattern is consistent with, but does not prove, password spraying."
    )


def _guessed_by_account(evidence: list[NormalizedEvent]) -> bool:
    return len({(_account(event) or "").casefold() for event in evidence}) == 1


def _guessed_title(evidence: list[NormalizedEvent]) -> str:
    account = _account(evidence[-1])
    title = "repeated failures" if _guessed_by_account(evidence) else "failures from one source"
    return f"Successful sign-in after {title}" + (f": {account}" if account else "")


def _guessed_reason(evidence: list[NormalizedEvent]) -> str:
    failures = evidence[:-1]
    if _guessed_by_account(evidence):
        subject = f"{len(failures)} failed sign-ins ({_ids(failures)}) for the same known account"
    else:
        subject = (
            f"{len(failures)} failed sign-ins ({_ids(failures)}) for {_count(_distinct_accounts(failures), 'distinct account')} "
            "from the same known source address"
        )
    return (
        f"Security Auditing reported {subject}, followed by a successful sign-in ({evidence[-1].event_id}) on the same host. "
        "This is consistent with a guessed password but does not prove it: mistyping a password leaves the same trace."
    )


def _remote_address(event: NormalizedEvent) -> str | None:
    address = _source_address(event)
    return None if address in LOCAL_ADDRESSES else address


def _at_the_console(event: NormalizedEvent) -> bool:
    address = _source_address(event)
    return address in LOCAL_ADDRESSES or (address is None and _logon_type(event) in CONSOLE_LOGON_TYPES)


def _guessed_groups(events: list[NormalizedEvent], window_seconds: int) -> list[Group]:
    """Failed sign-ins and the successful one that ends them, within one bounded window.

    The window is measured back from the success, so an earlier failure never
    pushes later ones out.  Failures are followed per account and, for a password
    tried on many accounts, per source address.
    """
    window = timedelta(seconds=window_seconds)
    timed = [
        event
        for event in events
        if event.timestamp is not None and event.timestamp_valid and (_failed_logon(event) or _uses_password(event))
    ]
    explained: set[str] = set()
    by_account = _guessed_by_name(timed, window, explained)
    by_address = _guessed_by_address(timed, window, explained)
    return [
        *sorted(by_account, key=lambda group: group[0] or ""),
        *sorted(by_address, key=lambda group: group[0] or ""),
    ]


def _guessed_by_name(events: list[NormalizedEvent], window: timedelta, explained: set[str]) -> list[Group]:
    pending: dict[str, deque[NormalizedEvent]] = {}
    found: list[Group] = []
    for event in events:
        key = _account_key(event)
        if key is None:
            continue
        if _failed_logon(event):
            pending.setdefault(key, deque()).append(event)
            continue
        failures = pending.pop(key, deque())
        while failures and event.timestamp - failures[0].timestamp > window:
            failures.popleft()
        if _at_the_console(event):
            # The owner at the keyboard says nothing about guesses that came over the network.
            remote = deque(failure for failure in failures if _remote_address(failure) is not None)
            failures = deque(failure for failure in failures if _remote_address(failure) is None)
            if remote:
                pending[key] = remote
        if len(failures) >= GUESSES_BEFORE_SUCCESS:
            explained.add(event.id)
            found.append((f"account|{key}", [*failures, event]))
    return found


def _guessed_by_address(events: list[NormalizedEvent], window: timedelta, explained: set[str]) -> list[Group]:
    """A success does not clear the failures of a source: an attacker can sign in with an account of their own."""
    pending: dict[str, deque[NormalizedEvent]] = {}
    accounts: dict[str, Counter[str]] = {}
    reported: dict[str, set[str]] = {}
    found: list[Group] = []
    for event in events:
        key = _group_key(_host(event), _remote_address(event))
        if key is None:
            continue
        failures = pending.setdefault(key, deque())
        names = accounts.setdefault(key, Counter())
        while failures and event.timestamp - failures[0].timestamp > window:
            _forget(names, (_account(failures.popleft()) or "").casefold())
        if not failures:
            reported.pop(key, None)
        account = (_account(event) or "").casefold()
        if _failed_logon(event):
            failures.append(event)
            names[account] += 1
            continue
        if len(failures) < GUESSES_BEFORE_SUCCESS:
            continue
        if len(names) < SPRAY_MIN_DISTINCT_ACCOUNTS and account not in names:
            continue
        done = reported.setdefault(key, set())
        if account in done:
            continue
        done.add(account)
        if event.id not in explained:
            explained.add(event.id)
            shown = list(failures) if len(done) == 1 else list(failures)[-REPEATED_EVIDENCE:]
            found.append((f"address|{key}", [*shown, event]))
    return found


def _task(event: NormalizedEvent) -> str | None:
    return _dimension(_field(event, "EventData.TaskName"))


def _windows_task(evidence: list[NormalizedEvent]) -> bool:
    return (_task(evidence[0]) or "").casefold().startswith("\\microsoft\\")


def _task_title(evidence: list[NormalizedEvent]) -> str:
    task = _task(evidence[0])
    return f"Scheduled task registered: {task}" if task else "Scheduled task registered"


def _task_reason(evidence: list[NormalizedEvent]) -> str:
    reason = "Windows recorded that a scheduled task was registered (Security 4698 or TaskScheduler 106)"
    if _windows_task(evidence):
        return f"{reason} in the folder that Windows uses for its own tasks; that name does not prove where it came from."
    return f"{reason}. A task can start a program again after a restart; registration alone is not evidence of malice."


def _threat(event: NormalizedEvent) -> str | None:
    return _dimension(_field(event, "EventData.Threat Name"))


def _detection_failed(evidence: list[NormalizedEvent]) -> bool:
    return any(event.event_id in DEFENDER_FAILED_ACTIONS for event in evidence)


def _detection_title(evidence: list[NormalizedEvent]) -> str:
    return f"Defender detected {_threat(evidence[0]) or 'a threat'}"


def _detection_reason(evidence: list[NormalizedEvent]) -> str:
    if _detection_failed(evidence):
        outcome = "an action against it failed (1118/1119), so it may still be present"
    elif any(event.event_id == 1117 for event in evidence):
        outcome = "an action was recorded (1117); its fields say which"
    else:
        outcome = "no action against it is recorded in this window"
    return f"Microsoft Defender reported malware or unwanted software; {outcome}."


def _disabled_title(_evidence: list[NormalizedEvent]) -> str:
    return "Defender protection turned off"


def _disabled_reason(_evidence: list[NormalizedEvent]) -> str:
    return (
        "Microsoft Defender recorded that part of its protection was turned off (5001/5010/5012). "
        "The record does not say by whom; installing another antivirus program also causes it."
    )


def _exclusion_title(_evidence: list[NormalizedEvent]) -> str:
    return "Defender exclusion added or changed"


def _exclusion_reason(_evidence: list[NormalizedEvent]) -> str:
    return (
        "Microsoft Defender recorded a new or changed exclusion (5007): it no longer checks that folder, file or program. "
        "Installers and administrators add these too; read the value in the evidence."
    )


def _policy_title(_evidence: list[NormalizedEvent]) -> str:
    return "Audit policy changed"


def _policy_reason(_evidence: list[NormalizedEvent]) -> str:
    return (
        "Security Auditing recorded that the audit policy was changed (4719), so Windows may record less from this point. "
        "Group Policy changes it too, then in the name of the computer itself."
    )


def _policy_severity(evidence: list[NormalizedEvent]) -> Severity:
    return "info" if all(_field(event, "EventData.SubjectUserName").endswith("$") for event in evidence) else "warning"


def _script_key(event: NormalizedEvent) -> str | None:
    return _group_key(_host(event), "technique" if script_techniques(event) else "marked")


def _script_severity(evidence: list[NormalizedEvent]) -> Severity:
    return "error" if any(script_techniques(event) for event in evidence) else "warning"


def _script_title(evidence: list[NormalizedEvent]) -> str:
    return "Suspicious PowerShell script" if len(evidence) == 1 else "Suspicious PowerShell scripts"


def _script_reason(evidence: list[NormalizedEvent]) -> str:
    findings = list(dict.fromkeys(name for event in evidence for name in script_techniques(event)))
    if any(marked_by_powershell(event) for event in evidence):
        findings.append("was marked as suspicious by PowerShell itself")
    return (
        f"A logged script block (4104) {'; '.join(findings)}. "
        "Installers and administration scripts can do the same; read the script before drawing a conclusion."
    )


def _lockout_title(evidence: list[NormalizedEvent]) -> str:
    return "Account lockout" if len(evidence) == 1 else "Repeated account lockouts"


def _lockout_reason(evidence: list[NormalizedEvent]) -> str:
    if _group_key(_host(evidence[0]), _account(evidence[0])) is None:
        return "Security Auditing recorded an account lockout (4740); no account/host grouping was applied because a grouping dimension was unavailable."
    return "Security Auditing recorded lockouts (4740) for the same known account on the same host."


GROUP_ADDITIONS = frozenset({4728, 4732, 4756})
ADMINISTRATOR_GROUPS = ("-512", "-518", "-519")


def _joined_groups(evidence: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Additions to a group, without the default group that every new account gets."""
    return [
        event
        for event in evidence
        if event.event_id in GROUP_ADDITIONS and not _field(event, "EventData.TargetSid").endswith("-513")
    ]


def _joins_administrators(event: NormalizedEvent) -> bool:
    group = _field(event, "EventData.TargetSid").upper()
    return group == "S-1-5-32-544" or (group.startswith("S-1-5-21-") and group.endswith(ADMINISTRATOR_GROUPS))


def _account_change_title(evidence: list[NormalizedEvent]) -> str:
    created = [event for event in evidence if event.event_id == 4720]
    joined = _joined_groups(evidence)
    new = {_field(event, "EventData.TargetSid") for event in created} - {""}
    administrators = [event for event in joined if _joins_administrators(event)]
    if administrators:
        same = any(_field(event, "EventData.MemberSid") in new for event in administrators)
        return "New account added to an administrators group" if same else "Account added to an administrators group"
    if created and joined:
        if any(_field(event, "EventData.MemberSid") in new for event in joined):
            return "Account created and added to a security group"
        return "User account created; security group membership changed"
    return "User account created" if created else "Security group membership changed"


def _account_change_severity(evidence: list[NormalizedEvent]) -> Severity:
    return "error" if any(_joins_administrators(event) for event in _joined_groups(evidence)) else "warning"


def _account_change_reason(evidence: list[NormalizedEvent]) -> str:
    if _host(evidence[0]) is None:
        return "Security Auditing recorded an account or security-group change; no host grouping was applied because the computer identity was unavailable."
    return "Security Auditing recorded account creation or security-group membership changes (4720/4728/4732/4756) on the same known host in one bounded window."


def _log_cleared_title(evidence: list[NormalizedEvent]) -> str:
    return "Event log cleared" if len(evidence) == 1 else "Event logs cleared"


def _log_cleared_reason(evidence: list[NormalizedEvent]) -> str:
    return (
        "EventLog recorded that an event log was cleared (Security 1102 / System 104); records from before this point "
        "may be missing. The record identifies the clearing account only as far as its own fields state."
    )


def _startup_title(evidence: list[NormalizedEvent]) -> str:
    return "Normal startup sequence" if len(evidence) > 1 else "Normal startup evidence"


def _startup_reason(evidence: list[NormalizedEvent]) -> str:
    return "Kernel-General/EventLog startup records were temporally related; no cause is inferred."


def _shutdown_title(evidence: list[NormalizedEvent]) -> str:
    return "Normal shutdown evidence"


def _shutdown_reason(evidence: list[NormalizedEvent]) -> str:
    return "Kernel-General/EventLog shutdown evidence was observed; no cause is inferred."


def _unexpected_title(evidence: list[NormalizedEvent]) -> str:
    return "Unexpected shutdown/restart evidence"


def _unexpected_reason(evidence: list[NormalizedEvent]) -> str:
    return "Kernel-Power/EventLog records indicate an unexpected shutdown or restart; the logs do not establish why it occurred."


RULES = (
    Rule(
        "windows.audit.log-cleared",
        "security",
        "critical",
        300,
        _log_cleared,
        lambda event: _group_key(_host(event)),
        _log_cleared_title,
        _log_cleared_reason,
    ),
    Rule(
        "windows.crash.application-report",
        "crash",
        "warning",
        120,
        _crash,
        lambda event: _group_key(_host(event), _report_subject(event)),
        _crash_title,
        _crash_reason,
        identity=_report_identity,
        recurring=True,
    ),
    Rule(
        "windows.application.hang",
        "application",
        "warning",
        120,
        _hang,
        lambda event: _group_key(_host(event), _report_subject(event)),
        _hang_title,
        _hang_reason,
        identity=_report_identity,
        recurring=True,
    ),
    Rule(
        "windows.system.bugcheck",
        "system",
        "critical",
        300,
        _bugcheck,
        lambda event: _group_key(_host(event), _report_subject(event)),
        _bugcheck_title,
        _bugcheck_reason,
        identity=_report_identity,
        recurring=True,
    ),
    Rule(
        "windows.system.live-kernel",
        "system",
        "warning",
        300,
        _live_kernel,
        lambda event: _group_key(_host(event), _report_subject(event)),
        _live_kernel_title,
        _live_kernel_reason,
        identity=_report_identity,
        recurring=True,
    ),
    Rule(
        "windows.service.failure",
        "service",
        "warning",
        120,
        _service_failure,
        lambda event: _group_key(_host(event), _service(event)),
        _service_title,
        _service_reason,
        recurring=True,
    ),
    Rule(
        "windows.service.installed",
        "service",
        "warning",
        300,
        _service_installed,
        _service_installed_key,
        _service_installed_title,
        _service_installed_reason,
        recurring=True,
    ),
    Rule(
        "windows.network.dns-timeout",
        "network",
        "warning",
        120,
        _dns_timeout,
        lambda event: _group_key(_host(event)),
        _dns_title,
        _dns_reason,
        recurring=True,
    ),
    Rule(
        "windows.auth.failed-logon",
        "authentication",
        "warning",
        120,
        _failed_logon,
        lambda event: _group_key(_host(event), _account(event)),
        _auth_title,
        _auth_reason,
        severity_for=_failure_severity,
        prepare=_attempts,
    ),
    Rule(
        "windows.auth.password-spray",
        "authentication",
        "error",
        300,
        _failed_logon,
        lambda event: _group_key(_host(event), _remote_address(event)),
        _spray_title,
        _spray_reason,
        groups_for=_spray_groups,
        prepare=_attempts,
    ),
    Rule(
        "windows.auth.success-after-failures",
        "authentication",
        "critical",
        600,
        _sign_in,
        lambda event: _group_key(_host(event), _account(event)),
        _guessed_title,
        _guessed_reason,
        groups_for=_guessed_groups,
        prepare=_attempts,
    ),
    Rule(
        "windows.auth.account-lockout",
        "authentication",
        "warning",
        300,
        _account_lockout,
        lambda event: _group_key(_host(event), _account(event)),
        _lockout_title,
        _lockout_reason,
    ),
    Rule(
        "windows.account.change",
        "security",
        "warning",
        300,
        _account_change,
        lambda event: _group_key(_host(event)),
        _account_change_title,
        _account_change_reason,
        severity_for=_account_change_severity,
    ),
    Rule(
        "windows.audit.policy-changed",
        "security",
        "warning",
        300,
        _audit_policy,
        lambda event: _group_key(_host(event), _field(event, "EventData.SubjectUserName") or None),
        _policy_title,
        _policy_reason,
        severity_for=_policy_severity,
    ),
    Rule(
        "windows.task.registered",
        "security",
        "warning",
        300,
        _task_registered,
        lambda event: _group_key(_host(event), _task(event)),
        _task_title,
        _task_reason,
        severity_for=lambda evidence: "info" if _windows_task(evidence) else "warning",
    ),
    Rule(
        "windows.defender.detection",
        "security",
        "error",
        300,
        _defender_detection,
        lambda event: _group_key(_host(event), _threat(event)),
        _detection_title,
        _detection_reason,
        severity_for=lambda evidence: "critical" if _detection_failed(evidence) else "error",
    ),
    Rule(
        "windows.defender.disabled",
        "security",
        "error",
        300,
        _defender_disabled,
        lambda event: _group_key(_host(event)),
        _disabled_title,
        _disabled_reason,
    ),
    Rule(
        "windows.defender.exclusion",
        "security",
        "warning",
        300,
        _defender_exclusion,
        lambda event: _group_key(_host(event)),
        _exclusion_title,
        _exclusion_reason,
    ),
    Rule(
        "windows.powershell.suspicious-script",
        "security",
        "warning",
        300,
        suspicious_script,
        _script_key,
        _script_title,
        _script_reason,
        severity_for=_script_severity,
    ),
    Rule(
        "windows.system.startup",
        "system",
        "info",
        300,
        _normal_startup,
        lambda event: _group_key(_host(event)),
        _startup_title,
        _startup_reason,
        recurring=True,
    ),
    Rule(
        "windows.system.shutdown.normal",
        "system",
        "info",
        300,
        _normal_shutdown,
        lambda event: _group_key(_host(event)),
        _shutdown_title,
        _shutdown_reason,
        recurring=True,
    ),
    Rule(
        "windows.system.shutdown.unexpected",
        "system",
        "warning",
        300,
        _unexpected_shutdown,
        lambda event: _group_key(_host(event)),
        _unexpected_title,
        _unexpected_reason,
    ),
)


# --- grouping ---------------------------------------------------------------


Signature = tuple[str, str, int | None, ReportKind | None, bool, str | None, bool]


def _signature(event: NormalizedEvent) -> Signature:
    return (
        event.provider,
        event.channel,
        event.event_id,
        _report_kind(event),
        suspicious_script(event),
        _sign_in_result(event),
        _defender_exclusion(event),
    )


def _matching(
    signed: list[tuple[Signature, NormalizedEvent]], predicate: Callable[[NormalizedEvent], bool]
) -> list[NormalizedEvent]:
    """Filter events by a rule predicate, evaluating it once per distinct signature.

    Every rule predicate depends only on what the signature holds, so a
    100,000-event log with a few hundred signatures needs a few hundred
    predicate calls per rule instead of 100,000.
    """
    verdicts: dict[Signature, bool] = {}
    matched: list[NormalizedEvent] = []
    for signature, event in signed:
        verdict = verdicts.get(signature)
        if verdict is None:
            verdict = verdicts[signature] = predicate(event)
        if verdict:
            matched.append(event)
    return matched


def _windowed_groups(
    events: list[NormalizedEvent],
    predicate: Callable[[NormalizedEvent], bool],
    key_for: Callable[[NormalizedEvent], str | None],
    window_seconds: int,
) -> list[Group]:
    """Bucket timed events by key and split each bucket into bounded windows.

    A window is anchored on its first event, so a group can never chain beyond
    ``window_seconds``.  Events whose key is unknown become isolated groups
    (key ``None``) so that missing dimensions never merge unrelated evidence.
    """
    buckets: dict[str, list[NormalizedEvent]] = {}
    isolated: list[NormalizedEvent] = []
    for event in events:
        if not predicate(event) or event.timestamp is None or not event.timestamp_valid:
            continue
        key = key_for(event)
        if key is None:
            isolated.append(event)
        else:
            buckets.setdefault(key, []).append(event)
    groups: list[Group] = []
    window = timedelta(seconds=window_seconds)
    for key in sorted(buckets):
        ordered = sorted(buckets[key], key=chronological_key)
        current: list[NormalizedEvent] = []
        for event in ordered:
            if not current or event.timestamp - current[0].timestamp <= window:
                current.append(event)
            else:
                groups.append((key, current))
                current = [event]
        if current:
            groups.append((key, current))
    groups.extend((None, [event]) for event in sorted(isolated, key=chronological_key))
    return groups


def _always(_event: NormalizedEvent) -> bool:
    return True


Repeats = dict[str, list[NormalizedEvent]]


def _split_repeats(events: list[NormalizedEvent], rule: Rule) -> tuple[list[NormalizedEvent], Repeats]:
    """Separate records that only repeat an earlier one, by the ID of the record they repeat."""
    if rule.identity is None:
        return events, {}
    window = timedelta(seconds=rule.window_seconds)
    first: dict[str, NormalizedEvent] = {}
    new: list[NormalizedEvent] = []
    repeats: Repeats = {}
    for event in events:
        identity = rule.identity(event) if event.timestamp is not None and event.timestamp_valid else None
        original = first.setdefault(identity, event) if identity else event
        if original is event or event.timestamp - original.timestamp <= window:
            new.append(event)
        else:
            repeats.setdefault(original.id, []).append(event)
    return new, repeats


def _groups_for_rule(matched: list[NormalizedEvent], rule: Rule) -> list[Group]:
    if rule.groups_for is not None:
        return rule.groups_for(matched, rule.window_seconds)
    return _windowed_groups(matched, _always, rule.key, rule.window_seconds)


def _incident_id(rule_id: str, evidence: list[NormalizedEvent]) -> str:
    seed = f"{rule_id}|{'|'.join(event.id for event in evidence)}".encode()
    return f"incident-{hashlib.sha256(seed).hexdigest()[:16]}"


def _signatures(evidence: list[NormalizedEvent]) -> set[tuple[str, int | None, str]]:
    return {(event.provider, event.event_id, event.summary) for event in evidence}


def _compression_reasons(evidence: list[NormalizedEvent]) -> list[str]:
    reasons: list[str] = []
    timed = all(event.timestamp is not None and event.timestamp_valid for event in evidence)
    if len(evidence) > 1 and timed:
        seconds = int((evidence[-1].timestamp - evidence[0].timestamp).total_seconds())
        reasons.append(f"{len(evidence)} evidence events occurred within {_count(seconds, 'second')}.")
    signatures = _signatures(evidence)
    if len(signatures) < len(evidence):
        reasons.append(f"Repeated signals compress from {len(evidence)} records to {_count(len(signatures), 'distinct signature')}.")
    return reasons


def _repeat_reasons(evidence: list[NormalizedEvent], repeats: Repeats) -> list[str]:
    later = [event for original in evidence for event in repeats.get(original.id, ())]
    if not later:
        return []
    until = max(event.timestamp for event in later)
    times = _count(len(later), "more time")
    return [
        f"Windows logged the same report {times}, until {until:%Y-%m-%d %H:%M} UTC; a repeated report is not a new error."
    ]


def _build(rule: Rule, evidence: list[NormalizedEvent], repeats: Repeats) -> IncidentCluster:
    return IncidentCluster.model_construct(
        id=_incident_id(rule.id, evidence),
        rule_id=rule.id,
        start=evidence[0].timestamp,
        end=evidence[-1].timestamp,
        title=_bounded_title(rule.title_for(evidence), "Correlated evidence"),
        category=rule.category,
        severity=rule.severity_for(evidence) if rule.severity_for else rule.severity,
        reasons=[rule.reason_for(evidence), *_repeat_reasons(evidence, repeats), *_compression_reasons(evidence)],
        evidence_event_ids=[event.id for event in evidence],
        original_count=len(evidence),
        compressed_count=max(1, len(_signatures(evidence))),
    )


def _attention(event: NormalizedEvent) -> bool:
    return event.level.casefold() in LEVEL_SEVERITY


def _fallback_key(event: NormalizedEvent) -> str | None:
    provider = _dimension(event.provider)
    if provider is None or provider.casefold() == "unknown provider" or event.event_id is None:
        return None
    return _group_key(_host(event), provider, str(event.event_id))


def _max_severity(levels: list[Severity]) -> Severity:
    return max(levels, key=lambda level: SEVERITY_RANK[level])


def _build_fallback(evidence: list[NormalizedEvent]) -> IncidentCluster:
    first = evidence[0]
    timed = first.timestamp is not None and first.timestamp_valid
    harmless = HARMLESS.get((first.provider.casefold(), first.event_id))
    if harmless:
        reason = harmless
    elif len(evidence) == 1:
        reason = "An error or warning was not matched by a more specific correlation rule."
    else:
        reason = (
            "Errors or warnings with the same provider, event ID and known host were not matched by a more specific "
            "rule and were compressed into one bounded window; repetition is not a causal claim."
        )
    return IncidentCluster.model_construct(
        id=_incident_id(FALLBACK_RULE_ID, evidence),
        rule_id=FALLBACK_RULE_ID,
        start=first.timestamp if timed else None,
        end=evidence[-1].timestamp if timed else None,
        title=_bounded_title(first.summary, "Unclassified attention event"),
        category=first.category,
        severity="info" if harmless else _max_severity([LEVEL_SEVERITY.get(event.level.casefold(), "warning") for event in evidence]),
        reasons=[reason, *_compression_reasons(evidence)],
        evidence_event_ids=[event.id for event in evidence],
        original_count=len(evidence),
        compressed_count=max(1, len(_signatures(evidence))),
    )


# --- campaigns --------------------------------------------------------------


def _campaigns_for(
    rule_id: str, window_seconds: int, keyed: list[tuple[str | None, IncidentCluster]], recurring: bool = False
) -> list[Campaign]:
    """Link adjacent windows of one rule and one known key into a summary campaign.

    ``keyed`` is ordered by key and then by time, as produced by
    :func:`_windowed_groups`.  Incidents keep their bounded windows; a campaign
    only records that the same rule recurred for the same known dimensions.  For
    ``recurring`` rules many windows of one key are linked whatever lies between
    them: a warning that returns every hour is one thing to look at, not hundreds.
    """
    windows = Counter(key for key, incident in keyed if key is not None and incident.start is not None)
    frequent = {key for key, count in windows.items() if recurring and count >= RECURRING_MIN_WINDOWS}
    campaigns: list[Campaign] = []
    window = timedelta(seconds=window_seconds)
    run: list[IncidentCluster] = []
    run_key: str | None = None

    def flush() -> None:
        if len(run) < 2:
            return
        first, last = run[0], run[-1]
        incident_ids = [incident.id for incident in run]
        seed = f"{rule_id}|{'|'.join(incident_ids)}".encode()
        campaign = Campaign.model_construct(
            id=f"campaign-{hashlib.sha256(seed).hexdigest()[:16]}",
            rule_id=rule_id,
            title=_bounded_title(f"Recurring: {first.title}", "Recurring activity"),
            category=first.category,
            severity=_max_severity([incident.severity for incident in run]),
            start=first.start,
            end=last.end,
            incident_ids=incident_ids,
            event_count=sum(incident.original_count for incident in run),
            reasons=[
                (
                    f"The same rule fired for the same known grouping dimensions in {len(run)} separate windows "
                    "over this period; it keeps coming back."
                    if run_key in frequent
                    else f"The same rule fired for the same known grouping dimensions in {len(run)} adjacent windows "
                    f"(gaps of at most {_count(window_seconds, 'second')})."
                ),
                "Each incident stays bounded by its rule span; the campaign only summarizes recurrence and makes no causal claim.",
            ],
        )
        for incident in run:
            incident.campaign_id = campaign.id
        campaigns.append(campaign)

    for key, incident in keyed:
        previous = run[-1] if run else None
        contiguous = (
            key is not None
            and key == run_key
            and previous is not None
            and previous.end is not None
            and incident.start is not None
            and (key in frequent or incident.start - previous.end <= window)
        )
        if not contiguous:
            flush()
            run = []
        run_key = key
        if key is not None and incident.start is not None:
            run.append(incident)
    flush()
    return campaigns


def _incident_sort_key(incident: IncidentCluster) -> tuple[bool, datetime, str, str]:
    return (
        incident.start is None,
        incident.start or datetime.max.replace(tzinfo=UTC),
        incident.rule_id,
        incident.id,
    )


def correlate_with_campaigns(events: list[NormalizedEvent]) -> tuple[list[IncidentCluster], list[Campaign]]:
    ordered = sorted(events, key=chronological_key)
    signed = [(_signature(event), event) for event in ordered]
    incidents: list[IncidentCluster] = []
    campaigns: list[Campaign] = []
    consumed: set[str] = set()
    for rule in RULES:
        matched = _matching(signed, rule.predicate)
        if rule.prepare is not None:
            matched = rule.prepare(matched)
        matched, repeats = _split_repeats(matched, rule)
        consumed.update(event.id for later in repeats.values() for event in later)
        keyed = [(key, _build(rule, group, repeats)) for key, group in _groups_for_rule(matched, rule)]
        for _, incident in keyed:
            consumed.update(incident.evidence_event_ids)
        incidents.extend(incident for _, incident in keyed)
        campaigns.extend(_campaigns_for(rule.id, rule.window_seconds, keyed, rule.recurring))

    remaining = [event for event in ordered if event.id not in consumed and _attention(event)]
    keyed_fallback = [
        (key, _build_fallback(group))
        for key, group in _windowed_groups(remaining, _always, _fallback_key, FALLBACK_WINDOW_SECONDS)
    ]
    incidents.extend(incident for _, incident in keyed_fallback)
    campaigns.extend(_campaigns_for(FALLBACK_RULE_ID, FALLBACK_WINDOW_SECONDS, keyed_fallback, recurring=True))
    # Untimed attention events stay visible as evidence but never join a temporal group.
    incidents.extend(
        _build_fallback([event]) for event in remaining if event.timestamp is None or not event.timestamp_valid
    )
    campaigns.sort(key=lambda campaign: (campaign.start, campaign.rule_id, campaign.id))
    return sorted(incidents, key=_incident_sort_key), campaigns


def correlate(events: list[NormalizedEvent]) -> list[IncidentCluster]:
    return correlate_with_campaigns(events)[0]
