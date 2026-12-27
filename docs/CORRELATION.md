# Correlation design

Correlation is deterministic and explainable. EventLens says records are temporally or semantically related; it does not invent causality.

Every incident carries a stable `rule_id`, bounded total time window, explicit predicate, grouping key, human-readable reason and exact evidence event IDs. Incident IDs are SHA-256-derived from the rule and ordered evidence IDs, so repeated analysis of identical normalized evidence yields the same identifiers.

## Ordering and identity

- Parser timestamps are normalized to timezone-aware UTC values. A valid event timestamp wins; a valid parser-record timestamp is an explicit fallback. Invalid or missing timestamps remain `null` with `timestamp_source`/`timestamp_valid` metadata and are excluded from temporal correlation, so no synthetic 1970 evidence is created.
- Correlation sorts by `(timestamp, event.id)` before grouping and returns incidents by `(start, rule_id, id)`.
- EVTX record IDs are retained as stable event IDs. When a parser record has no record ID, the parser ordinal plus canonical event content produces a deterministic hash; duplicate records at the same timestamp do not silently share an ID.
- Evidence IDs are copied exactly into every incident. Repeated signatures remain in the evidence timeline and are represented by `original_count` versus `compressed_count` in incident metadata.

## Rules and boundaries

- `windows.audit.log-cleared` — EventLog 1102 (Security audit log cleared) from the Security channel or EventLog 104 (an event log was cleared) from the System channel, in a bounded 300-second window per known host. Severity `critical`: records from before the clear may be missing. The reason states only what the record says about who cleared it.
- `windows.crash.application-report` — Application Error 1000 and/or Windows Error Reporting 1001 from the exact Application provider/channel within 120 seconds, grouped by known host/process. The word “sequence” is reserved for evidence containing both records. Windows Error Reporting also files reports that are not crashes (updates, installations, telemetry); only application-crash report types count, and the title names the program. Severity `warning`: one program stopped.
- `windows.application.hang` — Application Hang 1002 and Windows Error Reporting hang reports, grouped by known host/process. Severity `warning`.
- `windows.system.bugcheck` — a stop error (blue screen): WER-SystemErrorReporting 1001 or a Windows Error Reporting `BlueScreen` report, grouped by known host. Severity `error`; the title shows the stop code when the record has one.
- `windows.system.live-kernel` — Windows Error Reporting `LiveKernelEvent` reports: Windows recorded a kernel or driver problem and kept running. Severity `warning`.
- `windows.service.failure` — abnormal Service Control Manager 7023/7024/7031/7034 events from the System channel within 120 seconds, grouped by known host/service.
- `windows.service.installed` — Service Control Manager 7045 from the System channel and Security Auditing 4697 in a bounded 300-second window per known host/service name. Installation alone is not evidence of malice.
- `windows.network.dns-timeout` — DNS Client 1014 events from the System channel in a bounded 120-second window per known host.
- `windows.auth.failed-logon` — Security Auditing 4625 events from the Security channel in a bounded 120-second window per known host/account. One event is recorded evidence; two are repeated failures; three or more are called a burst. Severity `info` for one failure, `warning` from two and `error` from ten.
- `windows.auth.password-spray` — failed sign-ins in a bounded 300-second window per known host and source, as soon as three distinct accounts failed within 300 seconds. The look-back slides, so an earlier unrelated failure cannot split a spray. Loopback addresses are left out: several people behind one keyboard are not a spray. Severity `error`. The reason says the pattern is consistent with, not proof of, password spraying. These events also remain evidence for `windows.auth.failed-logon`.
- `windows.auth.success-after-failures` — a successful sign-in after at least five failed ones within 600 seconds, measured back from the success. Failures are followed per known host/account and, for a password tried on many accounts, per known host and source; loopback addresses are left out there, and the source must have failed for three accounts or for the account that succeeds. A success with another account does not clear the failures of a source. Null sessions, computer accounts, services and scheduled tasks are ignored, and a sign-in at the console is not linked to failures that came over the network. One success is reported once. Severity `critical`. The reason says this does not prove a guessed password: mistyping leaves the same trace. The failures also remain evidence for the rules above.
- `windows.auth.account-lockout` — Security Auditing 4740 in a bounded 300-second window per known host/account.
- `windows.account.change` — Security Auditing 4720 (user created) and 4728/4732/4756 (member added to a security group) in a bounded 300-second window per known host. “Created and added” is only said when both records name the same SID; the default group of every new account (RID 513) is ignored. Severity `warning`, or `error` when an account joins an administrators group (`S-1-5-32-544`, or RID 512, 518 or 519).
- `windows.audit.policy-changed` — Security Auditing 4719 in a bounded 300-second window per known host/account: Windows may record less from here. Severity `warning`, or `info` when the computer itself did it, as Group Policy does.
- `windows.task.registered` — Security Auditing 4698 or TaskScheduler/Operational 106 in a bounded 300-second window per known host/task name. Severity `warning`, or `info` for tasks in the `\Microsoft\` folder; that name does not prove where a task came from.
- `windows.defender.detection` — Windows Defender/Operational 1116–1119 in a bounded 300-second window per known host/threat. Severity `error`, or `critical` when an action against the threat failed (1118/1119).
- `windows.defender.disabled` — Windows Defender/Operational 5001/5010/5012: part of the protection was turned off, in a bounded 300-second window per known host. The record does not say by whom; installing another antivirus also causes it.
- `windows.defender.exclusion` — Windows Defender/Operational 5007 whose new value is an exclusion, in a bounded 300-second window per known host. Severity `warning`; installers add exclusions too.
- `windows.powershell.suspicious-script` — PowerShell/Operational and PowerShellCore/Operational 4104 script blocks in a bounded 300-second window per known host, when PowerShell itself logged the block as a warning or its text matches a known technique: tampering with AMSI, downloading code and running it directly, downloading a file and starting it, decoding hidden code and running it, memory-injection functions, credential-dumping tools or changing Defender's settings. The reason names the technique, never the script. Only the stored part of the text (the first 1,000 characters) is searched, so the absence of this incident proves nothing. Line breaks and backticks inside words do not hide a technique. Severity `error` for a known technique and `warning` for a block that only PowerShell marked.
- `windows.system.startup` — Kernel-General 12 or EventLog 6005 startup signals in a bounded 300-second window per known host.
- `windows.system.shutdown.normal` — Kernel-General 13 or EventLog 6006 normal-shutdown evidence in a bounded 300-second window per known host.
- `windows.system.shutdown.unexpected` — Kernel-Power 41 or EventLog 6008 unexpected-shutdown/restart evidence in a bounded 300-second window per known host. The reason describes evidence, not a cause.
- `windows.generic.attention` — preserves unmatched warning/error evidence rather than hiding it. Unmatched events with the same known host, provider and event ID are burst-compressed into one bounded 300-second window; an unexplained record ranks below what a specific rule recognises: `critical` becomes `error`, `error` and `warning` become `warning`. DCOM 10016, which Microsoft describes as harmless and by design, is `info`. Events with an unknown host, provider or event ID, or without a reliable timestamp, stay single-event incidents.

**Failed and successful sign-ins** are 4625 and 4624. On a domain controller they are also 4771, 4768 and 4776: a wrong name or password, or an account that may not sign in, is a failure; an expired password or a clock difference is not. An attempt that is logged both as a sign-in and as the password check behind it (same host and account within two seconds) counts once. `CORP\alice` and `alice@corp.example` are the account `alice`, `::ffff:192.0.2.9` is `192.0.2.9`, and for 4776 the workstation name is the source.

**Repeated reports.** Windows can log one error report again for days. A crash, hang, blue screen or live kernel record with a report ID that was seen before, after the window of the first one, is not a new incident; the reason states how often and until when it was repeated. A record without a report ID is never taken for a repeat.

A rule requires its provider and channel context; a coincidental Event ID from another provider is not classified as that rule. Missing/placeholder host, process, service or account values create an event-isolated group and the reason says that grouping was unavailable; they never become a shared `unknown-*` key. Events without a reliable timestamp remain evidence but do not enter temporal groups.

A group is split when adding the next event would make the total span from the first event exceed the rule window. Equality at the boundary is included; one millisecond beyond it is split. This prevents a long chain of near-adjacent records from creating an unbounded incident.

Repeated identical provider/event/summary signatures remain in the evidence timeline but are compressed in the incident summary; source records and evidence IDs are never removed. Events may support more than one specifically matching rule when their predicates independently match; no rule is treated as proof of root cause.

## Campaigns

Bounded windows keep incidents honest but fragment sustained activity: a brute force that runs for hours becomes thousands of 120-second incidents. A **campaign** is a summary layer on top of incidents, never a wider incident:

- it links consecutive incidents of the same rule and the same known grouping key when the gap between one incident's last event and the next incident's first event is at most the rule window;
- for background activity (crashes, hangs, service failures, installed services, DNS time-outs, startups, shutdowns and unmatched messages) five or more windows of one key form one campaign over the whole log, whatever lies between them: a message that returns every hour is one thing to look at. Sign-in rules keep the adjacency rule above;
- it needs at least two incidents; isolated (unknown-key) and untimed incidents never join one;
- it carries a deterministic `campaign-…` ID derived from the rule and the ordered incident IDs, the time span, the incident IDs, the total evidence count, the highest severity and a reason that makes no causal claim;
- each member incident references it through `campaign_id`. Incident windows, evidence IDs and incident IDs are unchanged.

The Analysis workspace shows campaigns first and pages the remaining incidents by severity, so a large log stays readable.

## Audit outcome

Security events are logged at level 0 (“LogAlways”); success or failure lives in the `Keywords` bitmask. EventLens normalizes the audit-failure (`0x0010000000000000`) and audit-success (`0x0020000000000000`) bits into `outcome: "failure" | "success"`. The informational-noise filter treats audit failures as attention events, so failed sign-ins are not hidden by default.

## Source integrity

When several files are opened together, `sources` lists each one with its name, SHA-256, size, number of events and status, and `source_info` is empty. Event IDs then start with the number of the file (`2:1534`), and a record that is in more than one file (same computer, channel, record number, time, provider and event ID) is kept once and reported as `duplicate_records_removed`. Rules look across all files, because they group by host and not by file.

For a single uploaded file the API returns `source_info` with the SHA-256 and byte size of the exact uploaded bytes, computed in memory before parsing. Reports and exports include it so an analysis can be tied to the original file. The bundled demo has no `source_info`.
