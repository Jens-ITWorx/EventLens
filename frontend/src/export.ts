import { missingRecordsText } from "./app/completeness";
import { formatBytes, levelLabel } from "./app/format";
import { redactAnalysis, type RedactionSummary } from "./redact";
import type { Analysis, Incident, ParseIssue } from "./types";

export type PreparedExport = {
  analysis: Analysis;
  redaction: RedactionSummary | null;
  selection?: {
    scope: string;
    selected_events: number;
    source_events: number;
    /** Incidents of which only a part of the evidence is selected, so they are not in the report. */
    omitted_incidents?: number;
    omitted_high_severity?: number;
  };
};

const REDACTION_TOKEN_RE = /^\[REDACTED_[A-Z]+(?:_\d+)?\](?:\.evtx)?$/;

function markdownText(value: string): string {
  const compact = value.replace(/[\r\n]+/g, " ");
  return compact
    .split(/(\[REDACTED_[A-Z]+(?:_\d+)?\])/g)
    .map((part) => {
      if (REDACTION_TOKEN_RE.test(part)) return part;
      return part
        .replaceAll("\\", "\\\\")
        .replaceAll("`", "\\`")
        .replaceAll("*", "\\*")
        .replaceAll("_", "\\_")
        .replaceAll("[", "\\[")
        .replaceAll("]", "\\]")
        .replaceAll("(", "\\(")
        .replaceAll(")", "\\)")
        .replaceAll("!", "\\!")
        .replaceAll("#", "\\#")
        .replaceAll(">", "\\>")
        .replaceAll("<", "\\<")
        .replaceAll("|", "\\|");
    })
    .join("");
}

function markdownCode(value: string): string {
  const normalized = value.replace(/[\r\n]+/g, " ↵ ");
  const runs = normalized.match(/`+/g) ?? [];
  const delimiter = "`".repeat(Math.max(1, ...runs.map((run) => run.length + 1)));
  // CommonMark strips one space on each side; pad only when the value itself starts or ends with a backtick.
  const pad = /^`|`$/.test(normalized) || normalized === "" ? " " : "";
  return `${delimiter}${pad}${normalized}${pad}${delimiter}`;
}

function plural(count: number, one: string, many = one + "s"): string {
  return `${count} ${count === 1 ? one : many}`;
}

const SEVERITY_RANK: Record<string, number> = { critical: 3, error: 2, warning: 1 };

/** The interface's words (High/Medium/Info) lead; the raw Windows level stays for forensic precision. */
function severityText(severity: string): string {
  const label = levelLabel(severity);
  return label === severity ? markdownText(severity) : `${label} (${markdownText(severity)})`;
}

/** Same order as the Analysis register: severity first, then time (source order breaks ties). */
function bySeverity<T extends { severity: string; start: string | null }>(items: T[]): T[] {
  const time = (value: string | null) => (value ? Date.parse(value) : NaN);
  return items
    .map((item, order) => ({ item, order, at: time(item.start) }))
    .sort(
      (a, b) =>
        (SEVERITY_RANK[b.item.severity] ?? 0) - (SEVERITY_RANK[a.item.severity] ?? 0) ||
        (Number.isFinite(a.at) && Number.isFinite(b.at) ? a.at - b.at : 0) ||
        a.order - b.order,
    )
    .map(({ item }) => item);
}

export function isHighSeverity(incident: Pick<Incident, "severity">): boolean {
  return (SEVERITY_RANK[incident.severity] ?? 0) >= 2;
}

function summaryLines(analysis: Analysis, selection: PreparedExport["selection"]): string[] {
  const tones = { high: 0, medium: 0, info: 0 };
  for (const incident of analysis.incidents) {
    const rank = SEVERITY_RANK[incident.severity] ?? 0;
    tones[rank >= 2 ? "high" : rank === 1 ? "medium" : "info"] += 1;
  }
  const high = bySeverity(analysis.incidents).filter(isHighSeverity);
  const omitted = selection?.omitted_incidents ?? 0;
  return [
    "## Summary",
    "",
    `- ${tones.high} high, ${tones.medium} medium, ${tones.info} info`,
    ...(high.length
      ? [
          "- High severity:",
          ...high.map((incident) => `  - ${markdownText(incident.title)} (${markdownCode(incidentWindow(incident))})`),
        ]
      : [omitted ? "- No complete high-severity incident in this selection." : "- No high-severity incidents."]),
    ...(omitted
      ? [
          `- Left out: ${plural(omitted, "incident")} (${selection?.omitted_high_severity ?? 0} high) of which only a part of the evidence is in this selection. Export the entire investigation to see ${omitted === 1 ? "it" : "them"}.`,
        ]
      : []),
    "",
  ];
}

function displayTime(value: string | null): string {
  return value ? value : "unknown timestamp (not used for temporal correlation)";
}

function issueLine(issue: ParseIssue): string {
  const record = issue.record_id == null ? "—" : String(issue.record_id);
  return `- ${markdownCode(issue.code)} · record ${markdownCode(record)} · ${markdownCode(issue.message)}`;
}

function incidentWindow(incident: Incident): string {
  return `${displayTime(incident.start)} → ${displayTime(incident.end)}`;
}

export function prepareExport(source: Analysis, redact: boolean): PreparedExport {
  if (!redact) return { analysis: source, redaction: null };
  const result = redactAnalysis(source);
  return { analysis: result.analysis, redaction: result.summary };
}

export function analysisToMarkdown(source: Analysis, redact = true): string {
  return markdownFromPrepared(prepareExport(source, redact), redact);
}

export function markdownFromPrepared(prepared: PreparedExport, redact: boolean): string {
  return [...markdownLines(prepared, redact)].join("\n");
}

/**
 * The report line by line. Per-event sections are yielded one event at a time, so a streaming
 * consumer never needs the whole document (or an array of every line) in memory at once.
 */
export function* markdownLines(prepared: PreparedExport, redact: boolean): Generator<string> {
  const analysis = prepared.analysis;
  const campaigns = analysis.campaigns ?? [];
  const lines = [
    `# EventLens incident report — ${markdownText(analysis.source)}`,
    "",
    ...(prepared.selection
      ? [
          `- Scope: ${markdownText(prepared.selection.scope)} (${prepared.selection.selected_events} of ${prepared.selection.source_events} source events)`,
          "- Only complete incident windows and campaigns are included. Parser details and redaction totals describe the source analysis.",
        ]
      : []),
    ...(analysis.restored
      ? [
          "- Origin: a saved investigation file, which can be edited. Events and SHA-256 values were not checked against the original log.",
        ]
      : []),
    `- Events: ${analysis.events.length}`,
    `- Incidents: ${analysis.incidents.length}`,
    `- Campaigns (recurring incidents): ${campaigns.length}`,
    ...(analysis.source_info
      ? [
          `- Source SHA-256: ${markdownCode(analysis.source_info.sha256)} (${formatBytes(analysis.source_info.size_bytes)})`,
        ]
      : []),
    ...(analysis.sources ?? []).map(
      (file, index) =>
        `- File ${index + 1}: ${markdownText(file.name)}; ${plural(file.parsed_events, "event")}; ${file.status}; SHA-256 ${markdownCode(file.sha256)} (${formatBytes(file.size_bytes)})`,
    ),
    `- Redaction: ${redact ? `enabled (${plural(prepared.redaction?.total ?? 0, "replacement")})` : "disabled"}`,
    analysis.parse
      ? `- Parser status: ${analysis.parse.status}; records seen ${analysis.parse.records_seen}; parsed ${analysis.parse.parsed_events}; skipped ${analysis.parse.skipped_records}; issues ${analysis.parse.issue_count}; truncated ${analysis.parse.truncated ? "yes" : "no"}`
      : "- Source: deterministic demo fixture",
    analysis.parse
      ? `- Analysis completeness: ${analysis.parse.status === "partial" ? "PARTIAL — incident reconstruction may be incomplete" : analysis.parse.status.toUpperCase()}`
      : "- Analysis completeness: DEMO fixture",
    ...(analysis.parse && missingRecordsText(analysis.parse, "utc", analysis.sources?.length)
      ? [`- Missing records: ${missingRecordsText(analysis.parse, "utc", analysis.sources?.length)}`]
      : []),
    ...(analysis.parse?.truncation_reason
      ? [`- Truncation reason: ${markdownCode(analysis.parse.truncation_reason)}`]
      : []),
    "",
  ];
  lines.push(...summaryLines(analysis, prepared.selection));
  if (analysis.parse?.issues.length) {
    lines.push("## Parser issues", "");
    const counts = Object.entries(analysis.parse.issue_counts ?? {});
    if (counts.length) lines.push(...counts.map(([code, count]) => `- ${markdownCode(code)}: ${count}`), "");
    lines.push(...analysis.parse.issues.map(issueLine));
    if (analysis.parse.issues_truncated) {
      lines.push(
        `- … ${analysis.parse.issue_count - analysis.parse.issues.length} further ${analysis.parse.issue_count - analysis.parse.issues.length === 1 ? "issue is" : "issues are"} counted above but not listed individually.`,
      );
    }
    lines.push("");
  }
  if (campaigns.length) {
    lines.push("## Campaigns", "");
    for (const campaign of bySeverity(campaigns)) {
      lines.push(
        `### ${markdownText(campaign.title)}`,
        `- Campaign ID: ${markdownCode(campaign.id)}`,
        `- Rule: ${markdownCode(campaign.rule_id)}`,
        `- Severity: ${severityText(campaign.severity)}`,
        `- Window: ${markdownCode(`${campaign.start} → ${campaign.end}`)}`,
        `- Incidents: ${campaign.incident_ids.length} · evidence events: ${campaign.event_count}`,
        `- Linked incident IDs: ${markdownCode(campaign.incident_ids.join(", "))}`,
        ...campaign.reasons.map((reason) => `- Reason: ${markdownText(reason)}`),
        "",
      );
    }
  }
  lines.push("## Incidents", "");
  for (const incident of bySeverity(analysis.incidents)) {
    lines.push(
      `### ${markdownText(incident.title)}`,
      `- Incident ID: ${markdownCode(incident.id)}`,
      `- Rule: ${markdownCode(incident.rule_id)}`,
      `- Severity: ${severityText(incident.severity)}`,
      `- Window: ${markdownCode(incidentWindow(incident))}`,
      `- Original events: ${incident.original_count} · compressed count: ${incident.compressed_count}`,
      `- Evidence: ${markdownCode(incident.evidence_event_ids.join(", "))}`,
      ...(incident.campaign_id ? [`- Campaign: ${markdownCode(incident.campaign_id)}`] : []),
      ...incident.reasons.map((reason) => `- Reason: ${markdownText(reason)}`),
      "",
    );
  }
  lines.push("## Evidence events", "");
  yield* lines;
  for (const event of analysis.events) {
    const section: string[] = [];
    section.push(
      `### ${markdownCode(displayTime(event.timestamp))} — ${markdownText(event.summary)}`,
      `- Record: ${markdownCode(event.id)}`,
      `- Provider: ${markdownCode(event.provider)}`,
      `- Channel: ${markdownCode(event.channel || "—")}`,
      `- Event ID: ${event.event_id ?? "—"}`,
      `- Level: ${severityText(event.level)}`,
      ...(event.outcome ? [`- Audit outcome: ${markdownText(event.outcome)}`] : []),
      `- Category: ${markdownText(event.category)}`,
      `- Computer: ${markdownCode(event.computer || "—")}`,
      `- Timestamp source: ${markdownCode(event.timestamp_source ?? (event.timestamp ? "event" : "missing"))}`,
      `- Timestamp valid: ${event.timestamp_valid === false ? "no" : "yes"}`,
    );
    for (const [key, value] of Object.entries(event.fields ?? {})) {
      section.push(`- ${markdownCode(key)}: ${markdownCode(value)}`);
    }
    section.push("");
    yield* section;
  }
  yield "_EventLens redaction is best effort. Review this report before sharing._";
  yield "";
}
