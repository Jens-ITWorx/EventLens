import { isHighSeverity, markdownLines, type PreparedExport } from "./export";
import type { Campaign, EventItem, Incident } from "./types";

export const reportScopes = {
  all: "Entire investigation",
  incident: "Selected incident",
  campaign: "Selected campaign",
  timeline: "Visible Timeline events",
  hunting: "Hunting results",
  bookmarks: "Bookmarks",
} as const;
export type ReportScope = keyof typeof reportScopes;
export type ReportFormat = "markdown" | "json";

export type ReportSelection = {
  activeIncident: Incident | null;
  activeCampaign: Campaign | null;
  /** Only `id` is read, so a worker can receive `{ id }` stubs instead of full events. */
  visibleEvents: readonly Pick<EventItem, "id">[];
  huntingResults: readonly Pick<EventItem, "id">[];
  bookmarks: ReadonlySet<string>;
};

/** Filter AFTER masking so names learned from other records are still removed. Never infer
 * incident boundaries or rewrite source-level parser counts to match the selected records. */
export function selectReport(prepared: PreparedExport, scope: ReportScope, selection: ReportSelection): PreparedExport {
  if (scope === "all") return prepared;
  const { analysis } = prepared;
  let candidates = analysis.incidents;
  let ids: ReadonlySet<string>;
  if (scope === "incident" || scope === "campaign") {
    const members = new Set(
      scope === "incident" ? [selection.activeIncident?.id] : selection.activeCampaign?.incident_ids,
    );
    candidates = candidates.filter((incident) => members.has(incident.id));
    ids = new Set(candidates.flatMap((incident) => incident.evidence_event_ids));
  } else {
    ids =
      scope === "bookmarks"
        ? selection.bookmarks
        : new Set((scope === "timeline" ? selection.visibleEvents : selection.huntingResults).map((event) => event.id));
  }
  const events = analysis.events.filter((event) => ids.has(event.id));
  const complete = candidates.filter((incident) => incident.evidence_event_ids.every((id) => ids.has(id)));
  const partial = candidates.filter(
    (incident) => !complete.includes(incident) && incident.evidence_event_ids.some((id) => ids.has(id)),
  );
  const included = new Set(complete.map((incident) => incident.id));
  const campaigns = (analysis.campaigns ?? []).filter((campaign) =>
    campaign.incident_ids.every((id) => included.has(id)),
  );
  const retained = new Set(campaigns.map((campaign) => campaign.id));
  const incidents = complete.map((incident) =>
    incident.campaign_id && !retained.has(incident.campaign_id) ? { ...incident, campaign_id: null } : incident,
  );
  return {
    analysis: { ...analysis, events, incidents, campaigns },
    redaction: prepared.redaction,
    selection: {
      scope: reportScopes[scope],
      selected_events: events.length,
      source_events: analysis.events.length,
      omitted_incidents: partial.length,
      omitted_high_severity: partial.filter(isHighSeverity).length,
    },
  };
}

/** The selection a worker needs for `scope`: event lists shrink to ids, unrelated lists are dropped. */
export function transferableSelection(scope: ReportScope, selection: ReportSelection): ReportSelection {
  const ids = (events: readonly Pick<EventItem, "id">[]) => events.map(({ id }) => ({ id }));
  return {
    activeIncident: scope === "incident" ? selection.activeIncident : null,
    activeCampaign: scope === "campaign" ? selection.activeCampaign : null,
    visibleEvents: scope === "timeline" ? ids(selection.visibleEvents) : [],
    huntingResults: scope === "hunting" ? ids(selection.huntingResults) : [],
    bookmarks: scope === "bookmarks" ? selection.bookmarks : new Set(),
  };
}

const CHUNK_CHARS = 1 << 20;

/** Collects text into ~1 MiB Blob parts so no single string holds the whole report. */
function chunked(pieces: Iterable<string>): string[] {
  const parts: string[] = [];
  let buffer: string[] = [];
  let size = 0;
  for (const piece of pieces) {
    buffer.push(piece);
    size += piece.length;
    if (size >= CHUNK_CHARS) {
      parts.push(buffer.join(""));
      buffer = [];
      size = 0;
    }
  }
  if (buffer.length) parts.push(buffer.join(""));
  return parts;
}

function* joinLines(lines: Iterable<string>): Generator<string> {
  let first = true;
  for (const line of lines) {
    yield first ? line : "\n" + line;
    first = false;
  }
}

/**
 * Exactly `JSON.stringify(value, null, 2)` for a plain object, with every top-level array
 * (in practice `events`) emitted element by element instead of as one giant string.
 */
export function* jsonLines(value: Record<string, unknown>): Generator<string> {
  const entries = Object.entries(value).filter(
    ([, item]) => item !== undefined && typeof item !== "function" && typeof item !== "symbol",
  );
  if (!entries.length) {
    yield "{}";
    return;
  }
  yield "{\n";
  for (const [index, [key, item]] of entries.entries()) {
    yield "  " + JSON.stringify(key) + ": ";
    if (Array.isArray(item) && item.length) {
      yield "[\n";
      for (let at = 0; at < item.length; at++) {
        const element = item[at] as unknown;
        const text =
          element === undefined || typeof element === "function" || typeof element === "symbol"
            ? "null"
            : JSON.stringify(element, null, 2);
        yield "    " + text.replaceAll("\n", "\n    ") + (at + 1 < item.length ? ",\n" : "\n");
      }
      yield "  ]";
    } else yield JSON.stringify(item, null, 2).replaceAll("\n", "\n  ");
    yield index + 1 < entries.length ? ",\n" : "\n";
  }
  yield "}";
}

export function reportBlob(report: PreparedExport, format: ReportFormat): Blob {
  if (format === "markdown") {
    return new Blob(chunked(joinLines(markdownLines(report, !!report.redaction))), {
      type: "text/markdown;charset=utf-8",
    });
  }
  const { parse, ...subset } = report.analysis;
  const json = report.selection
    ? { ...subset, report_selection: { ...report.selection, source_parse: parse } }
    : report.analysis;
  return new Blob(chunked(jsonLines(json)), { type: "application/json" });
}
