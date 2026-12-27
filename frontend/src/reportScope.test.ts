import { describe, it, expect } from "vitest";
import { reportBlob, selectReport, type ReportSelection } from "./reportScope";
import { prepareExport } from "./export";
import type { Analysis, Campaign, EventItem, Incident } from "./types";
import { isAnalysis } from "./app/validation";

const event = (id: string): EventItem => ({
  id,
  timestamp: "2026-10-10T00:00:00Z",
  timestamp_valid: true,
  timestamp_source: "event",
  provider: "Test",
  event_id: 1,
  category: "other",
  level: "warning",
  summary: "Record for lab-user",
  fields: id === "3" ? { username: "lab-user" } : {},
});
const incident = (id: string, ids: string[]): Incident => ({
  id,
  campaign_id: "c",
  title: "Repeated warning",
  rule_id: "r",
  severity: "warning",
  category: "other",
  start: null,
  end: null,
  reasons: [],
  evidence_event_ids: ids,
  original_count: ids.length,
  compressed_count: 1,
});
const campaign: Campaign = {
  id: "c",
  incident_ids: ["a", "b"],
  event_count: 3,
  title: "Campaign",
  rule_id: "r",
  severity: "warning",
  category: "other",
  start: "2026-10-10T00:00:00Z",
  end: "2026-10-10T00:00:05Z",
  reasons: [],
};
const data: Analysis = {
  source: "test.evtx",
  events: ["1", "2", "3", "4"].map(event),
  incidents: [incident("a", ["1", "2"]), incident("b", ["3"])],
  campaigns: [campaign],
  parse: {
    status: "partial",
    parser: "test",
    parsed_events: 4,
    records_seen: 5,
    skipped_records: 1,
    issue_count: 0,
    duration_ms: 2,
    issues: [],
    truncated: true,
  },
};
const selection: ReportSelection = {
  activeIncident: data.incidents[0],
  activeCampaign: campaign,
  visibleEvents: data.events.slice(0, 1),
  huntingResults: data.events.slice(1, 3),
  bookmarks: new Set(["4", "2", "2"]),
};
const prepared = prepareExport(data, true);
describe("Report selection", () => {
  it("includes the full campaign or just a single incident with no dangling campaign reference", () => {
    const both = selectReport(prepared, "campaign", selection).analysis;
    expect(both.events.map((item) => item.id)).toEqual(["1", "2", "3"]);
    expect(both.campaigns).toHaveLength(1);
    expect(both.incidents).toHaveLength(2);
    const one = selectReport(prepared, "incident", selection).analysis;
    expect(one.events).toHaveLength(2);
    expect(one.campaigns).toEqual([]);
    expect(one.incidents[0].campaign_id).toBeNull();
    expect(data.incidents[0].campaign_id).toBe("c");
  });
  it("keeps masking context from excluded records and exports only complete groups", async () => {
    const timeline = selectReport(prepared, "timeline", selection);
    expect(timeline.analysis.incidents).toEqual([]);
    const markdown = await reportBlob(timeline, "markdown").text();
    expect(markdown).toContain("1 of 4 source events");
    expect(markdown).toContain("PARTIAL");
    expect(markdown).not.toContain("lab-user");
    expect(selectReport(prepared, "hunting", selection).analysis.incidents.map((item) => item.id)).toEqual(["b"]);
  });
  it("keeps bookmarks in source order without silently broadening an empty selection", () => {
    expect(selectReport(prepared, "bookmarks", selection).analysis.events.map((item) => item.id)).toEqual(["2", "4"]);
    expect(selectReport(prepared, "incident", { ...selection, activeIncident: null }).analysis.events).toEqual([]);
    expect(selectReport(prepared, "campaign", { ...selection, activeCampaign: null }).analysis.events).toEqual([]);
  });
  it("preserves source parse metadata separately from selected events", async () => {
    const subset = selectReport(prepared, "bookmarks", selection);
    const json = JSON.parse(await reportBlob(subset, "json").text());
    expect(json.report_selection.source_parse).toEqual(data.parse);
    expect(json.report_selection.selected_events).toBe(2);
    expect(isAnalysis(json)).toBe(true);
    expect(JSON.parse(await reportBlob(selectReport(prepared, "all", selection), "json").text())).toEqual(
      prepared.analysis,
    );
  });
});

describe("incidents that are only partly selected", () => {
  it("are named in the report instead of reading as no problem", async () => {
    const critical = { ...incident("a", ["1", "2"]), campaign_id: null, severity: "critical" };
    const source = { ...data, incidents: [critical], campaigns: [] };
    const none = { activeIncident: null, activeCampaign: null, visibleEvents: [], huntingResults: [] };
    const report = selectReport(prepareExport(source, false), "bookmarks", { ...none, bookmarks: new Set(["1"]) });
    const text = await reportBlob(report, "markdown").text();
    expect(text).toContain("Left out: 1 incident (1 high)");
    expect(text).not.toContain("- No high-severity incidents.");
    expect(report.selection).toMatchObject({ omitted_incidents: 1, omitted_high_severity: 1 });
  });

  it("names a reopened investigation as the origin", async () => {
    const report = prepareExport({ ...data, restored: true }, false);
    expect(await reportBlob(report, "markdown").text()).toContain("Origin: a saved investigation file");
  });
});
