import { describe, expect, it } from "vitest";
import { missingRecordsText } from "./completeness";
import { isAnalysis } from "./validation";
import { markdownLines } from "../export";
import type { Analysis, ParseStats } from "../types";

const parse: ParseStats = {
  parser: "evtx-rs",
  status: "partial",
  parsed_events: 1,
  records_seen: 1,
  skipped_records: 2,
  expected_records: 1_234,
  missing_records: 1_233,
  missing_start: "2026-01-01T00:00:00Z",
  missing_end: "2026-01-02T03:04:05Z",
  issue_count: 0,
  truncated: false,
  duration_ms: 1,
  issues: [],
};
const analysis = (changes: Partial<ParseStats> = {}): Analysis => ({
  source: "a.evtx",
  incidents: [],
  events: [
    {
      id: "1",
      timestamp: "2026-01-03T00:00:00Z",
      timestamp_source: "event",
      timestamp_valid: true,
      provider: "P",
      event_id: 1,
      level: "information",
      category: "other",
      summary: "s",
    },
  ],
  parse: { ...parse, ...changes },
});

describe("missing records", () => {
  it("states how many records are missing and from when", () => {
    expect(missingRecordsText(parse, "utc")).toBe(
      "1,233 of 1,234 records in this file are missing, written between 2026-01-01 00:00:00 UTC and 2026-01-02 03:04:05 UTC",
    );
  });

  it("uses one moment for one record and stays silent without a count", () => {
    const one = { ...parse, missing_records: 1, missing_end: parse.missing_start };
    expect(missingRecordsText(one, "utc")).toBe(
      "1 of 1,234 records in this file is missing, written at 2026-01-01 00:00:00 UTC",
    );
    expect(missingRecordsText({ ...parse, missing_start: null, missing_end: null }, "utc")).toBe(
      "1,233 of 1,234 records in this file are missing",
    );
    expect(missingRecordsText({ ...parse, missing_records: 0 }, "utc")).toBe("");
    expect(missingRecordsText({ ...parse, expected_records: null, missing_records: null }, "utc")).toBe("");
  });

  it("is part of the Markdown report", () => {
    const text = [...markdownLines({ analysis: analysis(), redaction: null }, false)].join("\n");
    expect(text).toContain("1,233 of 1,234 records in this file are missing");
  });

  it("accepts the new fields and older responses, and rejects malformed ones", () => {
    expect(isAnalysis(analysis())).toBe(true);
    expect(
      isAnalysis(analysis({ expected_records: null, missing_records: null, missing_start: null, missing_end: null })),
    ).toBe(true);
    const { expected_records: _a, missing_records: _b, missing_start: _c, missing_end: _d, ...older } = parse;
    expect(isAnalysis({ ...analysis(), parse: older })).toBe(true);
    expect(isAnalysis(analysis({ missing_records: -1 }))).toBe(false);
    expect(isAnalysis(analysis({ missing_start: "yesterday" }))).toBe(false);
  });
});
