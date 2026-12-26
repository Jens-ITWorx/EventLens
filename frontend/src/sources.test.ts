import { describe, expect, it } from "vitest";
import { isAnalysis } from "./app/validation";
import { analysisToMarkdown } from "./export";
import { redactAnalysis } from "./redact";
import type { Analysis } from "./types";

const event = (id: string) => ({
  id,
  timestamp: "2026-09-22T08:00:00Z",
  timestamp_source: "event",
  timestamp_valid: true,
  provider: "Provider",
  event_id: 1,
  level: "information",
  category: "system",
  summary: "Example",
  computer: "HOST-A",
  fields: {},
});
const source = (name: string, parsed_events: number) => ({
  name,
  parsed_events,
  status: "complete" as const,
  sha256: "a".repeat(64),
  size_bytes: 2048,
});
const analysis = {
  source: "jan-laptop.evtx + 1 more",
  events: [event("1:1"), event("2:1"), event("2:2")],
  incidents: [],
  sources: [source("jan-laptop.evtx", 1), source("piet-laptop.evtx", 2)],
} as unknown as Analysis;

describe("an analysis of several files", () => {
  it("is valid when the files account for every event", () => {
    expect(isAnalysis(analysis)).toBe(true);
    expect(isAnalysis({ ...analysis, sources: [] })).toBe(true);
    expect(isAnalysis({ ...analysis, sources: [source("a.evtx", 1)] })).toBe(false);
    expect(isAnalysis({ ...analysis, sources: [{ ...source("a.evtx", 3), sha256: "x" }] })).toBe(false);
  });

  it("masks every file name but keeps the files apart", () => {
    const result = redactAnalysis(analysis);
    expect(JSON.stringify(result.analysis)).not.toMatch(/laptop/);
    expect(result.analysis.sources?.map((file) => file.name)).toEqual([
      "[REDACTED_SOURCE] 1.evtx",
      "[REDACTED_SOURCE] 2.evtx",
    ]);
    expect(result.summary.sources).toBe(2);
  });

  it("lists the files in the report", () => {
    const markdown = analysisToMarkdown(analysis, false);
    expect(markdown).toMatch(/- File 1: jan-laptop\\?\.evtx; 1 event;/);
    expect(markdown).toMatch(/- File 2: piet-laptop\\?\.evtx; 2 events;/);
    expect(analysisToMarkdown(analysis, true)).not.toMatch(/laptop/);
  });
});
