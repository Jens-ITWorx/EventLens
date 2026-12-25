import { describe, expect, it } from "vitest";
import { createNarrowingFilter, filterEvents, uniqueProviders } from "./filter";
import type { EventItem } from "./types";

const events: EventItem[] = [
  {
    id: "1",
    timestamp: "2026-09-09T10:00:00Z",
    provider: "DNS Client",
    event_id: 1014,
    level: "warning",
    category: "network",
    summary: "DNS timeout",
    computer: "PC-01",
    fields: { Query: "api.example.test" },
  },
  {
    id: "2",
    timestamp: "2026-09-09T10:00:10Z",
    provider: "Kernel General",
    event_id: 12,
    level: "information",
    category: "system",
    summary: "System started",
    computer: "PC-01",
  },
  {
    id: "3",
    timestamp: "2026-09-09T10:10:20Z",
    provider: "Application Error",
    event_id: 1000,
    level: "error",
    category: "crash",
    summary: "Example.exe crashed",
    computer: "PC-01",
  },
];

const base = { search: "", category: "", level: "", provider: "", noiseMode: "all" as const };

describe("event filters", () => {
  it("combines category and attention filtering", () => {
    expect(filterEvents(events, { ...base, category: "system", noiseMode: "attention" })).toEqual([]);
    expect(filterEvents(events, { ...base, noiseMode: "attention" }).map((event) => event.id)).toEqual(["1", "3"]);
  });

  it("searches normalized evidence fields", () => {
    expect(filterEvents(events, { ...base, search: "api.example.test" }).map((event) => event.id)).toEqual(["1"]);
  });

  it("searches stable evidence IDs", () => {
    expect(filterEvents(events, { ...base, search: "2" }).map((event) => event.id)).toEqual(["2"]);
  });

  it("can focus an incident evidence set", () => {
    expect(filterEvents(events, { ...base, evidenceIds: new Set(["3"]) }).map((event) => event.id)).toEqual(["3"]);
  });

  it("keeps informational incident evidence when focus overrides noise suppression", () => {
    expect(
      filterEvents(events, { ...base, noiseMode: "attention", evidenceIds: new Set(["2"]) }).map((event) => event.id),
    ).toEqual(["2"]);
  });

  it("applies a symmetric time window around selected evidence", () => {
    expect(
      filterEvents(events, { ...base, anchorTimestamp: "2026-09-09T10:00:10Z", windowMinutes: 1 }).map(
        (event) => event.id,
      ),
    ).toEqual(["1", "2"]);
  });

  it("returns stable sorted provider options", () => {
    expect(uniqueProviders(events)).toEqual(["Application Error", "DNS Client", "Kernel General"]);
  });
});

describe("createNarrowingFilter", () => {
  it("returns exactly what filterEvents returns while a search is typed, widened and changed", async () => {
    const { createNarrowingFilter, filterEvents } = await import("./filter");
    const events = Array.from({ length: 60 }, (_, i) => ({
      id: `e${i}`,
      timestamp: null,
      timestamp_source: "missing",
      timestamp_valid: false,
      provider: i % 2 ? "Microsoft-Windows-Security-Auditing" : "Service Control Manager",
      event_id: 4600 + i,
      level: i % 3 ? "Information" : "Warning",
      channel: "Security",
      computer: `HOST-${i % 4}`,
      category: "authentication",
      summary: `user${i} logon`,
      fields: {},
    })) as unknown as Parameters<typeof filterEvents>[0];
    const narrowing = createNarrowingFilter();
    for (const search of ["u", "us", "user", "user4", "user42", "user4", "", "logon", "host", "user1"]) {
      const filters = { search, category: "", level: "", provider: "", noiseMode: "all" as const };
      expect(narrowing(events, filters).map((event) => event.id)).toEqual(
        filterEvents(events, filters).map((event) => event.id),
      );
    }
  });
});

it("does not reuse narrow results when the range, audit outcome or bookmarks change", () => {
  const filter = createNarrowingFilter();
  const rows = events.map((event, index) => ({
    ...event,
    outcome: index === 1 ? ("success" as const) : ("failure" as const),
  }));
  const query = { ...base, search: "pc-01" };
  const at = Date.parse(rows[1].timestamp ?? "");
  expect(filter(rows, { ...query, outcome: "success" })).toEqual([rows[1]]);
  expect(filter(rows, { ...query, outcome: "failure" })).toEqual([rows[0], rows[2]]);
  expect(filter(rows, { ...query, range: [at, at] })).toEqual([rows[1]]);
  expect(filter(rows, { ...query, bookmarks: new Set(["3"]) })).toEqual([rows[2]]);
  expect(filter(rows, query)).toEqual(rows);
});
