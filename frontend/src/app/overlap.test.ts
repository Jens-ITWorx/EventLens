import { describe, expect, it } from "vitest";
import type { Incident } from "../types";
import { coveringIncidents } from "./overlap";

const incident = (id: string, evidence: string[]): Incident => ({
  id,
  rule_id: "rule",
  start: null,
  end: null,
  title: id,
  category: "authentication",
  severity: "warning",
  reasons: [],
  evidence_event_ids: evidence,
  original_count: evidence.length,
  compressed_count: evidence.length,
});

describe("coveringIncidents", () => {
  it("links single failed sign-ins to the spray window that contains them", () => {
    const spray = incident("spray", ["1", "2", "3"]);
    const map = coveringIncidents([incident("a", ["1"]), incident("b", ["2"]), spray, incident("c", ["9"])]);
    expect(map.get("a")).toBe(spray);
    expect(map.get("b")).toBe(spray);
    expect(map.has("c")).toBe(false);
    expect(map.has("spray")).toBe(false);
  });

  it("ignores partial overlap and equal evidence sets", () => {
    const map = coveringIncidents([
      incident("a", ["1", "2"]),
      incident("b", ["2", "3", "4"]),
      incident("c", ["1", "2"]),
    ]);
    expect(map.size).toBe(0);
  });

  it("picks the broadest covering incident", () => {
    const wide = incident("wide", ["1", "2", "3", "4"]);
    const map = coveringIncidents([incident("a", ["1"]), incident("mid", ["1", "2"]), wide]);
    expect(map.get("a")).toBe(wide);
    expect(map.get("mid")).toBe(wide);
  });
});
