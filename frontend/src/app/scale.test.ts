import { describe, expect, it } from "vitest";
import { timeRuler } from "./scale";

const at = (iso: string) => Date.parse(iso);

describe("timeRuler", () => {
  it("covers the whole axis with alternating lengths on round times", () => {
    const { segments, ticks } = timeRuler(at("2026-09-09T08:31:02Z"), at("2026-09-09T10:04:00Z"), "utc");
    expect(segments[0].from).toBe(0);
    expect(segments.at(-1)?.to).toBe(1);
    segments.slice(1).forEach((segment, index) => {
      expect(segment.from).toBeCloseTo(segments[index].to, 10);
      expect(segment.dark).toBe(!segments[index].dark);
    });
    expect(ticks.map((tick) => tick.label)).toEqual([
      "08:40",
      "08:50",
      "09:00",
      "09:10",
      "09:20",
      "09:30",
      "09:40",
      "09:50",
      "10:00",
    ]);
  });

  it("names the day where a ruler crosses midnight", () => {
    const { ticks } = timeRuler(at("2026-09-09T20:00:00Z"), at("2026-09-10T04:00:00Z"), "utc");
    expect(ticks.find((tick) => tick.day)?.label).toBe("09-10");
  });

  it("has nothing to measure on a single instant and stays bounded over years", () => {
    expect(timeRuler(5, 5, "utc").segments).toEqual([]);
    expect(timeRuler(0, at("2100-01-01T00:00:00Z"), "utc").segments.length).toBeLessThanOrEqual(12);
  });
});
