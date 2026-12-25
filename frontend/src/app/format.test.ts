import { describe, expect, it } from "vitest";
import { formatClock, formatCompact, formatCount, formatDate, formatInstant, formatInstantRange } from "./format";

describe("format", () => {
  it("uses one en-US number style", () => {
    expect(formatCount(100000)).toBe("100,000");
    expect(formatCompact(950)).toBe("950");
    expect(formatCompact(1390)).toBe("1.4K");
  });

  it("formats dates and times ISO-style, independent of the browser locale", () => {
    expect(formatDate("2026-09-09T08:31:02Z", "utc")).toBe("2026-09-09");
    expect(formatClock("2026-09-09T08:31:02Z", "utc")).toBe("08:31 UTC");
    expect(formatInstant(Date.parse("2026-09-09T08:31:02Z"), "utc")).toBe("2026-09-09 08:31:02");
  });

  it("repeats the date in a range only when the day changes", () => {
    const at = (iso: string) => Date.parse(iso);
    expect(formatInstantRange(at("2026-09-09T08:41:53Z"), at("2026-09-09T08:42:20Z"), "utc")).toBe(
      "2026-09-09 08:41:53 – 08:42:20",
    );
    expect(formatInstantRange(at("2026-09-09T23:59:00Z"), at("2026-09-10T00:01:00Z"), "utc")).toBe(
      "2026-09-09 23:59:00 – 2026-09-10 00:01:00",
    );
  });
});
