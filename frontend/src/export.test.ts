import { describe, expect, it } from "vitest";
import { analysisToMarkdown, prepareExport } from "./export";
import type { Analysis } from "./types";

const analysis: Analysis = {
  source: "demo.evtx",
  incidents: [],
  events: [
    {
      id: "1",
      timestamp: "2026-09-09T10:00:00Z",
      provider: "Security",
      event_id: 4625,
      level: "warning",
      category: "authentication",
      summary: "Login for admin@example.com",
      computer: "PC-01",
      fields: { "EventData.TargetUserName": "admin" },
    },
  ],
};

describe("export", () => {
  it("redacts by default", () => {
    const prepared = prepareExport(analysis, true);
    expect(prepared.analysis.events[0].computer).toMatch(/^\[REDACTED_HOST_\d+\]$/);
    expect(prepared.analysis.source).toBe("[REDACTED_SOURCE].evtx");
    expect(prepared.redaction?.total).toBeGreaterThan(0);
  });

  it("produces an incident/evidence markdown report", () => {
    const markdown = analysisToMarkdown(analysis, true);
    expect(markdown).toContain("# EventLens incident report — [REDACTED_SOURCE].evtx");
    expect(markdown).toMatch(/\[REDACTED_EMAIL_\d+\]/);
    expect(markdown).toContain("## Evidence events");
  });

  it("escapes markdown control syntax from untrusted event text", () => {
    const malicious: Analysis = {
      source: "report#](https://example.invalid).evtx",
      incidents: [
        {
          id: "i",
          rule_id: "rule|x",
          start: null,
          end: null,
          title: "# heading",
          category: "other",
          severity: "warning",
          reasons: ["![x](https://example.invalid/a) <img src=x> ``` | table |"],
          evidence_event_ids: ["1"],
          original_count: 1,
          compressed_count: 1,
        },
      ],
      events: [
        {
          id: "1",
          timestamp: null,
          provider: "Provider",
          event_id: 1,
          level: "warning",
          category: "other",
          summary: "# heading [click](https://example.invalid) <script>alert(1)</script>",
          fields: { payload: "```\n| remote |" },
        },
      ],
    };
    const markdown = analysisToMarkdown(malicious, false);
    expect(markdown).not.toContain("\n![x](https://example.invalid/a)");
    expect(markdown).not.toContain("\n<img");
    expect(markdown).not.toContain("\n<script>");
    expect(markdown).toContain("unknown timestamp");
    expect(markdown).toContain("https://example.invalid");
  });

  it("keeps partial completeness metadata aligned across JSON and Markdown", () => {
    const partial: Analysis = {
      ...analysis,
      parse: {
        parser: "evtx-rs",
        status: "partial",
        parsed_events: 1,
        records_seen: 4,
        skipped_records: 2,
        issue_count: 1,
        truncated: true,
        truncation_reason: "event_limit_reached",
        duration_ms: 12,
        issues: [
          {
            code: "event_limit_reached",
            record_id: 4,
            message: "later records were not analyzed",
            skipped_record: true,
          },
        ],
      },
    };
    const json = prepareExport(partial, false).analysis;
    const markdown = analysisToMarkdown(partial, false);
    expect(json.parse?.status).toBe("partial");
    expect(json.parse?.skipped_records).toBe(2);
    expect(markdown).toContain("PARTIAL — incident reconstruction may be incomplete");
    expect(markdown).toContain("event_limit_reached");
    expect(markdown).toContain("skipped 2");
  });
});

describe("markdown report readability", () => {
  const incident = (id: string, severity: string, start: string, title: string) => ({
    id,
    rule_id: "windows.rule",
    start,
    end: start,
    title,
    category: "other",
    severity,
    reasons: ["Two records were temporally related; no causal claim is made."],
    evidence_event_ids: ["1"],
    original_count: 1,
    compressed_count: 1,
  });
  const report = analysisToMarkdown(
    {
      ...analysis,
      incidents: [
        incident("a", "information", "2026-09-09T09:00:00Z", "Startup"),
        incident("b", "warning", "2026-09-09T09:30:00Z", "Later warning"),
        incident("c", "error", "2026-09-09T10:00:00Z", "Crash"),
        incident("d", "warning", "2026-09-09T09:10:00Z", "Earlier warning"),
      ],
    },
    false,
  );

  it("uses the interface's severity words and keeps the raw level", () => {
    expect(report).toContain("- Severity: High (error)");
    expect(report).toContain("- Severity: Medium (warning)");
    expect(report).toContain("- Severity: Info (information)");
  });

  it("orders incidents by severity, then time, like the Analysis register", () => {
    const order = ["### Crash", "### Earlier warning", "### Later warning", "### Startup"].map((title) =>
      report.indexOf(title),
    );
    expect(order.every((position, index) => position > 0 && (index === 0 || position > order[index - 1]))).toBe(true);
  });

  it("opens with a summary of severities and high-severity incidents", () => {
    const summary = report.slice(report.indexOf("## Summary"), report.indexOf("## Incidents"));
    expect(summary).toContain("- 1 high, 2 medium, 1 info");
    expect(summary).toContain("Crash");
  });

  it("writes reasons as prose and counts without (s)", () => {
    expect(report).toContain("- Reason: Two records were temporally related; no causal claim is made.");
    expect(report).not.toMatch(/\(s\)/);
    expect(report).toContain("- Redaction: disabled");
    expect(analysisToMarkdown(analysis, true)).toMatch(/- Redaction: enabled \(\d+ replacements?\)/);
  });

  it("keeps the report header one unbroken list when optional facts are absent", () => {
    for (const markdown of [report, analysisToMarkdown(analysis, true)]) {
      const header = markdown.slice(markdown.indexOf("- Events:"), markdown.indexOf("## Summary"));
      expect(
        header
          .trimEnd()
          .split("\n")
          .filter((line) => !line.startsWith("- ")),
      ).toEqual([]);
      expect(markdown).not.toContain("\n\n\n");
    }
  });

  it("does not pad inline code unless the value touches a backtick", () => {
    expect(report).toContain("- Incident ID: `c`");
  });
});
