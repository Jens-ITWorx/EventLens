import { describe, expect, it } from "vitest";
import { analysisToMarkdown, markdownFromPrepared } from "./export";
import { redactAnalysis, type RedactionResult } from "./redact";
import { jsonLines, reportBlob, selectReport, transferableSelection, type ReportSelection } from "./reportScope";
import { packBytes, packText, readJsonResponse, transferableCopy, unpackText } from "./transfer";
import type { Analysis, EventItem } from "./types";

function event(index: number): EventItem {
  return {
    id: `rec-${index}`,
    timestamp: `2026-11-20T08:${String(index % 60).padStart(2, "0")}:00Z`,
    timestamp_source: "event",
    timestamp_valid: true,
    provider: "Microsoft-Windows-Security-Auditing",
    event_id: 4625,
    level: "information",
    channel: "Security",
    computer: `FILESRV-${index % 3}.corp.example`,
    category: "authentication",
    summary: `Failed sign-in for alice${index % 4}`,
    outcome: index % 2 ? "failure" : null,
    fields: {
      "EventData.TargetUserName": `alice${index % 4}`,
      "EventData.IpAddress": `10.1.2.${index % 9}`,
      "EventData.Note": 'quote " backslash \\ line\nbreak \u2028 é',
    },
  };
}

function analysis(count: number): Analysis {
  const events = Array.from({ length: count }, (_, index) => event(index));
  return {
    source: "FILESRV-0 export.evtx",
    events,
    incidents: [
      {
        id: "inc-1",
        rule_id: "windows.security.failed-logon",
        start: events[0]?.timestamp ?? null,
        end: events[1]?.timestamp ?? null,
        title: "Failed sign-ins for alice0 on FILESRV-0.corp.example",
        category: "authentication",
        severity: "warning",
        reasons: ["2 failures from 10.1.2.0"],
        evidence_event_ids: events.slice(0, 2).map(({ id }) => id),
        original_count: 2,
        compressed_count: 2,
      },
    ],
    campaigns: [],
    parse: null,
    source_info: { sha256: "a".repeat(64), size_bytes: 1234 },
  };
}

const selection = (data: Analysis): ReportSelection => ({
  activeIncident: data.incidents[0],
  activeCampaign: null,
  visibleEvents: data.events.slice(0, 7),
  huntingResults: data.events.slice(3, 5),
  bookmarks: new Set([data.events[4].id]),
});

describe("packed transfer", () => {
  it("round-trips text through gzip and keeps the original after a transferable copy", async () => {
    const text = JSON.stringify(analysis(500));
    const packed = await packText(text);
    expect(packed.gzip).toBe(true);
    expect(packed.bytes.byteLength).toBeLessThan(text.length / 5);
    const copy = transferableCopy(packed);
    structuredClone(copy, { transfer: [copy.bytes] });
    expect(copy.bytes.byteLength).toBe(0); // detached by the transfer
    expect(await unpackText(packed)).toBe(text);
  });

  it("falls back to an uncompressed copy of the input bytes", async () => {
    const original = CompressionStream;
    // @ts-expect-error simulate a browser without CompressionStream
    globalThis.CompressionStream = undefined;
    try {
      const bytes = new TextEncoder().encode("plain");
      const packed = await packBytes(bytes);
      expect(packed.gzip).toBe(false);
      bytes[0] = 0; // the packed copy does not alias the caller's buffer
      expect(await unpackText(packed)).toBe("plain");
    } finally {
      globalThis.CompressionStream = original;
    }
  });

  it("reads a JSON response once as bytes", async () => {
    const { body, bytes } = await readJsonResponse(new Response('{"a":1}'));
    expect(body).toEqual({ a: 1 });
    expect(new TextDecoder().decode(bytes ?? new ArrayBuffer(0))).toBe('{"a":1}');
    expect((await readJsonResponse(new Response("not json"))).body).toBeNull();
  });
});

describe("streamed report output", () => {
  it("emits exactly JSON.stringify(value, null, 2)", () => {
    const samples: Record<string, unknown>[] = [
      {},
      { events: [] },
      { a: undefined, b: () => 1, c: null },
      { events: [1, undefined, { x: [1, { y: "z\n" }] }], after: { nested: [] } },
      analysis(25) as unknown as Record<string, unknown>,
    ];
    for (const sample of samples) expect([...jsonLines(sample)].join("")).toBe(JSON.stringify(sample, null, 2));
  });

  it("builds the same Blob contents as the single-string output", async () => {
    const data = analysis(40);
    const prepared = { analysis: data, redaction: null };
    expect(await reportBlob(prepared, "markdown").text()).toBe(markdownFromPrepared(prepared, false));
    expect(await reportBlob(prepared, "json").text()).toBe(JSON.stringify(data, null, 2));
  });

  it("lets a worker rebuild the identical redacted report from packed bytes and id-only selections", async () => {
    const data = analysis(60);
    const masked = redactAnalysis(data);
    const main = { analysis: masked.analysis, redaction: masked.summary };
    const packed = await packText(JSON.stringify(masked));
    const parsed = JSON.parse(await unpackText(packed)) as RedactionResult;
    for (const scope of ["all", "incident", "timeline", "hunting", "bookmarks"] as const) {
      const sent = structuredClone(transferableSelection(scope, selection(data)));
      const fromWorker = selectReport({ analysis: parsed.analysis, redaction: parsed.summary }, scope, sent);
      const fromMain = selectReport(main, scope, selection(data));
      for (const format of ["json", "markdown"] as const) {
        const text = await reportBlob(fromWorker, format).text();
        expect(text).toBe(await reportBlob(fromMain, format).text());
        // The optimisation must never reveal a value the masked export hid.
        for (const secret of ["FILESRV-0", "alice0", "10.1.2.3", "corp.example"]) expect(text).not.toContain(secret);
      }
    }
  });

  it("only sends ids for the selected scope", () => {
    const sent = transferableSelection("timeline", selection(analysis(10)));
    expect(sent.visibleEvents).toEqual(
      analysis(10)
        .events.slice(0, 7)
        .map(({ id }) => ({ id })),
    );
    expect(sent.huntingResults).toEqual([]);
    expect(sent.activeIncident).toBeNull();
    expect(sent.bookmarks.size).toBe(0);
  });

  it("keeps the existing markdown entry point unchanged", () => {
    const data = analysis(5);
    expect(analysisToMarkdown(data)).toBe(markdownFromPrepared({ ...redactAnalysisPrepared(data) }, true));
  });
});

function redactAnalysisPrepared(data: Analysis) {
  const result = redactAnalysis(data);
  return { analysis: result.analysis, redaction: result.summary };
}
