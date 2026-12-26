import { describe, expect, it } from "vitest";
import { isInvestigationFile, readInvestigation, saveInvestigation } from "./investigation";
import { packText, packedAnalysis, retainAnalysisBytes, unpackText } from "./transfer";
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
  summary: "Prüfung ✓",
  fields: { "EventData.Note": 'a "quoted" value' },
});
const analysis = () =>
  ({ source: "System.evtx", events: [event("1"), event("2")], incidents: [] }) as unknown as Analysis;
const state = { bookmarks: ["2"], notes: "Eerst dit nakijken", selectedEventId: "2", activeIncidentId: "" };
const packed = async (value: unknown) => new Blob([(await packText(JSON.stringify(value))).bytes]);

describe("saved investigations", () => {
  it("come back exactly as they were saved", async () => {
    const data = analysis();
    const file = await saveInvestigation(data, state, "1.0.0");
    expect(new Uint8Array(await file.slice(0, 2).arrayBuffer())).toEqual(new Uint8Array([0x1f, 0x8b]));
    const opened = await readInvestigation(file);
    expect(opened.analysis).toEqual(data);
    expect(opened.state).toEqual(state);
    expect(JSON.parse(new TextDecoder().decode(opened.bytes))).toEqual(data);
  });

  it("use the bytes the server sent and can be saved again after opening", async () => {
    const data = analysis();
    retainAnalysisBytes(data, new TextEncoder().encode(JSON.stringify(data)).buffer);
    const first = await readInvestigation(await saveInvestigation(data, state, "1.0.0"));
    retainAnalysisBytes(first.analysis, first.bytes);
    expect(JSON.parse(await unpackText((await packedAnalysis(first.analysis))!))).toEqual(data);
    expect((await readInvestigation(await saveInvestigation(first.analysis, state, "1.0.0"))).analysis).toEqual(data);
  });

  it("drop references to records that are not there and cap the notes", async () => {
    const file = await packed({
      format: "eventlens-investigation",
      version: 1,
      state: { bookmarks: ["2", "99", 5], notes: "x".repeat(5000), selectedEventId: "99", activeIncidentId: "gone" },
      analysis: analysis(),
    });
    const opened = await readInvestigation(file);
    expect(opened.state).toEqual({
      bookmarks: ["2"],
      notes: "x".repeat(4000),
      selectedEventId: null,
      activeIncidentId: "",
    });
  });

  it("are refused when they are something else, damaged, newer or too large", async () => {
    await expect(readInvestigation(new Blob(["hello"]))).rejects.toThrow("not a readable");
    await expect(readInvestigation(new Blob([new Uint8Array([0x1f, 0x8b, 1, 2])]))).rejects.toThrow("not a readable");
    await expect(readInvestigation(await packed({ format: "other", version: 1 }))).rejects.toThrow("not a readable");
    const broken = { format: "eventlens-investigation", version: 1, analysis: { events: "x" } };
    await expect(readInvestigation(await packed(broken))).rejects.toThrow("not a readable");
    await expect(readInvestigation(await packed({ ...broken, version: 2 }))).rejects.toThrow("newer version");
    const file = await saveInvestigation(analysis(), state, "1.0.0");
    await expect(readInvestigation(file, 100)).rejects.toThrow("too large");
  });

  it("are recognized by their extension", () => {
    expect(isInvestigationFile({ name: "Case.EVENTLENS" })).toBe(true);
    expect(isInvestigationFile({ name: "System.evtx" })).toBe(false);
  });
});
