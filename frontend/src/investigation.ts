import type { Analysis } from "./types";
import { packText, packedAnalysis, unpackText } from "./transfer";
import { isAnalysis } from "./app/validation";

export const INVESTIGATION_EXTENSION = ".eventlens";
export const MAX_NOTES = 20_000;
const FORMAT = "eventlens-investigation";
const VERSION = 1;
const MAX_FILE_BYTES = 100 * 1024 * 1024;
/** A full 100,000-event analysis is about 70 MB of JSON; anything far beyond that is not one of ours. */
const MAX_JSON_BYTES = 400 * 1024 * 1024;
/**
 * Parsed JSON takes far more memory than its text: a few KB of zipped "[],[],…" can fill the tab. A full
 * analysis has some 300,000 objects and a few million values.
 */
const MAX_JSON_CONTAINERS = 2_000_000;
const MAX_JSON_VALUES = 30_000_000;

/** Counts objects, lists and separators outside strings, across chunks. */
function structureGuard(maxContainers: number): (chunk: Uint8Array) => boolean {
  let text = false;
  let escaped = false;
  let containers = 0;
  let values = 0;
  return (chunk) => {
    for (const byte of chunk) {
      if (escaped) escaped = false;
      else if (text) {
        if (byte === 0x5c) escaped = true;
        else if (byte === 0x22) text = false;
      } else if (byte === 0x22) text = true;
      else if (byte === 0x5b || byte === 0x7b) containers += 1;
      else if (byte === 0x2c) values += 1;
    }
    return containers <= maxContainers && values <= MAX_JSON_VALUES;
  };
}

export type InvestigationState = {
  bookmarks: string[];
  notes: string;
  selectedEventId: string | null;
  activeIncidentId: string;
};
export type Investigation = { analysis: Analysis; bytes: ArrayBuffer; state: InvestigationState };

/** A saved investigation that cannot be opened, with a message for the reader. */
export class InvestigationError extends Error {}

const unreadable = () => new InvestigationError("This is not a readable EventLens investigation. Nothing was changed.");

export function isInvestigationFile(file: Pick<File, "name">): boolean {
  return file.name.toLowerCase().endsWith(INVESTIGATION_EXTENSION);
}

/** One gzip-compressed JSON document, made in the browser: the analysis as it was received plus the reader's work. */
export async function saveInvestigation(
  analysis: Analysis,
  state: InvestigationState,
  appVersion: string,
): Promise<Blob> {
  const packed = await packedAnalysis(analysis);
  const body = packed ? await unpackText(packed) : JSON.stringify(analysis);
  const head = JSON.stringify({
    format: FORMAT,
    version: VERSION,
    app_version: appVersion,
    saved_at: new Date().toISOString(),
    state,
  });
  const file = await packText(`${head.slice(0, -1)},"analysis":${body}}`);
  return new Blob([file.bytes], { type: file.gzip ? "application/gzip" : "application/json" });
}

async function readBounded(file: Blob, limit: number, maxContainers: number): Promise<string> {
  const start = new Uint8Array(await file.slice(0, 2).arrayBuffer());
  const gzip = start[0] === 0x1f && start[1] === 0x8b;
  const stream = gzip ? file.stream().pipeThrough(new DecompressionStream("gzip")) : file.stream();
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  const parts: string[] = [];
  const withinStructure = structureGuard(maxContainers);
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit || !withinStructure(value)) {
      await reader.cancel();
      throw new InvestigationError("This investigation is too large to open.");
    }
    parts.push(decoder.decode(value, { stream: true }));
  }
  parts.push(decoder.decode());
  return parts.join("");
}

/** Read and check a saved investigation. It may have been edited, so nothing in it is trusted. */
export async function readInvestigation(
  file: Blob,
  limit = MAX_JSON_BYTES,
  maxContainers = MAX_JSON_CONTAINERS,
): Promise<Investigation> {
  if (file.size > MAX_FILE_BYTES) throw new InvestigationError("This investigation is too large to open.");
  let content: unknown;
  try {
    content = JSON.parse(await readBounded(file, limit, maxContainers));
  } catch (reason) {
    if (reason instanceof InvestigationError) throw reason;
    throw unreadable();
  }
  if (typeof content !== "object" || content === null) throw unreadable();
  const { format, version, state, analysis: stored } = content as Record<string, unknown>;
  if (format !== FORMAT) throw unreadable();
  if (typeof version === "number" && version > VERSION)
    throw new InvestigationError("This investigation was saved by a newer version of EventLens. Update to open it.");
  if (version !== VERSION || !isAnalysis(stored)) throw unreadable();
  const analysis: Analysis = { ...stored, restored: true };
  const saved = (typeof state === "object" && state !== null ? state : {}) as Record<string, unknown>;
  const events = new Set(analysis.events.map((event) => event.id));
  const { bookmarks, notes, selectedEventId, activeIncidentId } = saved;
  return {
    analysis,
    bytes: new TextEncoder().encode(JSON.stringify(analysis)).buffer,
    state: {
      bookmarks: Array.isArray(bookmarks) ? bookmarks.filter((id) => typeof id === "string" && events.has(id)) : [],
      notes: typeof notes === "string" ? notes.slice(0, MAX_NOTES) : "",
      selectedEventId: typeof selectedEventId === "string" && events.has(selectedEventId) ? selectedEventId : null,
      activeIncidentId:
        typeof activeIncidentId === "string" && analysis.incidents.some((incident) => incident.id === activeIncidentId)
          ? activeIncidentId
          : "",
    },
  };
}
