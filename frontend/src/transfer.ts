import type { RedactionResult } from "./redact";
import type { Analysis } from "./types";

/**
 * JSON bytes, gzip-compressed when the browser supports CompressionStream.
 *
 * Posting a 100,000-event object graph to a worker structured-clones it on the UI thread
 * (close to a second of blocking work). Transferring an ArrayBuffer moves ownership in O(1),
 * and the worker parses the JSON itself. Event JSON compresses ~15x, so keeping the packed
 * copy for later exports costs a few megabytes instead of a second object graph.
 */
export type Packed = { bytes: ArrayBuffer; gzip: boolean };

const canCompress = () =>
  typeof CompressionStream !== "undefined" && typeof DecompressionStream !== "undefined" && typeof Blob !== "undefined";

async function through(bytes: BlobPart, stream: CompressionStream | DecompressionStream): Promise<ArrayBuffer> {
  return new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer();
}

export async function packBytes(bytes: ArrayBuffer | Uint8Array<ArrayBuffer>): Promise<Packed> {
  if (canCompress()) {
    try {
      return { bytes: await through(bytes, new CompressionStream("gzip")), gzip: true };
    } catch {
      // Fall through: an uncompressed copy is still correct.
    }
  }
  const raw = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return { bytes: raw.slice().buffer, gzip: false };
}

export function packText(text: string): Promise<Packed> {
  return packBytes(new TextEncoder().encode(text));
}

export async function unpackText(packed: Packed): Promise<string> {
  const bytes = packed.gzip ? await through(packed.bytes, new DecompressionStream("gzip")) : packed.bytes;
  return new TextDecoder().decode(bytes);
}

/** A copy that can be transferred to a worker while the original stays available here. */
export function transferableCopy(packed: Packed): Packed {
  return { bytes: packed.bytes.slice(0), gzip: packed.gzip };
}

/** Read a JSON response once as bytes, so the same bytes can later be handed to workers. */
export async function readJsonResponse(response: Response): Promise<{ body: unknown; bytes: ArrayBuffer | null }> {
  try {
    const bytes = await response.arrayBuffer();
    return { body: JSON.parse(new TextDecoder().decode(bytes)), bytes };
  } catch {
    return { body: null, bytes: null };
  }
}

const sources = new WeakMap<Analysis, Promise<Packed | null>>();
const redacted = new WeakMap<RedactionResult, Packed>();

/**
 * Keep the exact API bytes that produced `analysis`, compressed, for worker hand-off.
 * Only call this with the bytes that were parsed into this very object: workers rebuild
 * the analysis from them, so any difference would let exports diverge from the UI.
 */
export function retainAnalysisBytes(analysis: Analysis, bytes: ArrayBuffer): void {
  sources.set(
    analysis,
    packBytes(bytes).catch(() => null),
  );
}

export function packedAnalysis(analysis: Analysis): Promise<Packed | null> {
  return sources.get(analysis) ?? Promise.resolve(null);
}

export function retainRedactedBytes(result: RedactionResult, packed: Packed): void {
  redacted.set(result, packed);
}

export function packedRedaction(result: RedactionResult): Packed | null {
  return redacted.get(result) ?? null;
}
