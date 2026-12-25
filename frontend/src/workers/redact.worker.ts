import { redactAnalysis } from "../redact";
import { packText, unpackText, type Packed } from "../transfer";
import type { Analysis } from "../types";
import { isAnalysis } from "../app/validation";

export type RedactRequest = { packed: Packed } | { analysis: Analysis };
export type RedactReply = { progress: [number, number] } | { packed: Packed } | { error: true };

const reply = (message: RedactReply, transfer: Transferable[] = []) => self.postMessage(message, { transfer });

self.onmessage = async ({ data }: MessageEvent<RedactRequest>) => {
  try {
    // Transferred JSON bytes are parsed here, off the UI thread, and validated like the UI validated them.
    const analysis = "packed" in data ? (JSON.parse(await unpackText(data.packed)) as unknown) : data.analysis;
    if (!isAnalysis(analysis)) throw new Error("Invalid analysis");
    const result = redactAnalysis(analysis, (done, total) => reply({ progress: [done, total] }));
    // Progress is throttled to one message per 2,000 events, so this queue stays bounded.
    const packed = await packText(JSON.stringify(result));
    reply({ packed }, [packed.bytes]);
  } catch {
    reply({ error: true });
  }
};
