import { redactAnalysis, type RedactionProgress, type RedactionResult } from "./redact";
import { packedAnalysis, retainRedactedBytes, transferableCopy, unpackText } from "./transfer";
import type { Analysis } from "./types";
import type { RedactReply } from "./workers/redact.worker";

const cancellations = new WeakMap<Analysis, () => void>();
export function cancelRedaction(data: Analysis) {
  cancellations.get(data)?.();
  cancellations.delete(data);
  results.delete(data);
  listeners.delete(data);
}
const results = new WeakMap<Analysis, Promise<RedactionResult>>();
const listeners = new WeakMap<Analysis, Set<RedactionProgress>>();

/** Follow the progress of the background redaction of one analysis. Returns an unsubscribe function. */
export function onRedactionProgress(analysis: Analysis, listener: RedactionProgress): () => void {
  let set = listeners.get(analysis);
  if (!set) listeners.set(analysis, (set = new Set()));
  set.add(listener);
  return () => set.delete(listener);
}

function report(analysis: Analysis, done: number, total: number) {
  listeners.get(analysis)?.forEach((listener) => listener(done, total));
}

function runInline(analysis: Analysis): Promise<RedactionResult> {
  try {
    return Promise.resolve(redactAnalysis(analysis, (done, total) => report(analysis, done, total)));
  } catch (reason) {
    return Promise.reject(reason);
  }
}

/**
 * Redact in a Web Worker so large analyses never block the UI thread.
 * Results are cached per loaded analysis; the original object is never mutated.
 */
export function redactInBackground(analysis: Analysis): Promise<RedactionResult> {
  const cached = results.get(analysis);
  if (cached) return cached;
  const pending =
    typeof Worker === "undefined"
      ? runInline(analysis)
      : new Promise<RedactionResult>((resolve, reject) => {
          let worker: Worker;
          try {
            worker = new Worker(new URL("./workers/redact.worker.ts", import.meta.url), { type: "module" });
          } catch {
            runInline(analysis).then(resolve, reject);
            return;
          }
          cancellations.set(analysis, () => {
            worker.terminate();
            reject(new Error("Investigation closed"));
          });
          const fallback = () => {
            worker.terminate();
            runInline(analysis).then(resolve, reject);
          };
          worker.onmessage = ({ data: reply }: MessageEvent<RedactReply>) => {
            if ("progress" in reply) {
              report(analysis, ...reply.progress);
              return;
            }
            worker.terminate();
            if ("error" in reply) {
              runInline(analysis).then(resolve, reject);
              return;
            }
            // The worker returns the masked analysis as transferred JSON bytes; keep them packed for exports.
            unpackText(reply.packed)
              .then((text) => {
                const result = JSON.parse(text) as RedactionResult;
                retainRedactedBytes(result, reply.packed);
                resolve(result);
              })
              .catch(() => runInline(analysis).then(resolve, reject));
          };
          worker.onerror = (event) => {
            event.preventDefault();
            fallback();
          };
          void packedAnalysis(analysis).then((packed) => {
            try {
              if (packed) {
                const copy = transferableCopy(packed);
                worker.postMessage({ packed: copy }, [copy.bytes]);
              } else worker.postMessage({ analysis });
            } catch {
              fallback();
            }
          });
        });
  results.set(analysis, pending);
  pending.then(
    () => cancellations.delete(analysis),
    () => {
      if (results.get(analysis) === pending) {
        cancellations.delete(analysis);
        results.delete(analysis);
      }
    },
  );
  return pending;
}
