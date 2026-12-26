import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { exportStem } from "./app/format";
import { onRedactionProgress, redactInBackground, cancelRedaction } from "./redactClient";
import type { RedactionResult } from "./redact";
import type { Analysis } from "./types";
import {
  selectReport,
  transferableSelection,
  type ReportScope,
  type ReportFormat,
  type ReportSelection,
  reportBlob,
} from "./reportScope";
import type { PreparedExport } from "./export";
import { packedAnalysis, packedRedaction, transferableCopy } from "./transfer";
import type { ExportRequest } from "./workers/export.worker";

export function saveFile(filename: string, blob: Blob) {
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  document.body.appendChild(anchor);
  try {
    anchor.click();
  } finally {
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(href), 1000);
  }
}

type ExportSource = { redacted: boolean; scope: ReportScope; selection: ReportSelection };

async function renderReport(
  report: PreparedExport,
  format: ReportFormat,
  signal: AbortSignal,
  source: ExportSource & { packed: Promise<ReturnType<typeof packedRedaction>> },
): Promise<Blob> {
  if (report.analysis.events.length <= 32 || typeof Worker === "undefined") return reportBlob(report, format);
  const packed = await source.packed;
  if (signal.aborted) throw new Error("Export stopped");
  let request: ExportRequest;
  let transfer: Transferable[] = [];
  if (packed) {
    // Hand over a copy of the compressed JSON (a few MB) instead of cloning the analysis here.
    const copy = transferableCopy(packed);
    request = {
      packed: copy,
      redacted: source.redacted,
      scope: source.scope,
      selection: transferableSelection(source.scope, source.selection),
      format,
    };
    transfer = [copy.bytes];
  } else request = { report, format };
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./workers/export.worker.ts", import.meta.url), { type: "module" });
    const stop = () => {
      worker.terminate();
      signal.removeEventListener("abort", stop);
      reject(new Error("Export stopped"));
    };
    signal.addEventListener("abort", stop, { once: true });
    worker.onerror = stop;
    worker.onmessageerror = stop;
    worker.onmessage = ({ data }: MessageEvent<Blob | { error: true }>) => {
      if (!(data instanceof Blob)) return stop();
      worker.terminate();
      signal.removeEventListener("abort", stop);
      resolve(data);
    };
    try {
      worker.postMessage(request, transfer);
    } catch {
      stop();
    }
  });
}

type Params = ReportSelection & {
  initialNotes: string;
  data: Analysis | null;
  onReports: boolean;
  redactExports: boolean;
};
export function useReports({
  data,
  initialNotes,
  onReports,
  redactExports,
  activeIncident,
  activeCampaign,
  visibleEvents,
  huntingResults,
  bookmarks,
}: Params) {
  const [source, setSource] = useState(data);
  const [scope, setScope] = useState<ReportScope>("all");
  const [notes, setNotes] = useState("");
  const [masked, setMasked] = useState<RedactionResult | null>(null);
  const [redactionProgress, setProgress] = useState<[number, number] | null>(null);
  const [redactionFailed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  if (source !== data) {
    setSource(data);
    setScope("all");
    setNotes(initialNotes);
    setMasked(null);
    setFailed(false);
    setProgress(null);
  }
  useEffect(
    () => () => {
      if (data) cancelRedaction(data);
    },
    [data],
  );
  useEffect(() => {
    // Avoid a full structured clone during large Timeline and Related interactions.
    if (!data || !redactExports || masked || (!onReports && data.events.length >= 5000)) return;
    let active = true;
    const start = () => {
      setFailed(false);
      redactInBackground(data).then(
        (result) => {
          if (active) setMasked(result);
        },
        () => {
          if (active) setFailed(true);
        },
      );
    };
    const unsubscribe = onRedactionProgress(data, (done, total) => {
      if (active) setProgress([done, total]);
    });
    const idle = !onReports && typeof window.requestIdleCallback === "function";
    const timer = idle
      ? window.requestIdleCallback(start, { timeout: 5000 })
      : window.setTimeout(start, onReports ? 0 : 1500);
    return () => {
      active = false;
      unsubscribe();
      if (idle) window.cancelIdleCallback(timer);
      else window.clearTimeout(timer);
    };
  }, [data, redactExports, masked, onReports, retry]);
  const report = useMemo(() => {
    if (!onReports || !data || (redactExports && !masked)) return null;
    const prepared =
      redactExports && masked
        ? { analysis: masked.analysis, redaction: masked.summary }
        : { analysis: data, redaction: null };
    return selectReport(prepared, scope, { activeIncident, activeCampaign, visibleEvents, huntingResults, bookmarks });
  }, [
    data,
    masked,
    redactExports,
    scope,
    onReports,
    activeIncident,
    activeCampaign,
    visibleEvents,
    huntingResults,
    bookmarks,
  ]);
  const [job, setJob] = useState<{ format: ReportFormat; preview: boolean } | null>(null);
  const [feedback, setFeedback] = useState("");
  const [preview, setPreview] = useState<{ format: ReportFormat; text: string; more: boolean } | null>(null);
  const pending = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    setJob(null);
    setPreview(null);
    setFeedback("");
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [report]);
  async function output(format: ReportFormat, previewOnly = false) {
    if (!data || !report || pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setJob({ format, preview: previewOnly });
    setFeedback("");
    try {
      const selection = { activeIncident, activeCampaign, visibleEvents, huntingResults, bookmarks };
      const packed =
        redactExports && masked
          ? Promise.resolve(packedRedaction(masked))
          : redactExports
            ? null
            : packedAnalysis(data);
      const blob = await renderReport(report, format, controller.signal, {
        redacted: redactExports,
        scope,
        selection,
        packed: packed ?? Promise.resolve(null),
      });
      if (controller.signal.aborted) return;
      if (previewOnly) {
        const limit = 65536;
        const text = await blob.slice(0, limit).text();
        if (!controller.signal.aborted) setPreview({ format, text, more: blob.size > limit });
      } else {
        const stem = redactExports ? "redacted" : exportStem(data.source);
        const filename =
          stem + "-eventlens" + (scope === "all" ? "" : "-" + scope) + (format === "json" ? ".json" : ".md");
        saveFile(filename, blob);
        setFeedback("Download requested · " + filename);
      }
    } catch {
      if (!controller.signal.aborted) setFeedback("Unable to prepare the report. Try again.");
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setJob(null);
      }
    }
  }
  return {
    scope,
    setScope,
    notes,
    setNotes,
    report,
    preview,
    closePreview: () => setPreview(null),
    job,
    feedback,
    output,
    campaign: activeCampaign,
    incident: activeIncident,
    retryRedaction: () => setRetry((n) => n + 1),
    redactionPreview: masked?.summary,
    redactionPending: !masked,
    redactionProgress,
    redactionFailed,
  };
}
