import { reportBlob, selectReport, type ReportFormat, type ReportScope, type ReportSelection } from "../reportScope";
import type { PreparedExport } from "../export";
import type { RedactionResult } from "../redact";
import { unpackText, type Packed } from "../transfer";
import type { Analysis } from "../types";

/**
 * Either a ready report (structured clone; the small-report path), or transferred packed JSON:
 * the masked RedactionResult when `redacted`, else the source analysis. The worker selects the
 * scope itself, so a large analysis is never cloned on the UI thread for an export.
 */
export type ExportRequest =
  | { report: PreparedExport; format: ReportFormat }
  | { packed: Packed; redacted: boolean; scope: ReportScope; selection: ReportSelection; format: ReportFormat };

async function prepare(data: ExportRequest): Promise<PreparedExport> {
  if ("report" in data) return data.report;
  const parsed = JSON.parse(await unpackText(data.packed)) as unknown;
  const prepared: PreparedExport = data.redacted
    ? { analysis: (parsed as RedactionResult).analysis, redaction: (parsed as RedactionResult).summary }
    : { analysis: parsed as Analysis, redaction: null };
  return selectReport(prepared, data.scope, data.selection);
}

self.onmessage = async ({ data }: MessageEvent<ExportRequest>) => {
  try {
    // A Blob is passed by reference, not copied, so the finished report costs nothing to return.
    self.postMessage(reportBlob(await prepare(data), data.format));
  } catch {
    self.postMessage({ error: true });
  }
};
