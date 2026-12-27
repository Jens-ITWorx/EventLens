import { useState } from "react";
import { analysisIndex } from "../app/indexes";
import type { useReports } from "../reports";
import { redactionTiles } from "../redact";
import { reportScopes, type ReportScope } from "../reportScope";
import "../reports.css";
import type { Analysis, EventItem } from "../types";
import { NotesField } from "../components/NotesField";
import { missingRecordsText } from "../app/completeness";
import { formatBytes, formatDateTime, sourceLabel, statusLabel } from "../app/format";
import type { TimestampDisplay } from "../app/model";
import { Icon } from "../components/icons";
import { EmptyState, WorkspaceHeader } from "../components/states";

export function ReportsView({
  data,
  redactExports,
  redactionPreview,
  redactionPending,
  redactionProgress,
  redactionFailed,
  scope,
  setScope,
  notes,
  setNotes,
  report,
  preview,
  closePreview,
  job,
  feedback,
  output,
  campaign,
  incident,
  retryRedaction,
  onRedactionChange,
  onSave,
  saveNotice,
  timestampDisplay,
  onOpenFile,
  onDemo,
}: ReturnType<typeof useReports> & {
  data: Analysis | null;
  redactExports: boolean;
  onRedactionChange: (value: boolean) => void;
  onSave: () => void;
  saveNotice: string;
  timestampDisplay: TimestampDisplay;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  const [comparison, setComparison] = useState(0);
  const sampleCount = report?.analysis.events.length ?? 0;
  const position = Math.max(0, Math.min(comparison, sampleCount - 1));
  const sample = report?.analysis.events[position];
  const [showOriginal, setShowOriginal] = useState(false);
  if (!data)
    return (
      <>
        <WorkspaceHeader
          title="Reports"
          description="Review completeness and privacy choices before exporting an investigation."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  const parse = data.parse;
  const hashOrigin = data.restored
    ? "SHA-256 as recorded in the saved investigation; not checked again"
    : "SHA-256 of the uploaded bytes, computed in memory before parsing";
  const empty = scope !== "all" && report?.analysis.events.length === 0;
  const disabled = !!job || !report || empty;
  const previewUnavailable = redactExports && (redactionFailed || redactionPending);
  const readiness = empty
    ? "No events in this selection"
    : previewUnavailable
      ? redactionFailed
        ? "Redaction preview unavailable"
        : "Preparing redaction preview"
      : parse?.status === "partial"
        ? "Review completeness before sharing"
        : redactExports
          ? "Ready to review and export"
          : "Privacy review recommended";
  return (
    <>
      <WorkspaceHeader
        title="Reports"
        description="Review the exact analysis metadata, parser issues and redaction behavior before sharing."
      />
      <section
        className={`export-readiness ${parse?.status === "partial" ? "partial" : redactExports && !previewUnavailable ? "ready" : "caution"}`}
      >
        <Icon name={parse?.status === "partial" || !redactExports ? "warning" : "export"} />
        <div>
          <strong>{readiness}</strong>
          <span>
            {empty
              ? "Change the report scope or select evidence first."
              : previewUnavailable
                ? "Downloads become available after the preview completes."
                : parse?.status === "partial"
                  ? "The parser retained a partial result; incident reconstruction may be incomplete."
                  : redactExports
                    ? "Redaction substitutions are enabled. Review the generated output before sharing."
                    : "Raw normalized evidence will be exported unless redaction is enabled."}
          </span>
        </div>
      </section>
      <div className="report-jump">
        <button type="button" className="text-button" onClick={() => document.getElementById("report-mask")?.focus()}>
          Review masking
        </button>
        <button type="button" className="text-button" onClick={() => document.getElementById("report-scope")?.focus()}>
          Choose report scope
        </button>
      </div>
      <div className="report-grid">
        <div className="report-column">
          <section className="report-card panel privacy-card">
            <div className="section-heading">
              <div>
                <h2>Redaction preview</h2>
              </div>
              <label className="toggle-control">
                <input
                  type="checkbox"
                  id="report-mask"
                  checked={redactExports}
                  onChange={(event) => onRedactionChange(event.target.checked)}
                />
                <span className="toggle-track" />
                <span>Redact export</span>
              </label>
            </div>
            <p>Redaction is best effort. Counts cover the full investigation. Review the export before sharing.</p>
            {redactExports && redactionFailed ? (
              <div className="raw-export-warning" role="alert">
                <Icon name="warning" />
                <span>
                  Redaction failed.{" "}
                  <button className="text-button" type="button" onClick={retryRedaction}>
                    Retry redaction
                  </button>
                </span>
              </div>
            ) : redactExports && redactionPending ? (
              <div className="redaction-pending" role="status">
                <span className="loading-spinner" aria-hidden="true" />
                {redactionProgress && redactionProgress[1] > 0 ? (
                  <>
                    Redacting {redactionProgress[0].toLocaleString("en-US")} of{" "}
                    {redactionProgress[1].toLocaleString("en-US")} events in the background…
                    <span className="redaction-meter" aria-hidden="true">
                      <i style={{ width: `${(redactionProgress[0] / redactionProgress[1]) * 100}%` }} />
                    </span>
                  </>
                ) : (
                  "Preparing redaction preview in the background…"
                )}
              </div>
            ) : redactExports ? (
              <>
                {redactionPreview && (
                  <div className="redaction-stats">
                    {redactionTiles(redactionPreview).map((tile) => (
                      <span key={tile.category}>
                        <strong>{tile.count.toLocaleString("en-US")}</strong>
                        {tile.label}
                        {tile.detail && <small>{tile.detail}</small>}
                      </span>
                    ))}
                  </div>
                )}
                {sample && (
                  <details className="untouched-fields">
                    <summary>Compare exported events</summary>
                    <div className="export-actions report-compare">
                      <button
                        className="text-button"
                        type="button"
                        disabled={!position}
                        onClick={() => setComparison(position - 1)}
                      >
                        Previous event
                      </button>
                      <span>
                        {(position + 1).toLocaleString("en-US")} of {sampleCount.toLocaleString("en-US")}
                      </span>
                      <button
                        className="text-button"
                        type="button"
                        disabled={position + 1 >= sampleCount}
                        onClick={() => setComparison(position + 1)}
                      >
                        Next event
                      </button>
                    </div>
                    <CompareTable
                      exported={sample}
                      original={showOriginal ? analysisIndex(data).eventById.get(sample.id) : undefined}
                      timestampDisplay={timestampDisplay}
                    />
                    <button
                      type="button"
                      className="text-button report-original-toggle"
                      aria-pressed={showOriginal}
                      onClick={() => setShowOriginal(!showOriginal)}
                    >
                      {showOriginal ? "Hide original values" : "Show original values next to the export"}
                    </button>
                  </details>
                )}
                {redactionPreview ? (
                  <>
                    <FieldsToCheck
                      keys={redactionPreview.untouchedFieldKeys}
                      count={redactionPreview.untouchedFieldCount}
                      title={["field is exported without masking", "fields are exported without masking"]}
                      advice="Redaction only masks values it recognises. Check these fields in the preview before sharing"
                    />
                    <FieldsToCheck
                      keys={redactionPreview.partlyMaskedFieldKeys}
                      count={redactionPreview.partlyMaskedFieldCount}
                      title={["field is masked in part", "fields are masked in part"]}
                      advice="The text around the masked values is exported as it is. Check these fields too"
                    />
                  </>
                ) : null}
              </>
            ) : (
              <div className="raw-export-warning">
                <Icon name="warning" />
                <span>Raw normalized evidence will be exported. Review carefully before sharing.</span>
              </div>
            )}
          </section>
          <section className="report-card panel export-card">
            <div className="section-heading">
              <div>
                <h2>Export report</h2>
              </div>
            </div>
            <label className="report-choice">
              <span>Report scope</span>
              <select
                id="report-scope"
                value={scope}
                onChange={(event) => {
                  setScope(event.target.value as ReportScope);
                  setComparison(0);
                }}
              >
                {Object.entries(reportScopes).map(([key, title]) => (
                  <option
                    key={key}
                    value={key}
                    disabled={(key === "incident" && !incident) || (key === "campaign" && !campaign)}
                  >
                    {title}
                    {key === "incident" && incident
                      ? " · " + incident.title
                      : key === "campaign" && campaign
                        ? " · " + campaign.title
                        : ""}
                  </option>
                ))}
              </select>
            </label>
            {report && (
              <p className="report-size">
                <strong>
                  {report.analysis.events.length.toLocaleString("en-US")} of{" "}
                  {data.events.length.toLocaleString("en-US")} events
                </strong>
                {" · "}
                {report.analysis.incidents.length.toLocaleString("en-US")}{" "}
                {report.analysis.incidents.length === 1 ? "incident" : "incidents"} ·{" "}
                {(report.analysis.campaigns?.length ?? 0).toLocaleString("en-US")}{" "}
                {report.analysis.campaigns?.length === 1 ? "campaign" : "campaigns"}
              </p>
            )}
            {scope !== "all" && (
              <p>
                Only windows and campaigns with all linked evidence are included. Parser details describe the full
                source.
              </p>
            )}
            {empty && <p className="warning-copy">No evidence selected. Change scope to export.</p>}
            <div className="export-actions">
              {(["markdown", "json"] as const).map((format) => (
                <button
                  key={format}
                  type="button"
                  className={format === "markdown" ? "primary-button" : "secondary-button"}
                  onClick={() => void output(format)}
                  disabled={disabled}
                >
                  <Icon name="export" />
                  {job?.format === format && !job.preview
                    ? "Preparing…"
                    : format === "markdown"
                      ? "Export Markdown"
                      : "Export JSON"}
                </button>
              ))}
            </div>
            {feedback && (
              <p role="status" className="report-feedback">
                {feedback}
              </p>
            )}
            <div className="export-actions">
              {(["markdown", "json"] as const).map((format) => (
                <button
                  type="button"
                  key={format}
                  className="text-button"
                  disabled={disabled}
                  onClick={() => void output(format, true)}
                >
                  {job?.format === format && job.preview
                    ? "Preparing…"
                    : format === "markdown"
                      ? "Preview Markdown"
                      : "Preview JSON"}
                </button>
              ))}
            </div>
            {preview && (
              <section aria-label="Report preview" className="report-preview">
                <div className="section-heading">
                  <strong>{preview.format === "markdown" ? "Markdown" : "JSON"} preview</strong>
                  <button type="button" className="text-button" onClick={closePreview}>
                    Close preview
                  </button>
                </div>
                {preview.more && <p>Showing the first 64 KiB of this export.</p>}
                <textarea
                  aria-label="Export contents"
                  className="report-source"
                  readOnly
                  rows={14}
                  value={preview.text}
                />
              </section>
            )}
            <details className="untouched-fields">
              <summary>Investigation notes{notes ? " · In memory" : ""}</summary>
              <NotesField notes={notes} onChange={setNotes} />
            </details>
          </section>
          <section className="report-card panel" aria-labelledby="save-heading">
            <div className="section-heading">
              <div>
                <h2 id="save-heading">Save investigation</h2>
              </div>
            </div>
            <p>
              Continue later or on another computer: the file holds this analysis, your bookmarks and your notes. Open
              it like an event log. EventLens keeps no copy.
            </p>
            <p className="warning-copy">
              This file is not redacted. Keep it for yourself; share a redacted report instead.
            </p>
            <div className="export-actions">
              <button type="button" className="secondary-button" onClick={onSave}>
                <Icon name="export" />
                Save investigation
              </button>
            </div>
            {saveNotice && (
              <p role="status" className="report-feedback">
                {saveNotice}
              </p>
            )}
          </section>
        </div>
        <div className="report-column report-side">
          <section className="report-card panel">
            <div className="section-heading">
              <div>
                <h2>Analysis metadata</h2>
              </div>
            </div>
            <dl className="report-facts">
              <div>
                <dt>Source</dt>
                <dd title={data.source}>{sourceLabel(data.source)}</dd>
              </div>
              <div>
                <dt>Version</dt>
                <dd>EventLens v{import.meta.env.VITE_EVENTLENS_VERSION ?? "development"}</dd>
              </div>
              <div>
                <dt>Events</dt>
                <dd>{data.events.length.toLocaleString("en-US")}</dd>
              </div>
              {data.restored ? (
                <div>
                  <dt>Origin</dt>
                  <dd>
                    <span>Saved investigation</span>
                    <small>
                      Opened from an .eventlens file, which can be edited. The events and SHA-256 values below come from
                      that file and were not checked against the original log.
                    </small>
                  </dd>
                </div>
              ) : null}
              <div>
                <dt>Incidents</dt>
                <dd>{data.incidents.length.toLocaleString("en-US")}</dd>
              </div>
              <div>
                <dt>Campaigns</dt>
                <dd>{(data.campaigns ?? []).length.toLocaleString("en-US")}</dd>
              </div>
              {data.sources?.length ? (
                <div className="source-hash">
                  <dt>Files</dt>
                  <dd>
                    <ol className="source-files">
                      {data.sources.map((file, index) => (
                        <li key={index}>
                          <b>{file.name}</b>
                          <small>
                            {file.parsed_events.toLocaleString("en-US")} events · {formatBytes(file.size_bytes)}
                            {file.status === "partial" ? " · Partial" : ""}
                          </small>
                          <code title={hashOrigin}>{file.sha256}</code>
                        </li>
                      ))}
                    </ol>
                  </dd>
                </div>
              ) : data.source_info ? (
                <div className="source-hash">
                  <dt>Source SHA-256</dt>
                  <dd>
                    <code title={hashOrigin}>{data.source_info.sha256}</code>
                    <small>{formatBytes(data.source_info.size_bytes)}</small>
                  </dd>
                </div>
              ) : (
                <div>
                  <dt>Source integrity</dt>
                  <dd>{parse ? "Source digest unavailable" : "Demo fixture — no uploaded bytes"}</dd>
                </div>
              )}
              <div>
                <dt>Timestamp display</dt>
                <dd>{timestampDisplay === "utc" ? "UTC" : "Local browser time"}</dd>
              </div>
            </dl>
          </section>
          <section className="report-card panel">
            <div className="section-heading">
              <div>
                <h2>Parser status</h2>
              </div>
              <span className={`status-badge status-${parse?.status ?? "demo"}`}>{statusLabel(data)}</span>
            </div>
            <div className="completeness-summary">
              <strong>
                {parse ? `${parse.parsed_events.toLocaleString("en-US")} retained` : "Demo fixture loaded"}
              </strong>
              <span>
                {parse
                  ? `${parse.records_seen.toLocaleString("en-US")} records seen · ${parse.skipped_records.toLocaleString("en-US")} skipped · ${parse.issue_count.toLocaleString("en-US")} issue(s)`
                  : "The bundled demo is deterministic and bypasses raw EVTX parsing."}
              </span>
            </div>
            {parse && missingRecordsText(parse, timestampDisplay, data.sources?.length) ? (
              <p className="warning-copy">{missingRecordsText(parse, timestampDisplay, data.sources?.length)}.</p>
            ) : null}
            {parse?.truncation_reason ? (
              <p className="warning-copy">
                Truncation reason: <code>{parse.truncation_reason}</code>
              </p>
            ) : null}
            {parse && Object.keys(parse.issue_counts ?? {}).length ? (
              <div className="issue-counts">
                {Object.entries(parse.issue_counts ?? {}).map(([code, count]) => (
                  <span key={code}>
                    <code>{code}</code>
                    <strong>{count.toLocaleString("en-US")}</strong>
                  </span>
                ))}
              </div>
            ) : null}
            {parse?.issues.length ? (
              <ul className="issue-list">
                {parse.issues.map((issue, index) => (
                  <li key={`${issue.code}-${index}`}>
                    <code>{issue.code}</code>
                    <span>{issue.message}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted-copy">No parser issues were reported.</p>
            )}
            {parse?.issues_truncated ? (
              <p className="muted-copy">
                Showing the first {parse.issues.length.toLocaleString("en-US")} of{" "}
                {parse.issue_count.toLocaleString("en-US")} issues; the counts above include all of them.
              </p>
            ) : null}
          </section>
        </div>
      </div>
    </>
  );
}

/** One row per value: what the export contains, and (on request) the original next to it. */
function CompareTable({
  exported,
  original,
  timestampDisplay,
}: {
  exported: EventItem;
  original?: EventItem;
  timestampDisplay: TimestampDisplay;
}) {
  const keys = [...new Set([...Object.keys(exported.fields ?? {}), ...Object.keys(original?.fields ?? {})])];
  const rows: [string, string, string | undefined][] = [
    ["Event", `${exported.event_id ?? "—"} · ${formatDateTime(exported.timestamp, timestampDisplay)}`, undefined],
    ["Computer", exported.computer || "Unknown", original ? original.computer || "Unknown" : undefined],
    ["Summary", exported.summary, original?.summary],
    ...keys.map((key): [string, string, string | undefined] => [
      key,
      exported.fields?.[key] ?? "—",
      original ? (original.fields?.[key] ?? "—") : undefined,
    ]),
  ];
  return (
    <table className={`report-compare-table ${original ? "with-original" : ""}`}>
      <thead>
        <tr>
          <th scope="col">Value</th>
          <th scope="col">In the export</th>
          {original && <th scope="col">Original</th>}
        </tr>
      </thead>
      <tbody>
        {rows.map(([label, value, source]) => (
          <tr key={label} className={source !== undefined && source !== value ? "changed" : undefined}>
            <th scope="row">{label}</th>
            <td>{value}</td>
            {original && <td>{source ?? ""}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function FieldsToCheck({
  keys,
  count,
  title,
  advice,
}: {
  keys: string[];
  count: number;
  title: [one: string, many: string];
  advice: string;
}) {
  if (!keys.length) return null;
  return (
    <div className="unmasked-warning" role="note">
      <Icon name="warning" />
      <div>
        <strong>
          {count} {title[count === 1 ? 0 : 1]}
        </strong>
        <p>
          {advice}
          {count > keys.length ? ` (first ${keys.length} shown)` : ""}:
        </p>
        <ul>
          {keys.map((key) => (
            <li key={key}>
              <code>{key}</code>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
