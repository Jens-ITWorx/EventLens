import { createContext, useContext } from "react";
import type { ReactNode } from "react";
import type { ParseStats } from "../types";
import { missingRecordsText } from "../app/completeness";
import { sourceLabel } from "../app/format";
import type { TimestampDisplay } from "../app/model";
import { Icon } from "./icons";

/**
 * The navigation already says where the reader is. Workspaces that open with their own content keep the
 * heading for assistive technology and focus only; a page that is mostly text shows it.
 */
export function WorkspaceHeader({
  title,
  description,
  action,
  visible = false,
}: {
  title: string;
  description: string;
  action?: ReactNode;
  visible?: boolean;
}) {
  return (
    <header className={visible ? "workspace-header" : "sr-only"}>
      <h1 title={description} tabIndex={-1}>
        {title}
      </h1>
      {action ? <div className="workspace-header-action">{action}</div> : null}
    </header>
  );
}

export function SectionHeading({ title, id, aside }: { title: string; id?: string; aside?: ReactNode }) {
  return (
    <div className="section-heading">
      <h2 id={id}>{title}</h2>
      {aside ? <div className="section-heading-aside">{aside}</div> : null}
    </div>
  );
}

/** Loading and failure of the last attempt, shown where the reader just acted: beside the empty-state actions. */
export const AttemptContext = createContext<{ loading: boolean; error: string }>({ loading: false, error: "" });

export function EmptyState({
  onOpen,
  onDemo,
  title = "Open an event log to see what happened",
  description = "EventLens rebuilds a Windows event log into a timeline of incidents, each tied to the records that support it.",
}: {
  onOpen: () => void;
  onDemo: () => void;
  title?: string;
  description?: string;
}) {
  const attempt = useContext(AttemptContext);
  return (
    <section className="empty-state">
      <div className="empty-intro">
        <div className="empty-copy">
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        <div className="empty-drop">
          <div className="workflow-scale" aria-hidden="true">
            <span className="workflow-marker" />
          </div>
          <strong>Drop .evtx files here</strong>
          <span>One or more Windows event logs, together up to 50 MiB, or a saved investigation</span>
          <div className="empty-actions">
            <button type="button" className="primary-button" onClick={onOpen} disabled={attempt.loading}>
              <Icon name="upload" />
              {attempt.loading ? "Analyzing…" : "Open .evtx"}
            </button>
            <button type="button" className="secondary-button" onClick={onDemo} disabled={attempt.loading}>
              Load demo
            </button>
          </div>
          {attempt.loading ? (
            <>
              <div className="empty-scan" aria-hidden="true" />
              <p className="empty-attempt loading">Reading and normalizing the event log…</p>
            </>
          ) : attempt.error ? (
            <p className="empty-attempt failed">
              <Icon name="warning" /> {attempt.error}
            </p>
          ) : null}
        </div>
      </div>
      <div className="workflow-preview">
        <h3 className="sr-only">Investigation workflow</h3>
        <ol className="workflow-steps">
          <li>
            <strong>Read the log</strong>
            <span>Normalize Windows event records.</span>
          </li>
          <li>
            <strong>Reconstruct the timeline</strong>
            <span>See which records support each incident.</span>
          </li>
          <li>
            <strong>Prepare a report</strong>
            <span>Preview redaction and export the findings.</span>
          </li>
        </ol>
      </div>
    </section>
  );
}

export function PartialAnalysisWarning({
  parse,
  timestampDisplay,
  files,
}: {
  files?: number;
  parse?: ParseStats | null;
  timestampDisplay: TimestampDisplay;
}) {
  if (!parse || parse.status !== "partial") return null;
  const missing = missingRecordsText(parse, timestampDisplay, files);
  return (
    <section className="partial-warning" role="alert" aria-live="assertive">
      <Icon name="warning" />
      <div className="partial-copy">
        <strong title="Review parser issues before treating the timeline or exports as a complete investigation.">
          Partial analysis — incident reconstruction may be incomplete
        </strong>
        <span>
          {parse.parsed_events.toLocaleString("en-US")} {parse.parsed_events === 1 ? "event" : "events"} retained from{" "}
          {parse.records_seen.toLocaleString("en-US")} {parse.records_seen === 1 ? "record" : "records"} seen ·{" "}
          {parse.skipped_records.toLocaleString("en-US")} not retained
        </span>
        {missing ? <span>{missing}.</span> : null}
        <ul>
          {parse.issues.slice(0, 2).map((issue, index) => (
            <li key={`${issue.code}-${issue.record_id ?? "none"}-${index}`} title={issue.message}>
              <code>{issue.code}</code>
              <span> — {issue.message}</span>
            </li>
          ))}
          {parse.issues.length > 2 ? (
            <li>+{(parse.issues.length - 2).toLocaleString("en-US")} more in Reports</li>
          ) : null}
        </ul>
      </div>
    </section>
  );
}

export function ParserIssueNotice({ parse }: { parse?: ParseStats | null }) {
  if (!parse || !parse.issues.length) return null;
  return (
    <section className="parser-issues" role="status">
      <strong>Parser notes</strong>
      <span>
        {parse.issues.length} non-fatal parser issue(s) were retained with the evidence. Review data-quality notes
        before exporting.
      </span>
      <ul>
        {parse.issues.slice(0, 4).map((issue, index) => (
          <li key={`${issue.code}-${issue.record_id ?? "none"}-${index}`}>
            <code>{issue.code}</code> — {issue.message}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ErrorBanner({
  message,
  source,
  onDismiss,
  onDemo,
  onReload,
}: {
  message: string;
  source?: string;
  onDismiss: () => void;
  onDemo: () => void;
  onReload?: () => void;
}) {
  return (
    <section className="error-banner" role="alert">
      <div>
        <strong>Action could not be completed</strong>
        <span>{message}</span>
        {source && <span>Current investigation and exports still use {sourceLabel(source)}.</span>}
        {source && onReload && <span>Export what you need first: reloading clears it.</span>}
      </div>
      {onReload && (
        <button type="button" className="text-button" onClick={onReload}>
          Reload page
        </button>
      )}
      {onReload && !source ? null : (
        <button type="button" className="text-button" onClick={source ? onDismiss : onDemo}>
          {source ? "Dismiss" : "Load demo instead"}
        </button>
      )}
    </section>
  );
}
