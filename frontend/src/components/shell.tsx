import { processingLabel, processingDetail } from "../app/processing";
import { useEffect, useRef, type ReactNode } from "react";
import type { Analysis } from "../types";
import { sourceLabel, statusLabel } from "../app/format";
import { WORKSPACES, type Workspace } from "../app/model";
import { EventLensMark, Icon } from "./icons";

export const WORKSPACE_LABELS: Record<Workspace, string> = {
  analysis: "Analysis",
  timeline: "Timeline",
  hunting: "Hunting",
  reports: "Reports",
  settings: "Settings",
};

export function WorkspaceNav({
  activeWorkspace,
  onNavigate,
}: {
  activeWorkspace: Workspace;
  onNavigate: (workspace: Workspace) => void;
}) {
  const activeButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const reveal = () => activeButton.current?.scrollIntoView({ block: "nearest", inline: "center" });
    reveal();
    // The self-hosted font can change tab widths after first paint; reveal the active tab again once it is in.
    let current = true;
    void document.fonts?.ready.then(() => current && reveal());
    return () => {
      current = false;
    };
  }, [activeWorkspace]);
  return (
    <nav className="workspace-nav" aria-label="EventLens workspaces">
      {WORKSPACES.map((workspace) => (
        <button
          key={workspace}
          ref={activeWorkspace === workspace ? activeButton : undefined}
          type="button"
          className={activeWorkspace === workspace ? "active" : ""}
          aria-current={activeWorkspace === workspace ? "page" : undefined}
          aria-keyshortcuts={String(WORKSPACES.indexOf(workspace) + 1)}
          onClick={() => onNavigate(workspace)}
        >
          {activeWorkspace === workspace ? <span className="nav-indicator" aria-hidden="true" /> : null}
          <Icon name={workspace} />
          <span className="nav-label">{WORKSPACE_LABELS[workspace]}</span>
        </button>
      ))}
    </nav>
  );
}

/** Desktop: the left half of the one bar at the top. Phones: a fixed five-item bottom bar. */
export function AppTopbar({
  activeWorkspace,
  onNavigate,
  version,
}: {
  activeWorkspace: Workspace;
  onNavigate: (workspace: Workspace) => void;
  version: string;
}) {
  return (
    <header className="event-topbar">
      <div className="event-brand" title={`EventLens v${version} — Windows incident reconstruction`}>
        <span className="event-logo">
          <EventLensMark />
        </span>
        <strong className="brand-word">EventLens</strong>
      </div>
      <WorkspaceNav activeWorkspace={activeWorkspace} onNavigate={onNavigate} />
    </header>
  );
}

export function InvestigationContext({
  data,
  visibleCount,
  workspace,
  sessionOnly = false,
}: {
  data: Analysis | null;
  visibleCount?: number;
  workspace: Workspace;
  /** Browser storage failed: preferences last only for this session. */
  sessionOnly?: boolean;
}) {
  if (workspace === "settings")
    return (
      <section className="investigation-context preferences-context" aria-label="Local preferences context">
        <div className="investigation-source">
          <Icon name="settings" />
          <span>
            <b>Local preferences</b>
            {/* The page itself says where preferences are saved; the header only adds what is unusual. */}
            {sessionOnly && <small>Interface preferences for this session</small>}
          </span>
        </div>
      </section>
    );
  if (!data)
    return (
      <section className="investigation-context idle-context" aria-label="No investigation loaded">
        <div className="investigation-source">
          <Icon name="file" />
          <span>
            <b>No source loaded</b>
            <small>Open an .evtx or load the demo</small>
          </span>
        </div>
      </section>
    );
  const status = data.parse?.status ?? "complete";
  return (
    <section className="investigation-context" aria-label="Current investigation context">
      <div
        className="investigation-source"
        title={`${data.source}\n${
          data.sources?.length
            ? data.sources.map((file) => file.name).join("\n")
            : data.source_info
              ? `SHA-256 ${data.source_info.sha256}`
              : data.parse
                ? "Windows event log"
                : "Bundled demo"
        }`}
      >
        <Icon name="file" />
        <span>
          <b>{data.sources?.length ? `${data.sources.length} files` : sourceLabel(data.source)}</b>
        </span>
      </div>
      <div className="context-facts">
        {/* Analysis opens with the same status in its summary. */}
        {workspace !== "analysis" ? (
          <span className={`status-badge status-${status}`}>
            <i aria-hidden="true" />
            {statusLabel(data)}
          </span>
        ) : null}
        {typeof visibleCount === "number" ? (
          <span className="context-visible">
            <b>{visibleCount.toLocaleString("en-US")}</b> of {data.events.length.toLocaleString("en-US")} visible
          </span>
        ) : null}
      </div>
    </section>
  );
}

export function GlobalActions({
  loading,
  dragging,
  onOpen,
  onDemo,
  workspace,
}: {
  loading: boolean;
  dragging: boolean;
  onOpen: () => void;
  onDemo: () => void;
  workspace: Workspace;
}) {
  const secondary = workspace === "reports" || workspace === "settings";
  return (
    <section
      className={`global-actions ${dragging ? "dragging" : ""} ${secondary ? "global-actions-secondary" : ""}`}
      aria-label="Analysis actions"
    >
      <button
        type="button"
        className="secondary-button demo-action"
        onClick={onDemo}
        disabled={loading}
        aria-label="Load demo"
        title="Load demo"
      >
        <Icon name="demo" />
        <span>Load demo</span>
      </button>
      <button type="button" className="primary-button" onClick={onOpen} disabled={loading}>
        <Icon name="upload" />
        {loading ? "Analyzing…" : "Open .evtx"}
      </button>
    </section>
  );
}

/**
 * The last line of the page shows provenance. Loading and errors take it over and stay in view until they are
 * finished or dismissed, instead of pushing or covering the workspace.
 */
export function Statusbar({ notice, onShortcuts }: { notice?: ReactNode; onShortcuts: () => void }) {
  return (
    <footer className={`event-statusbar ${notice ? "has-notice" : ""}`}>
      {notice ?? (
        <>
          <span className="statusbar-local" title={processingDetail}>
            <Icon name="privacy" />
            <span>{processingLabel}</span>
          </span>
        </>
      )}
      <button type="button" className="shortcut-hint" onClick={onShortcuts} aria-keyshortcuts="Shift+?">
        <Icon name="keyboard" />
        <span className="sr-only">Shortcuts</span>
        <kbd aria-hidden="true">?</kbd>
      </button>
    </footer>
  );
}

const SHORTCUTS: [string, string][] = [
  ["Ctrl / ⌘ K", "Quick actions and bookmark comparison"],
  ["1 – 5", "Switch workspace"],
  ["/", "Search in Timeline or Hunting"],
  ["↑ ↓", "Previous / next evidence (in the evidence list)"],
  ["M", "Toggle motion"],
  ["?", "Show this overview"],
  ["Esc", "Close overlays and notices"],
];

export function ShortcutsOverlay({ onClose }: { onClose: () => void }) {
  const closeButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const previous = document.activeElement;
    closeButton.current?.focus();
    return () => {
      if (previous instanceof HTMLElement) previous.focus();
    };
  }, []);
  return (
    <div className="overlay-scrim">
      <button type="button" className="overlay-backdrop" tabIndex={-1} aria-label="Close shortcuts" onClick={onClose} />
      <section className="shortcuts-overlay" role="dialog" aria-modal="true" aria-labelledby="shortcuts-heading">
        <header>
          <h2 id="shortcuts-heading">Shortcuts</h2>
          <button
            ref={closeButton}
            type="button"
            className="icon-button"
            aria-label="Close shortcuts"
            onClick={onClose}
            onKeyDown={(event) => {
              // The close button is the dialog's only control: Tab keeps focus here instead of leaving the dialog.
              if (event.key === "Tab") event.preventDefault();
            }}
          >
            <Icon name="close" />
          </button>
        </header>
        <dl>
          {SHORTCUTS.map(([keys, label]) => (
            <div key={keys}>
              <dt>
                <kbd>{keys}</kbd>
              </dt>
              <dd>{label}</dd>
            </div>
          ))}
        </dl>
      </section>
    </div>
  );
}
