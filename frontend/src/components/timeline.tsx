import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Analysis, Campaign, EventItem, Incident } from "../types";
import {
  formatInstant,
  formatInstantRange,
  formatDate,
  formatDateTime,
  levelLabel,
  originOf,
  zoneLabel,
} from "../app/format";
import "../evidence.css";
import {
  CATEGORIES,
  LEVELS,
  OVERSCAN,
  WINDOWS,
  type FilterState,
  type HuntingState,
  type InspectorTab,
  type TimestampDisplay,
} from "../app/model";
import { Icon } from "./icons";
import { useListKeys } from "./listKeys";
import { analysisIndex, evidenceEvents } from "../app/indexes";

export const MAX_INCIDENT_OPTIONS = 500;
const ATTENTION_LEVELS = new Set(["warning", "error", "critical"]);

export function evidenceTime(timestamp: string | null, display: TimestampDisplay, withDate = false) {
  const ms = timestamp ? Date.parse(timestamp) : NaN;
  return Number.isFinite(ms) ? formatInstant(ms, display, withDate) : "—";
}

export function AuditOutcome({ outcome }: { outcome: "failure" | "success" }) {
  return (
    <em className={"audit-outcome " + outcome} title={"Audit " + outcome}>
      {outcome === "failure" ? "Failure" : "Success"}
    </em>
  );
}

export function OutcomeFilter({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
}) {
  return (
    <label>
      <span>Audit outcome</span>
      <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All outcomes</option>
        <option value="failure">Audit failure</option>
        <option value="success">Audit success</option>
      </select>
    </label>
  );
}

export function BookmarkFilter({
  active,
  count,
  onChange,
}: {
  active: boolean;
  count: number;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="toggle-control">
      <input type="checkbox" checked={active} onChange={(event) => onChange(event.target.checked)} />
      <span className="toggle-track" />
      <span>Bookmarks only ({count.toLocaleString("en-US")})</span>
    </label>
  );
}

type Chip = { label: string; clear: () => void };
export function evidenceChips(
  filters: FilterState | HuntingState,
  display: TimestampDisplay,
  onChange: (patch: Partial<FilterState & HuntingState>) => void,
) {
  const chips: Chip[] = [];
  if (filters.search) chips.push({ label: "Search: " + filters.search, clear: () => onChange({ search: "" }) });
  if (filters.category) chips.push({ label: "Category: " + filters.category, clear: () => onChange({ category: "" }) });
  if (filters.level) chips.push({ label: "Level: " + filters.level, clear: () => onChange({ level: "" }) });
  if (filters.provider) chips.push({ label: "Provider: " + filters.provider, clear: () => onChange({ provider: "" }) });
  if (filters.outcome) chips.push({ label: "Audit " + filters.outcome, clear: () => onChange({ outcome: "" }) });
  if (filters.windowMinutes)
    chips.push({
      label:
        "± " +
        filters.windowMinutes +
        " min around " +
        evidenceTime(filters.windowAnchor, display, true) +
        " " +
        zoneLabel(display),
      clear: () => onChange({ windowMinutes: 0, windowAnchor: null }),
    });
  if (filters.range)
    chips.push({
      label: formatInstantRange(...filters.range, display) + " " + zoneLabel(display),
      clear: () => onChange({ range: null }),
    });
  if (filters.bookmarkedOnly) chips.push({ label: "Bookmarks only", clear: () => onChange({ bookmarkedOnly: false }) });
  if ("eventId" in filters) {
    if (filters.eventId) chips.push({ label: "Event ID: " + filters.eventId, clear: () => onChange({ eventId: "" }) });
    if (filters.computer) chips.push({ label: "Host: " + filters.computer, clear: () => onChange({ computer: "" }) });
    if (filters.incidentOnly)
      chips.push({ label: "Incident evidence", clear: () => onChange({ incidentOnly: false }) });
  }
  return chips;
}

export function ActiveFilters({ chips }: { chips: Chip[] }) {
  if (!chips.length) return null;
  return (
    <div className="filter-chips" aria-label="Active filters">
      {chips.map(({ label, clear }) => (
        <button type="button" key={label} title={"Remove " + label} aria-label={"Remove " + label} onClick={clear}>
          <span>{label}</span>
          <Icon name="close" />
        </button>
      ))}
    </div>
  );
}

export function FilterToolbar({
  filters,
  providers,
  visibleCount,
  totalCount,
  anchorTimestamp,
  bookmarkCount,
  defaultAttention,
  timestampDisplay,
  focusIncident,
  onChange,
  onReset,
}: {
  filters: FilterState;
  providers: string[];
  visibleCount: number;
  totalCount: number;
  anchorTimestamp: string | null;
  bookmarkCount: number;
  defaultAttention: boolean;
  timestampDisplay: TimestampDisplay;
  focusIncident: boolean;
  onChange: (patch: Partial<FilterState>) => void;
  onReset: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const chips = evidenceChips(filters, timestampDisplay, onChange);
  const active = chips.length + Number(filters.attentionOnly !== defaultAttention) + Number(focusIncident);
  return (
    <section className="filter-toolbar" aria-label="Timeline filters">
      <div className="filter-primary">
        <label className="search-field">
          <Icon name="search" />
          <span className="sr-only">Search normalized evidence</span>
          <input
            aria-label="Search normalized evidence"
            value={filters.search}
            onChange={(event) => onChange({ search: event.target.value })}
            placeholder="Search evidence, paths, IDs, fields…"
          />
        </label>
        <span className="result-count" role="status">
          <strong>{visibleCount.toLocaleString("en-US")}</strong> of {totalCount.toLocaleString("en-US")} visible
        </span>
      </div>
      <button
        type="button"
        className="quiet-button filters-toggle"
        aria-controls="timeline-facets"
        aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)}
      >
        {expanded ? "Hide filters" : "Show filters"}
        {!expanded && active > 0 ? " (" + active + ")" : ""}
      </button>
      <div id="timeline-facets" className="filter-secondary" data-expanded={expanded}>
        <label>
          <span>Category</span>
          <select
            aria-label="Filter by category"
            value={filters.category}
            onChange={(event) => onChange({ category: event.target.value })}
          >
            <option value="">All categories</option>
            {CATEGORIES.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label>
          <span>Level</span>
          <select
            aria-label="Filter by level"
            value={filters.level}
            onChange={(event) =>
              onChange({
                level: event.target.value,
                ...(["information", "verbose"].includes(event.target.value) ? { attentionOnly: false } : {}),
              })
            }
          >
            <option value="">All levels</option>
            {LEVELS.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label className="provider-filter">
          <span>Provider</span>
          <select
            aria-label="Filter by provider"
            value={filters.provider}
            onChange={(event) => onChange({ provider: event.target.value })}
          >
            <option value="">All providers</option>
            {providers.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <OutcomeFilter
          value={filters.outcome}
          label="Filter by audit outcome"
          onChange={(outcome) => onChange({ outcome, ...(outcome === "success" ? { attentionOnly: false } : {}) })}
        />
        <label>
          <span>Time window</span>
          <select
            aria-label="Evidence time window"
            value={filters.windowMinutes}
            onChange={(event) => onChange({ windowMinutes: Number(event.target.value), range: null })}
            disabled={!anchorTimestamp}
          >
            <option value={0}>All time</option>
            {WINDOWS.filter(Boolean).map((value) => (
              <option value={value} key={value}>
                ± {value} min
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="filter-actions">
        <label className="toggle-control">
          <input
            type="checkbox"
            disabled={focusIncident}
            checked={!focusIncident && filters.attentionOnly}
            onChange={(event) => onChange({ attentionOnly: event.target.checked })}
          />
          <span className="toggle-track" />
          <span>Hide informational noise{focusIncident ? " (paused during focus)" : ""}</span>
        </label>
        <BookmarkFilter
          active={filters.bookmarkedOnly}
          count={bookmarkCount}
          onChange={(bookmarkedOnly) =>
            onChange({ bookmarkedOnly, ...(bookmarkedOnly ? { attentionOnly: false } : {}) })
          }
        />
        <button type="button" className="reset-button" onClick={onReset} disabled={!active}>
          <Icon name="reset" />
          Reset filters{active ? ` (${active})` : ""}
        </button>
      </div>
      <ActiveFilters chips={chips} />
    </section>
  );
}

export function IncidentContext({
  incidents,
  activeCampaign,
  onStep,
  timestampDisplay,
  activeIncidentId,
  focusIncident,
  onSelect,
  onFocus,
}: {
  incidents: Incident[];
  activeCampaign: Campaign | null;
  timestampDisplay: TimestampDisplay;
  onStep: (delta: number) => void;
  activeIncidentId: string;
  focusIncident: boolean;
  onSelect: (id: string) => void;
  onFocus: (value: boolean) => void;
}) {
  const [query, setQuery] = useState("");
  const position = useMemo(
    () => incidents.findIndex((item) => item.id === activeIncidentId),
    [incidents, activeIncidentId],
  );
  const active = incidents[position];
  const { options, more, matches } = useMemo(() => {
    const term = query.trim().toLowerCase();
    const options: Incident[] = [];
    let matches = 0;
    for (const item of incidents) {
      if (term && ![item.id, item.title, item.rule_id, item.start].some((value) => value?.toLowerCase().includes(term)))
        continue;
      matches++;
      if (options.length < MAX_INCIDENT_OPTIONS || item === active) options.push(item);
    }
    const more = matches - options.length;
    if (active && !options.includes(active)) options.push(active);
    return { options, more, matches };
  }, [incidents, query, active]);
  const choices = useMemo(
    () =>
      options.map((incident) => (
        <option key={incident.id} value={incident.id}>
          {evidenceTime(incident.start, timestampDisplay, true)} · {incident.title} ·{" "}
          {incident.evidence_event_ids.length.toLocaleString("en-US")}{" "}
          {incident.evidence_event_ids.length === 1 ? "event" : "events"}
        </option>
      )),
    [options, timestampDisplay],
  );
  if (!incidents.length && !activeCampaign) return null;
  return (
    <section className="incident-context">
      {incidents.length > MAX_INCIDENT_OPTIONS && (
        <>
          <input
            className="incident-search"
            type="search"
            aria-label="Search incidents"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Title, ID, rule or date"
          />
          {query.trim() && (
            <span role="status" className="result-count">
              {matches.toLocaleString("en-US")} matching
            </span>
          )}
        </>
      )}
      <label>
        <span className="sr-only">Selected incident</span>
        <select
          aria-label="Select incident"
          value={activeIncidentId}
          onChange={(event) => {
            onSelect(event.target.value);
            setQuery("");
          }}
        >
          <option value="">No incident selected</option>
          {choices}
          {more > 0 ? (
            <option disabled value="__more">
              {more.toLocaleString("en-US")} more incidents — refine the search
            </option>
          ) : null}
        </select>
      </label>
      <div className="incident-context-detail">
        {active && (
          <div className="inspector-navigation">
            <button type="button" aria-label="Previous incident" disabled={position === 0} onClick={() => onStep(-1)}>
              <Icon name="arrow-left" />
            </button>
            <span title="Incidents in time order; Analysis lists them by severity">
              {position + 1} / {incidents.length}
              <small className="incident-order"> by time</small>
            </span>
            <button
              type="button"
              aria-label="Next incident"
              disabled={position === incidents.length - 1}
              onClick={() => onStep(1)}
            >
              <Icon name="arrow-right" />
            </button>
          </div>
        )}
        {focusIncident && (
          <span className="incident-focus-chip active" title={activeCampaign?.title ?? active?.title}>
            {activeCampaign ? "Campaign · " + activeCampaign.incident_ids.length + " incidents" : "Focus active"}
          </span>
        )}
        <button
          type="button"
          className="text-button"
          aria-label={focusIncident ? "Stop focus" : "Focus incident"}
          disabled={!active && !focusIncident}
          onClick={() => onFocus(!focusIncident)}
        >
          {focusIncident ? "Stop focus" : "Focus incident"}
        </button>
      </div>
    </section>
  );
}

const EventRow = memo(function EventRow({
  event,
  bookmarked,
  onHover,
  selected,
  position,
  total,
  rowHeight,
  timestampDisplay,
  onSelect,
}: {
  event: EventItem;
  bookmarked: boolean;
  onHover?: (time: string | null) => void;
  selected: boolean;
  position: number;
  total: number;
  rowHeight: number;
  timestampDisplay: TimestampDisplay;
  onSelect: (event: EventItem) => void;
}) {
  return (
    <div role="listitem" aria-posinset={position} aria-setsize={total} style={{ height: rowHeight }}>
      <button
        type="button"
        className={`event-row ${selected ? "active" : ""}`}
        style={{ height: rowHeight }}
        aria-current={selected || undefined}
        aria-label={`${formatDateTime(event.timestamp, timestampDisplay)}, ${ATTENTION_LEVELS.has(event.level.toLowerCase()) ? levelLabel(event.level) + ", " : ""}${event.provider}, event ${event.event_id ?? "unknown"}, ${event.summary}${event.outcome ? ", audit " + event.outcome : ""}${event.computer ? ", on " + event.computer : ""}${bookmarked ? ", bookmarked" : ""}`}
        onPointerEnter={() => onHover?.(event.timestamp_valid === false ? null : event.timestamp)}
        onPointerLeave={() => onHover?.(null)}
        onClick={() => onSelect(event)}
      >
        <span
          className={`event-rail rail-${event.level.toLowerCase()} ${event.outcome === "failure" ? "rail-failure" : ""}`}
          aria-hidden="true"
        >
          <span />
        </span>
        <time title={formatDateTime(event.timestamp, timestampDisplay)}>
          {evidenceTime(event.timestamp, timestampDisplay)}
        </time>
        <b className="event-id">
          {bookmarked && (
            <span className="bookmark-marker" title="Bookmarked">
              ★
            </span>
          )}
          {event.event_id ?? "—"}
        </b>
        <span className="event-copy">
          <strong>{event.provider}</strong>
          <span>
            {event.outcome && <AuditOutcome outcome={event.outcome} />}
            {event.summary}
          </span>
        </span>
        <span className="event-host">{event.computer || "—"}</span>
        {ATTENTION_LEVELS.has(event.level.toLowerCase()) ? (
          <span className={`event-level level-${event.level.toLowerCase()}`}>{levelLabel(event.level)}</span>
        ) : (
          <span className="event-level-none" aria-hidden="true" />
        )}
      </button>
    </div>
  );
});

export function VirtualizedEventList({
  events,
  related = false,
  bookmarks,
  onHover,
  selectedId,
  rowHeight,
  timestampDisplay,
  onSelect,
  onMove,
  empty,
}: {
  events: EventItem[];
  related?: boolean;
  bookmarks: Set<string>;
  onHover?: (time: string | null) => void;
  selectedId?: string | null;
  rowHeight: number;
  timestampDisplay: TimestampDisplay;
  onSelect: (event: EventItem) => void;
  onMove?: (delta: number) => void;
  empty?: ReactNode;
}) {
  const [scrollTop, setScrollTop] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);
  const [viewportHeight, setViewportHeight] = useState(520);
  const hasRows = events.length > 0;
  useEffect(() => {
    const node = listRef.current;
    if (!node) return;
    const update = () => setViewportHeight(node.clientHeight || 520);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(node);
    return () => observer.disconnect();
  }, [hasRows]);
  // The selected evidence stays in view: after arrow keys, after a jump from Analysis or Hunting, after a return.
  useEffect(() => {
    const node = listRef.current;
    if (!node || !selectedId) return;
    const index = events.findIndex((event) => event.id === selectedId);
    if (index < 0) return;
    const top = index * rowHeight;
    if (top >= node.scrollTop && top + rowHeight <= node.scrollTop + node.clientHeight) return;
    node.scrollTop = Math.max(0, top - node.clientHeight / 3);
    setScrollTop(node.scrollTop);
  }, [selectedId, events, rowHeight]);
  useListKeys(listRef, events, selectedId, onMove);
  if (!hasRows)
    return (
      <div className="event-list empty-list" role="status">
        {empty ?? <p>No events match the current filters.</p>}
      </div>
    );
  const topIndex = Math.min(events.length - 1, Math.floor(scrollTop / rowHeight));
  const first = Math.max(0, topIndex - OVERSCAN);
  const visibleCount = Math.ceil(viewportHeight / rowHeight) + OVERSCAN * 2;
  const last = Math.min(events.length, first + visibleCount);
  return (
    <>
      {/* The date band names the day of the row at the top of the view, so it changes as you scroll. */}
      <div className="date-band" aria-hidden="true">
        {formatDate(events[topIndex]?.timestamp ?? null, timestampDisplay)} · {zoneLabel(timestampDisplay)}
      </div>
      <div
        className="event-list"
        ref={listRef}
        onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
        role="list"
        aria-label={related ? "Related events" : "Normalized event timeline"}
        // A short result set does not reserve a tall empty panel.
        style={{ maxHeight: Math.max(events.length, related ? 1 : 4) * rowHeight + 2 }}
      >
        <div className="event-list-inner" style={{ height: events.length * rowHeight }}>
          <div className="event-list-window" style={{ transform: `translateY(${first * rowHeight}px)` }}>
            {events.slice(first, last).map((event, index) =>
              related ? (
                <div
                  role="listitem"
                  key={event.id}
                  aria-posinset={first + index + 1}
                  aria-setsize={events.length}
                  style={{ height: rowHeight }}
                >
                  <button
                    type="button"
                    className={event.id === selectedId ? "related-event active" : "related-event"}
                    aria-current={event.id === selectedId || undefined}
                    onClick={() => onSelect(event)}
                  >
                    <span title={formatDateTime(event.timestamp, timestampDisplay)}>
                      {evidenceTime(event.timestamp, timestampDisplay)}
                    </span>
                    <strong>
                      {bookmarks.has(event.id) && (
                        <span className="bookmark-marker" title="Bookmarked">
                          ★
                        </span>
                      )}
                      {event.event_id ?? "—"}
                    </strong>
                    <span>
                      {event.outcome && <AuditOutcome outcome={event.outcome} />}
                      {event.summary}
                    </span>
                  </button>
                </div>
              ) : (
                <EventRow
                  key={event.id}
                  event={event}
                  bookmarked={bookmarks.has(event.id)}
                  onHover={onHover}
                  selected={selectedId === event.id}
                  position={first + index + 1}
                  total={events.length}
                  rowHeight={rowHeight}
                  timestampDisplay={timestampDisplay}
                  onSelect={onSelect}
                />
              ),
            )}
          </div>
        </div>
      </div>
    </>
  );
}

export type InspectorProps = {
  bookmarks: Set<string>;
  onBookmark: (id: string) => void;
  onSearchValue: (value: string) => void;
  /** What the reader can do when nothing is selected; it differs per workspace. */
  emptyHint?: string;
  data: Analysis;
  event: EventItem | null;
  visibleEvents: EventItem[];
  activeIncident: Incident | null;
  timestampDisplay: TimestampDisplay;
  tab: InspectorTab;
  onTab: (tab: InspectorTab) => void;
  onSelectEvent: (event: EventItem) => void;
  onMove: (delta: number) => void;
  onOpenTimeline?: () => void;
};

const inspectorTabs: InspectorTab[] = ["details", "raw", "related", "insights"];

function selectCopyText(field: HTMLTextAreaElement | null) {
  field?.focus();
  field?.select();
}

async function copyEvidence(value: string) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(value);
    return;
  }
  // The clipboard API requires HTTPS; standalone LAN installs also support HTTP.
  const previousFocus = document.activeElement;
  const field = document.createElement("textarea");
  field.value = value;
  field.readOnly = true;
  field.className = "sr-only";
  document.body.appendChild(field);
  try {
    field.focus({ preventScroll: true });
    field.select();
    if (!document.execCommand("copy")) throw new Error("Clipboard unavailable");
  } finally {
    field.remove();
    if (previousFocus instanceof HTMLElement) previousFocus.focus({ preventScroll: true });
  }
}

export function EvidenceInspector({
  data,
  bookmarks,
  onBookmark,
  onSearchValue,
  event,
  visibleEvents,
  activeIncident,
  timestampDisplay,
  tab,
  onTab,
  onSelectEvent,
  onMove,
  onOpenTimeline,
  emptyHint = "Select an event to inspect it.",
}: InspectorProps) {
  const [copyNotice, setCopyNotice] = useState<{ event: EventItem; message: string; manualValue?: string } | null>(
    null,
  );
  const [isExpanded, setExpanded] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const expandButton = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    if (isExpanded) dialog.current?.showModal();
  }, [isExpanded]);
  function collapse() {
    setExpanded(false);
    requestAnimationFrame(() => expandButton.current?.focus());
  }
  function backToList() {
    const list = document.querySelector<HTMLElement>(
      ".timeline-panel .event-list, .hunting-results .hunting-result-list",
    );
    const target =
      list?.querySelector<HTMLButtonElement>("button.active") ?? list?.querySelector<HTMLButtonElement>("button");
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "center" });
  }
  const origin = event && data ? originOf(data, event.id) : null;
  const selectedIndex = useMemo(
    () => (event ? visibleEvents.findIndex((item) => item.id === event.id) : -1),
    [visibleEvents, event],
  );
  const index = analysisIndex(data);
  const relatedIncident = useMemo(
    () =>
      event && activeIncident?.evidence_event_ids.includes(event.id)
        ? activeIncident
        : event
          ? (index.incidentByEvent.get(event.id) ?? null)
          : null,
    [event, index, activeIncident],
  );
  const relatedEvents = useMemo(() => evidenceEvents(data, relatedIncident), [data, relatedIncident]);
  const relatedCampaign = relatedIncident?.campaign_id
    ? (index.campaignById.get(relatedIncident.campaign_id) ?? null)
    : null;
  // The copy icon turns into a check for a moment, so success is visible where the click happened.
  const [copied, setCopied] = useState<"id" | "json" | null>(null);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(null), 1400);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = async (sourceEvent: EventItem, kind: "id" | "json") => {
    try {
      await copyEvidence(kind === "id" ? sourceEvent.id : JSON.stringify(sourceEvent, null, 2));
      setCopied(kind);
      setCopyNotice({ event: sourceEvent, message: kind === "id" ? "Evidence ID copied." : "Normalized JSON copied." });
    } catch {
      setCopyNotice({
        event: sourceEvent,
        message: "Clipboard access is unavailable. Copy the selected text manually.",
        manualValue: kind === "id" ? sourceEvent.id : JSON.stringify(sourceEvent, null, 2),
      });
    }
  };
  const panel = (
    <aside className="inspector-panel">
      <header className="panel-header">
        <div>
          <h2>Inspector</h2>
        </div>
        <div className="inspector-navigation">
          <button
            type="button"
            aria-label="Previous evidence"
            onClick={() => onMove(-1)}
            disabled={!visibleEvents.length || selectedIndex <= 0}
          >
            <Icon name="arrow-left" />
          </button>
          <span>
            {(selectedIndex >= 0 ? selectedIndex + 1 : 0).toLocaleString("en-US")} of{" "}
            {visibleEvents.length.toLocaleString("en-US")}
          </span>
          <button
            type="button"
            aria-label="Next evidence"
            onClick={() => onMove(1)}
            disabled={!visibleEvents.length || selectedIndex === visibleEvents.length - 1}
          >
            <Icon name="arrow-right" />
          </button>
        </div>
      </header>
      {event ? (
        <>
          <div className="evidence-tools">
            {!isExpanded && (
              <button type="button" className="text-button evidence-back" onClick={backToList}>
                <Icon name="arrow-left" />
                Back to list
              </button>
            )}
            <button
              type="button"
              className="text-button evidence-bookmark"
              aria-pressed={bookmarks.has(event.id)}
              onClick={() => onBookmark(event.id)}
            >
              <span aria-hidden="true">{bookmarks.has(event.id) ? "★" : "☆"}</span>
              {bookmarks.has(event.id) ? "Bookmarked" : "Bookmark"}
            </button>
            <button
              type="button"
              ref={expandButton}
              className="text-button"
              onClick={() => (isExpanded ? collapse() : setExpanded(true))}
            >
              {isExpanded ? "Close details" : "Expand details"}
            </button>
          </div>
          <div className="inspector-title">
            <div>
              <h3 id="selected-evidence-heading" tabIndex={-1}>
                {event.summary}
              </h3>
              <p>
                Event ID {event.event_id ?? "—"} · {event.provider}
                {event.outcome && (
                  <>
                    {" · "}
                    <span className="audit-label">
                      Audit <AuditOutcome outcome={event.outcome} />
                    </span>
                  </>
                )}
              </p>
            </div>
            <span className={`event-level level-${event.level.toLowerCase()}`}>{levelLabel(event.level)}</span>
          </div>
          {onOpenTimeline ? (
            <div className="inspector-actions">
              <button type="button" className="text-button" onClick={onOpenTimeline}>
                Open in Timeline <Icon name="arrow-right" />
              </button>
            </div>
          ) : null}
          <div className="inspector-tabs" role="tablist" aria-label="Evidence views">
            {inspectorTabs.map((item, position) => (
              <button
                key={item}
                id={`evidence-tab-${item}`}
                type="button"
                role="tab"
                aria-selected={tab === item}
                aria-controls="evidence-tab-panel"
                tabIndex={tab === item ? 0 : -1}
                className={tab === item ? "active" : ""}
                onClick={() => onTab(item)}
                onKeyDown={(keyEvent) => {
                  const last = inspectorTabs.length - 1;
                  const positions: Record<string, number> = {
                    Home: 0,
                    End: last,
                    ArrowRight: (position + 1) % inspectorTabs.length,
                    ArrowLeft: (position + last) % inspectorTabs.length,
                  };
                  const next = positions[keyEvent.key];
                  if (next === undefined) return;
                  keyEvent.preventDefault();
                  const nextTab = inspectorTabs[next];
                  onTab(nextTab);
                  document.getElementById(`evidence-tab-${nextTab}`)?.focus();
                }}
              >
                {
                  {
                    details: "Details",
                    raw: "Normalized JSON",
                    related: `Related (${relatedEvents.length})`,
                    insights: "Insights",
                  }[item]
                }
              </button>
            ))}
          </div>
          {/* Keyed by the event: each new selection fades in instead of swapping in place. */}
          <div
            key={tab === "related" ? (relatedIncident?.id ?? "related") : event.id + tab}
            className="inspector-fade"
            id="evidence-tab-panel"
            role="tabpanel"
            aria-labelledby={`evidence-tab-${tab}`}
            tabIndex={0}
          >
            {tab === "details" ? (
              <div className="inspector-content">
                <div className="copy-row">
                  <button
                    type="button"
                    className="quiet-button"
                    title="Copy evidence ID"
                    aria-label="Copy evidence ID"
                    onClick={() => void copy(event, "id")}
                  >
                    <Icon
                      name={copied === "id" ? "check" : "copy"}
                      className={copied === "id" ? "copied" : undefined}
                    />
                    ID
                  </button>
                  <button
                    type="button"
                    className="quiet-button"
                    title="Copy normalized JSON"
                    aria-label="Copy JSON"
                    onClick={() => void copy(event, "json")}
                  >
                    <Icon
                      name={copied === "json" ? "check" : "copy"}
                      className={copied === "json" ? "copied" : undefined}
                    />
                    JSON
                  </button>
                </div>
                {copyNotice?.event === event && (
                  <>
                    <p className="muted-copy" role="status">
                      {copyNotice.message}
                    </p>
                    {copyNotice.manualValue !== undefined && (
                      <textarea
                        aria-label="Text to copy"
                        value={copyNotice.manualValue}
                        readOnly
                        rows={copyNotice.manualValue.includes("\n") ? 4 : 1}
                        key={copyNotice.manualValue}
                        ref={selectCopyText}
                      />
                    )}
                  </>
                )}
                <dl className="fact-grid">
                  <div>
                    <dt>Timestamp</dt>
                    <dd>{formatDateTime(event.timestamp, timestampDisplay)}</dd>
                  </div>
                  <div>
                    <dt>Provider</dt>
                    <dd>{event.provider}</dd>
                  </div>
                  <div>
                    <dt>Computer</dt>
                    <dd>{event.computer || "—"}</dd>
                  </div>
                  {origin ? (
                    <div>
                      <dt>Source file</dt>
                      <dd>
                        {origin.name} <small>(file {origin.number})</small>
                      </dd>
                    </div>
                  ) : null}
                </dl>
                <details className="fact-drawer">
                  <summary>Record details</summary>
                  <dl className="fact-grid">
                    <div>
                      <dt>Timestamp source</dt>
                      <dd>
                        {event.timestamp_source ?? (event.timestamp ? "event" : "missing")} ·{" "}
                        {event.timestamp_valid === false ? "unreliable" : "valid"}
                      </dd>
                    </div>
                    <div>
                      <dt>Event ID</dt>
                      <dd>{event.event_id ?? "—"}</dd>
                    </div>
                    <div>
                      <dt>Level</dt>
                      <dd>
                        <span className={`level-dot ${event.level.toLowerCase()}`} />
                        {event.level}
                      </dd>
                    </div>
                    <div>
                      <dt>Category</dt>
                      <dd>{event.category}</dd>
                    </div>
                    <div>
                      <dt>Channel</dt>
                      <dd>{event.channel || "—"}</dd>
                    </div>
                  </dl>
                </details>
                <section className="normalized-fields">
                  <header>
                    <b>Normalized fields</b>
                    <span>{Object.keys(event.fields ?? {}).length}</span>
                  </header>
                  {Object.keys(event.fields ?? {}).length ? (
                    <div>
                      {Object.entries(event.fields ?? {}).map(([key, value]) => (
                        <p key={key}>
                          <code>{key.replace(/^EventData\./, "").replace(/^UserData\./, "")}</code>
                          {value.trim() ? (
                            <button
                              className="field-search"
                              type="button"
                              title={"Search for " + value}
                              onClick={() => {
                                if (isExpanded) setExpanded(false);
                                onSearchValue(value);
                              }}
                            >
                              <Icon name="search" />
                              <span className="sr-only">Search for </span>
                              {value}
                            </button>
                          ) : (
                            <span>—</span>
                          )}
                        </p>
                      ))}
                    </div>
                  ) : (
                    <p className="muted-copy">No additional normalized fields.</p>
                  )}
                </section>
              </div>
            ) : null}
            {tab === "raw" ? <pre className="inspector-raw">{JSON.stringify(event, null, 2)}</pre> : null}
            {tab === "related" ? (
              <div className="inspector-content related-events">
                {relatedIncident ? (
                  <>
                    <p className="muted-copy">
                      {relatedIncident.title} · {relatedIncident.rule_id}
                    </p>
                    {relatedCampaign ? (
                      <p className="campaign-note">
                        <Icon name="clock" /> Part of a recurring campaign: {relatedCampaign.incident_ids.length}{" "}
                        adjacent windows, {relatedCampaign.event_count.toLocaleString("en-US")} events.
                      </p>
                    ) : null}
                    <VirtualizedEventList
                      related
                      events={relatedEvents}
                      selectedId={event.id}
                      bookmarks={bookmarks}
                      rowHeight={42}
                      timestampDisplay={timestampDisplay}
                      onSelect={onSelectEvent}
                    />
                  </>
                ) : (
                  <p className="muted-copy">Select an incident to inspect related evidence.</p>
                )}
              </div>
            ) : null}
            {tab === "insights" ? (
              <div className="inspector-content insight-copy">
                <p>
                  <strong>Evidence relationship</strong>
                </p>
                {relatedIncident ? (
                  <>
                    <p>
                      {relatedIncident.title} · <code>{relatedIncident.rule_id}</code>
                    </p>
                    {relatedIncident.reasons.length ? (
                      <ul>
                        {relatedIncident.reasons.map((reason) => (
                          <li key={reason}>{reason}</li>
                        ))}
                      </ul>
                    ) : (
                      <p>This event is linked by a deterministic rule.</p>
                    )}
                  </>
                ) : (
                  <p>This event is not currently linked to a selected incident.</p>
                )}
                {relatedIncident?.reasons.some((reason) => /\bcaus(al|e)\b/i.test(reason)) ? null : (
                  <p>
                    EventLens describes evidence-supported temporal or semantic relationships. It does not claim
                    causality.
                  </p>
                )}
              </div>
            ) : null}
          </div>
        </>
      ) : (
        <div className="inspector-placeholder">
          <p>No event selected.</p>
          <span>{emptyHint}</span>
          {isExpanded && (
            <button type="button" className="text-button" onClick={collapse}>
              Close details
            </button>
          )}
        </div>
      )}
    </aside>
  );
  return isExpanded ? (
    <dialog className="expanded-evidence" aria-label="Expanded evidence" ref={dialog} onClose={collapse}>
      {panel}
    </dialog>
  ) : (
    panel
  );
}

/** When every row has the same computer, the host column repeats itself: it moves to the inspector. */
export function singleHost(events: EventItem[]): boolean {
  const first = events[0]?.computer ?? "";
  return events.every((event) => (event.computer ?? "") === first);
}

export function TimelinePanel({
  events,
  bookmarks,
  onHover,
  selectedId,
  rowHeight,
  timestampDisplay,
  onSelect,
  onMove,
  empty,
}: {
  events: EventItem[];
  bookmarks: Set<string>;
  onHover: (time: string | null) => void;
  selectedId: string | null;
  rowHeight: number;
  timestampDisplay: TimestampDisplay;
  onSelect: (event: EventItem) => void;
  onMove: (delta: number) => void;
  empty?: ReactNode;
}) {
  const oneHost = useMemo(() => singleHost(events), [events]);
  return (
    <article className={`timeline-panel panel ${oneHost ? "single-host" : ""}`}>
      <header className="panel-header">
        <div>
          <h2>Event timeline</h2>
        </div>
      </header>
      <VirtualizedEventList
        events={events}
        bookmarks={bookmarks}
        onHover={onHover}
        selectedId={selectedId}
        rowHeight={rowHeight}
        timestampDisplay={timestampDisplay}
        onSelect={onSelect}
        onMove={onMove}
        empty={empty}
      />
    </article>
  );
}
