import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Analysis, EventItem, Incident } from "../types";

import { CATEGORIES, LEVELS, WINDOWS, type HuntingState, type InspectorTab, type TimestampDisplay } from "../app/model";
import { formatDate, formatDateTime, levelLabel, zoneLabel } from "../app/format";
import { fieldSearchSuggestion } from "../app/huntQuery";
import { Icon } from "../components/icons";
import { useListKeys } from "../components/listKeys";
import { SplitHandle } from "../components/SplitHandle";
import { EmptyState, WorkspaceHeader } from "../components/states";
import {
  ActiveFilters,
  AuditOutcome,
  BookmarkFilter,
  EvidenceInspector,
  OutcomeFilter,
  evidenceChips,
  evidenceTime,
} from "../components/timeline";

export function HuntingView({
  data,
  bookmarks,
  onBookmark,
  onSearchValue,
  anchorCandidate,
  state,
  providers,
  results,
  selected,
  activeIncident,
  timestampDisplay,
  inspectorTab,
  incidentEventIds,
  onChange,
  onReset,
  onSelectEvent,
  onMove,
  onTab,
  onOpenTimeline,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  bookmarks: Set<string>;
  onBookmark: (id: string) => void;
  onSearchValue: (value: string) => void;
  anchorCandidate: string | null;
  state: HuntingState;
  providers: string[];
  results: EventItem[];
  selected: EventItem | null;
  activeIncident: Incident | null;
  timestampDisplay: TimestampDisplay;
  inspectorTab: InspectorTab;
  incidentEventIds: Set<string>;
  onChange: (patch: Partial<HuntingState>) => void;
  onReset: () => void;
  onSelectEvent: (event: EventItem) => void;
  onMove: (delta: number) => void;
  onTab: (tab: InspectorTab) => void;
  onOpenTimeline: () => void;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  // Results from different days must not look alike: the date leads the time once the set spans days.
  const multiDay = useMemo(() => {
    let min = Infinity;
    let max = -Infinity;
    for (const event of results) {
      const time = event.timestamp ? Date.parse(event.timestamp) : NaN;
      if (!Number.isFinite(time)) continue;
      if (time < min) min = time;
      if (time > max) max = time;
    }
    return (
      Number.isFinite(min) &&
      formatDate(new Date(min).toISOString(), timestampDisplay) !==
        formatDate(new Date(max).toISOString(), timestampDisplay)
    );
  }, [results, timestampDisplay]);
  if (!data)
    return (
      <>
        <WorkspaceHeader
          title="Hunting"
          description="Search the loaded normalized event set with compact investigative facets."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  const chips = evidenceChips(state, timestampDisplay, onChange);
  if (state.fieldName || state.fieldValue)
    chips.push({
      label: "Field: " + (state.fieldName || "Any") + " · " + (state.fieldValue || "Any value"),
      clear: () => onChange({ fieldName: "", fieldValue: "" }),
    });
  for (const name of state.additionalProviders)
    chips.push({
      label: "Also: " + name,
      clear: () => onChange({ additionalProviders: state.additionalProviders.filter((p) => p !== name) }),
    });
  const active = chips.length > 0;
  const suggestion = results.length ? null : fieldSearchSuggestion(state.search);
  return (
    <>
      <WorkspaceHeader
        title="Hunting"
        description="Combine event, provider, host and severity facets to find evidence without changing the source analysis."
      />
      <section className="hunting-query panel">
        <div className="hunting-query-main">
          <label className="search-field large">
            <Icon name="search" />
            <span className="sr-only">Search hunting evidence</span>
            <input
              aria-label="Search hunting evidence"
              value={state.search}
              onChange={(event) => onChange({ search: event.target.value })}
              placeholder="Search summaries, fields, paths, IDs or providers…"
            />
          </label>
          <span className="result-count" role="status">
            <strong>{results.length.toLocaleString("en-US")}</strong> of {data.events.length.toLocaleString("en-US")}{" "}
            matching events
          </span>
        </div>
        <button
          type="button"
          className="quiet-button filters-toggle"
          aria-controls="hunting-facets"
          aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? "Hide filters" : "Show filters"}
          {!expanded && active ? " (" + chips.length + ")" : ""}
        </button>
        <div id="hunting-facets" className="hunting-facets" data-expanded={expanded}>
          <label>
            <span>Event ID</span>
            <input
              aria-label="Hunting event ID"
              title="Separate multiple event IDs with commas or spaces"
              value={state.eventId}
              onChange={(event) => onChange({ eventId: event.target.value.replace(/[^0-9 ,;]/g, "") })}
              placeholder="Any ID"
            />
          </label>
          <label>
            <span>Provider</span>
            <select
              aria-label="Hunting provider"
              value={state.provider}
              onChange={(event) =>
                onChange({
                  provider: event.target.value,
                  additionalProviders: state.additionalProviders.filter((name) => name !== event.target.value),
                })
              }
            >
              <option value="">All providers</option>
              {providers.map((provider) => (
                <option key={provider}>{provider}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Category</span>
            <select
              aria-label="Hunting category"
              value={state.category}
              onChange={(event) => onChange({ category: event.target.value })}
            >
              <option value="">All categories</option>
              {CATEGORIES.map((category) => (
                <option key={category}>{category}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Level</span>
            <select
              aria-label="Hunting level"
              value={state.level}
              onChange={(event) => onChange({ level: event.target.value })}
            >
              <option value="">All levels</option>
              {LEVELS.map((level) => (
                <option key={level}>{level}</option>
              ))}
            </select>
          </label>
          <OutcomeFilter
            value={state.outcome}
            label="Hunting audit outcome"
            onChange={(outcome) => onChange({ outcome })}
          />
          <label>
            <span>Computer / host</span>
            <input
              aria-label="Hunting computer"
              value={state.computer}
              onChange={(event) => onChange({ computer: event.target.value })}
              placeholder="Any host"
            />
          </label>
          <label>
            <span>Time window</span>
            <select
              aria-label="Hunting time window"
              value={state.windowMinutes}
              onChange={(event) => onChange({ windowMinutes: Number(event.target.value), range: null })}
              disabled={!state.windowAnchor && !anchorCandidate}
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
          <label className="toggle-control facet-toggle">
            <input
              type="checkbox"
              checked={state.incidentOnly}
              onChange={(event) => onChange({ incidentOnly: event.target.checked })}
            />
            <span className="toggle-track" />
            <span>Known incident evidence only</span>
          </label>
          <BookmarkFilter
            active={state.bookmarkedOnly}
            count={bookmarks.size}
            onChange={(bookmarkedOnly) => onChange({ bookmarkedOnly })}
          />
          <button type="button" className="reset-button" onClick={onReset} disabled={!active}>
            <Icon name="reset" />
            Reset hunting
          </button>
        </div>
        <details className="advanced-hunt">
          <summary>Search fields and combine providers</summary>
          <div>
            <label>
              Field name
              <input
                value={state.fieldName}
                placeholder="e.g. TargetUserName"
                onChange={(event) => onChange({ fieldName: event.target.value })}
              />
            </label>
            <label>
              Value contains
              <input
                value={state.fieldValue}
                placeholder="Any value"
                onChange={(event) => onChange({ fieldValue: event.target.value })}
              />
            </label>
            <label>
              Additional provider
              <select
                value=""
                onChange={(event) => {
                  if (event.target.value)
                    onChange({ additionalProviders: [...state.additionalProviders, event.target.value] });
                }}
              >
                <option value="">Add provider to selection</option>
                {providers
                  .filter((name) => name !== state.provider && !state.additionalProviders.includes(name))
                  .map((name) => (
                    <option key={name}>{name}</option>
                  ))}
              </select>
            </label>
          </div>
        </details>
        <ActiveFilters chips={chips} />
      </section>
      <section className="hunting-layout">
        <article className="hunting-results panel">
          <header className="panel-header">
            <div>
              <h2>Results</h2>
            </div>
            <span className="result-count result-key">
              <i className="membership-dot known" aria-hidden="true" /> Incident evidence
              <span aria-hidden="true">·</span> {zoneLabel(timestampDisplay)}
            </span>
          </header>
          {results.length ? (
            <>
              <VirtualResultList
                results={results}
                selectedId={selected?.id ?? null}
                onMove={onMove}
                renderRow={(event) => (
                  <div role="listitem" key={event.id} className="hunting-row">
                    <button
                      type="button"
                      className={`hunting-result ${selected?.id === event.id ? "active" : ""}`}
                      aria-current={selected?.id === event.id || undefined}
                      onClick={() => onSelectEvent(event)}
                    >
                      <time className="result-time" title={formatDateTime(event.timestamp, timestampDisplay)}>
                        {multiDay && event.timestamp ? (
                          <small>{formatDate(event.timestamp, timestampDisplay).slice(5)}</small>
                        ) : null}
                        {evidenceTime(event.timestamp, timestampDisplay)}
                      </time>
                      <strong>
                        {bookmarks.has(event.id) && (
                          <span className="bookmark-marker" title="Bookmarked">
                            ★
                          </span>
                        )}
                        {event.event_id ?? "—"}
                      </strong>
                      <span className="result-main">
                        <b>{event.provider}</b>
                        <span>
                          {event.outcome && <AuditOutcome outcome={event.outcome} />}
                          {event.summary}
                        </span>
                      </span>
                      <span className="result-meta" title={event.computer || undefined}>
                        {["warning", "error", "critical"].includes(event.level.toLowerCase()) ? (
                          <small className={`level-text level-${event.level.toLowerCase()}`}>
                            {levelLabel(event.level)}
                          </small>
                        ) : null}
                      </span>
                      <span
                        className={`membership-dot ${incidentEventIds.has(event.id) ? "known" : ""}`}
                        title={
                          incidentEventIds.has(event.id)
                            ? "Known incident evidence — linked by a deterministic rule; not proof of causality"
                            : "Unlinked event"
                        }
                        aria-label={incidentEventIds.has(event.id) ? "Known incident evidence" : "Unlinked event"}
                      />
                    </button>
                  </div>
                )}
              />
            </>
          ) : (
            <div className="quiet-empty">
              <h3>No matching events</h3>
              {suggestion ? (
                <p>
                  Search matches text, not <code>name:value</code> syntax.{" "}
                  <button type="button" className="text-button" onClick={() => onChange(suggestion.patch)}>
                    {suggestion.label}
                  </button>
                </p>
              ) : (
                <p>Try clearing a facet or search the complete normalized dataset.</p>
              )}
              {active ? (
                <button type="button" className="text-button" onClick={onReset}>
                  Reset hunting filters
                </button>
              ) : null}
            </div>
          )}
        </article>
        <SplitHandle />
        <EvidenceInspector
          bookmarks={bookmarks}
          onBookmark={onBookmark}
          onSearchValue={onSearchValue}
          emptyHint={results.length ? "Select a result to inspect it." : "Adjust the search or facets to see results."}
          data={data}
          event={selected}
          visibleEvents={results}
          activeIncident={activeIncident}
          timestampDisplay={timestampDisplay}
          tab={inspectorTab}
          onTab={onTab}
          onSelectEvent={onSelectEvent}
          onMove={onMove}
          onOpenTimeline={onOpenTimeline}
        />
      </section>
    </>
  );
}

/**
 * Only the rows in view (plus a margin) are in the DOM, so a broad query over 100,000 events stays light.
 * Rows have one fixed height, set in CSS and measured here; the selected result is kept in view.
 */
function VirtualResultList({
  results,
  selectedId,
  onMove,
  renderRow,
}: {
  results: EventItem[];
  selectedId: string | null;
  onMove: (delta: number) => void;
  renderRow: (event: EventItem) => ReactNode;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(600);
  const [rowHeight, setRowHeight] = useState(48);
  useLayoutEffect(() => {
    const node = listRef.current;
    if (!node) return;
    const update = () => {
      setViewport(node.clientHeight || 600);
      const row = node.querySelector<HTMLElement>(".hunting-row");
      if (row?.offsetHeight) setRowHeight(row.offsetHeight);
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  // A new result set starts at the top, unless the selection (next effect) pulls it elsewhere.
  useEffect(() => {
    const node = listRef.current;
    if (!node) return;
    node.scrollTop = 0;
    setScrollTop(0);
  }, [results]);
  useEffect(() => {
    const node = listRef.current;
    if (!node || !selectedId) return;
    const index = results.findIndex((event) => event.id === selectedId);
    if (index < 0) return;
    const top = index * rowHeight;
    if (top >= node.scrollTop && top + rowHeight <= node.scrollTop + node.clientHeight) return;
    node.scrollTop = Math.max(0, top - node.clientHeight / 3);
    setScrollTop(node.scrollTop);
  }, [selectedId, results, rowHeight]);
  useListKeys(listRef, results, selectedId, onMove);
  const overscan = 8;
  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const last = Math.min(results.length, first + Math.ceil(viewport / rowHeight) + overscan * 2);
  return (
    <div
      className="hunting-result-list"
      role="list"
      aria-label={`${results.length.toLocaleString("en-US")} hunting results`}
      ref={listRef}
      onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
    >
      <div style={{ height: results.length * rowHeight, position: "relative" }}>
        <div style={{ transform: `translateY(${first * rowHeight}px)` }}>
          {results.slice(first, last).map((event) => renderRow(event))}
        </div>
      </div>
    </div>
  );
}
