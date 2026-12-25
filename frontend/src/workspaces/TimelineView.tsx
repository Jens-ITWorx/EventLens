import { useMemo, useState } from "react";
import type { Analysis, Campaign, EventItem, Incident } from "../types";
import type { FilterState, InspectorTab, TimestampDisplay } from "../app/model";
import { EmptyState, WorkspaceHeader } from "../components/states";
import { EvidenceInspector, FilterToolbar, IncidentContext, TimelinePanel } from "../components/timeline";
import { TimeSpine } from "../components/TimeSpine";
import { SplitHandle } from "../components/SplitHandle";

export function TimelineView({
  data,
  anchorCandidate,
  filters,
  providers,
  visibleEvents,
  hiddenByNoise,
  selected,
  activeIncident,
  activeCampaign,
  defaultAttention,
  bookmarks,
  onBookmark,
  onSearchValue,
  onStepIncident,
  activeIncidentId,
  focusIncident,
  timestampDisplay,
  rowHeight,
  inspectorTab,
  onFilterChange,
  onResetFilters,
  onFocusChange,
  onSelectIncident,
  onSelectEvent,
  onMove,
  onTab,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  anchorCandidate: string | null;
  filters: FilterState;
  providers: string[];
  visibleEvents: EventItem[];
  /** Events the noise filter alone hides while nothing is visible. */
  hiddenByNoise: number;
  selected: EventItem | null;
  activeIncident: Incident | null;
  activeCampaign: Campaign | null;
  defaultAttention: boolean;
  bookmarks: Set<string>;
  onBookmark: (id: string) => void;
  onSearchValue: (value: string) => void;
  onStepIncident: (delta: number) => void;
  activeIncidentId: string;
  focusIncident: boolean;
  timestampDisplay: TimestampDisplay;
  rowHeight: number;
  inspectorTab: InspectorTab;
  onFilterChange: (patch: Partial<FilterState>) => void;
  onResetFilters: () => void;
  onFocusChange: (value: boolean) => void;
  onSelectIncident: (id: string) => void;
  onSelectEvent: (event: EventItem) => void;
  onMove: (delta: number) => void;
  onTab: (tab: InspectorTab) => void;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  const shownIds = useMemo(() => new Set(visibleEvents.map((event) => event.id)), [visibleEvents]);
  const [hoverTimestamp, setHoverTimestamp] = useState<string | null>(null);
  const emptyLog = data ? data.events.length === 0 : false;
  // Say why the list is empty and offer the one action that actually changes it.
  const empty = emptyLog ? (
    <div className="list-empty">
      <strong>This log contains no readable events</strong>
      <span>There is nothing to filter. Open another .evtx to continue.</span>
    </div>
  ) : hiddenByNoise ? (
    <div className="list-empty">
      <strong>No warning or error events match</strong>
      <span>
        {hiddenByNoise.toLocaleString("en-US")} informational event{hiddenByNoise === 1 ? " is" : "s are"} hidden by the
        noise filter.
      </span>
      <button type="button" className="text-button" onClick={() => onFilterChange({ attentionOnly: false })}>
        Show informational events
      </button>
    </div>
  ) : (
    <div className="list-empty">
      <strong>No events match the current filters</strong>
      <button type="button" className="text-button" onClick={onResetFilters}>
        Reset filters
      </button>
    </div>
  );
  if (!data)
    return (
      <>
        <WorkspaceHeader
          title="Timeline"
          description="Search and inspect normalized evidence in chronological context."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  return (
    <>
      <WorkspaceHeader
        title="Timeline"
        description="Event sequence, incident evidence and normalized details in one place."
      />
      <IncidentContext
        incidents={data.incidents}
        activeCampaign={activeCampaign}
        timestampDisplay={timestampDisplay}
        onStep={onStepIncident}
        activeIncidentId={activeIncidentId}
        focusIncident={focusIncident}
        onSelect={onSelectIncident}
        onFocus={onFocusChange}
      />
      <FilterToolbar
        filters={filters}
        providers={providers}
        visibleCount={visibleEvents.length}
        totalCount={data.events.length}
        anchorTimestamp={filters.windowAnchor ?? anchorCandidate}
        timestampDisplay={timestampDisplay}
        bookmarkCount={bookmarks.size}
        defaultAttention={defaultAttention}
        focusIncident={focusIncident}
        onChange={onFilterChange}
        onReset={onResetFilters}
      />
      <TimeSpine
        compact
        title="Visible evidence over time"
        headingId="visible-spine-heading"
        events={data.events}
        shownIds={shownIds}
        incidents={data.incidents}
        activeIncidentId={activeIncidentId}
        selectedTimestamp={selected?.timestamp ?? null}
        hoverTimestamp={hoverTimestamp}
        range={filters.range}
        onRange={(start, end) => onFilterChange({ range: [start, end], windowMinutes: 0, windowAnchor: null })}
        display={timestampDisplay}
      />
      <section className="timeline-layout">
        <TimelinePanel
          bookmarks={bookmarks}
          onHover={setHoverTimestamp}
          events={visibleEvents}
          selectedId={selected?.id ?? null}
          rowHeight={rowHeight}
          timestampDisplay={timestampDisplay}
          onSelect={onSelectEvent}
          onMove={onMove}
          empty={empty}
        />
        <SplitHandle />
        <EvidenceInspector
          bookmarks={bookmarks}
          onBookmark={onBookmark}
          onSearchValue={onSearchValue}
          data={data}
          event={selected}
          visibleEvents={visibleEvents}
          activeIncident={activeIncident}
          timestampDisplay={timestampDisplay}
          tab={inspectorTab}
          onTab={onTab}
          onSelectEvent={onSelectEvent}
          onMove={onMove}
          emptyHint={
            emptyLog
              ? "There are no events to inspect."
              : visibleEvents.length
                ? "Select a row in the timeline."
                : "Nothing is visible with the current filters."
          }
        />
      </section>
    </>
  );
}
