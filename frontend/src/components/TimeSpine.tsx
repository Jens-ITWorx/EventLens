import { memo, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from "react";
import { firstReveal } from "../app/motion";
import { formatCompact, formatInstant, formatInstantRange, zoneLabel } from "../app/format";
import type { TimestampDisplay } from "../app/model";
import { timeRuler } from "../app/scale";
import { timeIndex } from "../app/timeIndex";
import type { Campaign, EventItem, Incident } from "../types";
import { SectionHeading } from "./states";

const MAX_LANES = 4;
/** Height of one row of windows under the scale, and of the campaign row above them. */
const LANE = 17;
const CAMPAIGN_ROW = 18;
/** Above this many standalone windows, individual brackets turn into noise: the spine shows a density row instead. */
const DENSE_THRESHOLD = 150;
/** Minimum share of the axis a window occupies when packing lanes, so short windows never overlap visually. */
const MIN_WINDOW_SHARE = 0.012;
const NO_CAMPAIGNS: Campaign[] = [];
type TimeRange = readonly [number, number];

type Bin = { start: number; end: number; total: number; attention: number; shown: number };

export type SpineIncidentLens = (incident: Incident) => boolean;

function binEvents(events: EventItem[], maxBins: number, shownIds: Set<string> | null, range: TimeRange | null) {
  const indexData = timeIndex(events);
  const { times, attention } = indexData;
  if (!indexData.timed) return null;
  const [start, end] = range ?? [indexData.start, indexData.end];
  if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) return null;
  let timed = 0;
  const duration = end - start + 1;
  const width = Math.ceil(duration / maxBins);
  const bins: Bin[] = Array.from({ length: Math.ceil(duration / width) }, (_, i) => ({
    start: start + i * width,
    end: Math.min(start + (i + 1) * width - 1, end),
    total: 0,
    attention: 0,
    shown: 0,
  }));
  let shownTimed = 0;
  for (let index = 0; index < times.length; index++) {
    const time = times[index];
    if (!Number.isFinite(time) || time < start || time > end) continue;
    timed++;
    const bin = bins[Math.floor((time - start) / width)];
    bin.total++;
    if (attention[index]) bin.attention++;
    if (shownIds?.has(events[index].id)) {
      bin.shown++;
      shownTimed++;
    }
  }
  return {
    start,
    end,
    width,
    bins,
    timed,
    shownTimed,
    peak: bins.reduce((peak, bin) => Math.max(peak, bin.total), 0),
  };
}

function severityTone(severity: string): "high" | "medium" | "info" {
  return severity === "critical" || severity === "error" ? "high" : severity === "warning" ? "medium" : "info";
}

type PlacedWindow = { incident: Incident; lane: number; left: number; width: number };

function packWindows(incidents: Incident[], start: number, span: number, single: boolean) {
  const laneEnds: number[] = [];
  const placed: PlacedWindow[] = [];
  let overflow = 0;
  for (const incident of incidents) {
    const from = incident.start ? Date.parse(incident.start) : NaN;
    if (!Number.isFinite(from)) continue;
    const to = incident.end ? Date.parse(incident.end) : from;
    const left = single ? 0.5 : Math.min(1, Math.max(0, (from - start) / span));
    const width = Math.max(0, Math.min(1 - left, ((Number.isFinite(to) ? to : from) - from) / span));
    const occupiedEnd = left + Math.max(width, MIN_WINDOW_SHARE);
    let lane = laneEnds.findIndex((laneEnd) => laneEnd <= left);
    if (lane < 0 && laneEnds.length < MAX_LANES) lane = laneEnds.push(0) - 1;
    if (lane < 0) {
      overflow++;
      continue;
    }
    laneEnds[lane] = occupiedEnd + MIN_WINDOW_SHARE / 3;
    placed.push({ incident, lane, left, width });
  }
  return { placed, lanes: laneEnds.length, overflow };
}

type Hover =
  | { kind: "bin"; index: number; x: number }
  | { kind: "window"; incident: Incident }
  | { kind: "campaign"; campaign: Campaign }
  | null;

type DensityCell = { count: number; tone: "high" | "medium" | "info" | null };

const TONE_RANK = { info: 1, medium: 2, high: 3 } as const;

function spanOf(incident: Incident): [number, number] {
  const from = incident.start ? Date.parse(incident.start) : NaN;
  const to = incident.end ? Date.parse(incident.end) : from;
  return [from, Number.isFinite(to) ? Math.max(from, to) : from];
}

export const TimeSpine = memo(function TimeSpine({
  events,
  display,
  title = "Event activity",
  headingId = "activity-heading",
  shownIds = null,
  incidents = [],
  campaigns = NO_CAMPAIGNS,
  activeIncidentId = "",
  selectedTimestamp = null,
  lens,
  compact = false,
  externalHover = null,
  onSelectIncident,
  onSelectCampaign,
  onRange,
  range: zoom = null,
  hoverTimestamp = null,
}: {
  events: EventItem[];
  display: TimestampDisplay;
  title?: string;
  headingId?: string;
  /** When set, the spine shows this subset as the active selection against the full event volume. */
  shownIds?: Set<string> | null;
  incidents?: Incident[];
  campaigns?: Campaign[];
  activeIncidentId?: string;
  selectedTimestamp?: string | null;
  lens?: SpineIncidentLens;
  compact?: boolean;
  /** An incident hovered elsewhere (e.g. in the register) is echoed on the spine. */
  externalHover?: Incident | Campaign | null;
  onSelectIncident?: (incident: Incident) => void;
  onSelectCampaign?: (campaign: Campaign) => void;
  onRange?: (start: number, end: number) => void;
  range?: TimeRange | null;
  hoverTimestamp?: string | null;
}) {
  const [ownHover, setHover] = useState<Hover>(null);
  // The large axis builds up once per loaded log: bars grow, a scan line sweeps, windows appear behind it.
  const [reveal] = useState(() => !compact && firstReveal(events));
  const [rovingKey, setRovingKey] = useState<string | null>(null);
  const lanesRef = useRef<HTMLDivElement>(null);
  const hover: Hover =
    ownHover ??
    (externalHover
      ? "incident_ids" in externalHover
        ? { kind: "campaign", campaign: externalHover }
        : { kind: "window", incident: externalHover }
      : null);
  const activity = useMemo(
    () => binEvents(events, compact ? 72 : 48, shownIds, compact ? zoom : null),
    [events, compact, shownIds, zoom],
  );
  const [brush, setBrush] = useState<{ events: EventItem[]; first: number; last: number } | null>(null);
  // Release the previous evidence immediately when a new investigation replaces a pending selection.
  if (brush && brush.events !== events) setBrush(null);
  const drag = useRef<{ anchor: number; pointer: number } | null>(null);
  const selection = activity && brush?.events === events && brush.last < activity.bins.length ? brush : null;
  const selectionCount =
    selection && activity
      ? activity.bins
          .slice(selection.first, selection.last + 1)
          .reduce((sum, bin) => sum + (compact ? bin.shown : bin.total), 0)
      : 0;
  const ruler = useMemo(
    () => (activity && activity.end > activity.start ? timeRuler(activity.start, activity.end + 1, display) : null),
    [activity, display],
  );
  const scale = activity?.peak || 1;
  const zone = zoneLabel(display);
  const span = activity ? Math.max(1, activity.end - activity.start + 1) : 1;
  const incidentById = useMemo(() => new Map(incidents.map((incident) => [incident.id, incident])), [incidents]);
  const membersByCampaign = useMemo(
    () =>
      new Map(
        campaigns.map((campaign) => [
          campaign.id,
          campaign.incident_ids.flatMap((id) => {
            const incident = incidentById.get(id);
            return incident ? [incident] : [];
          }),
        ]),
      ),
    [campaigns, incidentById],
  );
  const spans = useMemo(() => (compact ? [] : incidents.map(spanOf)), [incidents, compact]);
  const standalone = useMemo(
    () => (compact ? [] : incidents.filter((incident) => !incident.campaign_id)),
    [incidents, compact],
  );
  const dense = !compact && standalone.length > DENSE_THRESHOLD;
  const packed = useMemo(
    () =>
      activity && !compact && !dense
        ? packWindows(standalone, activity.start, span, activity.start === activity.end)
        : { placed: [], lanes: 0, overflow: 0 },
    [activity, compact, dense, standalone, span],
  );
  // At scale every window is summarised per interval: how many start there, coloured by the most severe one.
  const density = useMemo(() => {
    if (!activity || !dense) return null;
    const cells: DensityCell[] = activity.bins.map(() => ({ count: 0, tone: null }));
    for (const incident of standalone) {
      if (lens && !lens(incident)) continue;
      const [from] = spanOf(incident);
      if (!Number.isFinite(from)) continue;
      const cell = cells[Math.min(cells.length - 1, Math.max(0, Math.floor((from - activity.start) / activity.width)))];
      cell.count++;
      const tone = severityTone(incident.severity);
      if (!cell.tone || TONE_RANK[tone] > TONE_RANK[cell.tone]) cell.tone = tone;
    }
    return { cells, peak: cells.reduce((peak, cell) => Math.max(peak, cell.count), 0) };
  }, [activity, dense, standalone, lens]);
  const activeIncident = incidentById.get(activeIncidentId) ?? null;
  const position = (timestamp: string | null) => {
    if (!activity || !timestamp) return null;
    const time = Date.parse(timestamp);
    if (!Number.isFinite(time)) return null;
    // A single instant is drawn in the middle, where its one bar sits.
    if (activity.start === activity.end) return 0.5;
    return Math.min(1, Math.max(0, (time - activity.start) / span));
  };
  const activeBand = activeIncident ? [position(activeIncident.start), position(activeIncident.end)] : null;
  const hoverBand =
    hover?.kind === "window"
      ? [position(hover.incident.start), position(hover.incident.end)]
      : hover?.kind === "campaign"
        ? [position(hover.campaign.start), position(hover.campaign.end)]
        : null;
  const selectedX = position(selectedTimestamp);
  const hoverX = position(hoverTimestamp);
  const axisCampaigns = campaigns.length > DENSE_THRESHOLD ? NO_CAMPAIGNS : campaigns;

  // Keyboard: the windows on the axis form one tab stop; arrow keys move along time.
  const focusables = [
    ...axisCampaigns.map((campaign) => ({ key: `c:${campaign.id}`, at: position(campaign.start) ?? 0 })),
    ...packed.placed.map(({ incident, left }) => ({ key: `w:${incident.id}`, at: left })),
  ].sort((a, b) => a.at - b.at);
  const defaultKey =
    (activeIncident && focusables.find((item) => item.key === `w:${activeIncident.id}`)?.key) ?? focusables[0]?.key;
  const tabKey = rovingKey && focusables.some((item) => item.key === rovingKey) ? rovingKey : defaultKey;

  function onLanesKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const keys: Record<string, number> = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
    if (!(event.key in keys) && event.key !== "Home" && event.key !== "End") return;
    const current = focusables.findIndex((item) => item.key === tabKey);
    const next =
      event.key === "Home"
        ? 0
        : event.key === "End"
          ? focusables.length - 1
          : Math.min(focusables.length - 1, Math.max(0, current + keys[event.key]));
    const target = focusables[next];
    if (!target) return;
    event.preventDefault();
    setRovingKey(target.key);
    lanesRef.current?.querySelector<HTMLElement>(`[data-key="${CSS.escape(target.key)}"]`)?.focus();
  }

  function pointerFraction(event: PointerEvent<HTMLDivElement>) {
    const rect = event.currentTarget.getBoundingClientRect();
    return Math.min(0.9999, Math.max(0, (event.clientX - rect.left) / rect.width));
  }

  function beginRange(event: PointerEvent<HTMLDivElement>) {
    if (
      !activity ||
      !onRange ||
      event.button !== 0 ||
      !event.isPrimary ||
      !(event.target as HTMLElement).closest(".spine-plot")
    )
      return;
    const anchor = Math.floor(pointerFraction(event) * activity.bins.length);
    drag.current = { anchor, pointer: event.pointerId };
    event.currentTarget.setPointerCapture(event.pointerId);
    setBrush({ events, first: anchor, last: anchor });
  }

  function onPointerMove(event: PointerEvent<HTMLDivElement>) {
    if (!activity) return;
    if ((event.target as HTMLElement).closest(".spine-window, .spine-campaign")) return;
    const fraction = pointerFraction(event);
    const index = Math.floor(fraction * activity.bins.length);
    if (drag.current?.pointer === event.pointerId) {
      const { anchor } = drag.current;
      setBrush({ events, first: Math.min(anchor, index), last: Math.max(anchor, index) });
    }
    // Same interval, same readout: only the crosshair moves.
    setHover((current) =>
      current?.kind === "bin" && current.index === index && Math.abs(current.x - fraction) < 0.002
        ? current
        : { kind: "bin", index, x: fraction },
    );
  }

  const range = (start: string | null, end: string | null) => {
    const from = start ? Date.parse(start) : NaN;
    if (!Number.isFinite(from)) return "Unknown time";
    const to = end ? Date.parse(end) : from;
    return formatInstantRange(from, Number.isFinite(to) ? to : from, display);
  };

  const tip = (() => {
    if (!activity || !hover) return null;
    if (hover?.kind === "window") {
      const incident = hover.incident;
      return (
        <>
          <b className={`tip-title tone-${severityTone(incident.severity)}`}>
            <i className="key key-window" aria-hidden="true" />
            {incident.title}
          </b>
          <span className="mono">{incident.rule_id}</span>
          <span>{range(incident.start, incident.end)}</span>
          <span>
            {incident.original_count.toLocaleString("en-US")} evidence
            {incident.compressed_count !== incident.original_count
              ? ` · ${incident.compressed_count.toLocaleString("en-US")} distinct`
              : ""}
          </span>
          {incident.reasons[0] ? <span className="readout-reason">{incident.reasons[0]}</span> : null}
        </>
      );
    }
    if (hover?.kind === "campaign") {
      const campaign = hover.campaign;
      return (
        <>
          <b className={`tip-title tone-${severityTone(campaign.severity)}`}>
            <i className="key key-window" aria-hidden="true" />
            {campaign.title}
          </b>
          <span className="mono">{campaign.rule_id}</span>
          <span>{range(campaign.start, campaign.end)}</span>
          <span>
            {campaign.incident_ids.length.toLocaleString("en-US")} windows ·{" "}
            {campaign.event_count.toLocaleString("en-US")} events
          </span>
        </>
      );
    }
    if (hover?.kind === "bin") {
      const bin = activity.bins[hover.index];
      if (!bin) return null;
      let overlapping = 0;
      for (const [from, to] of spans) if (from <= bin.end && to >= bin.start) overlapping++;
      return (
        <>
          <b className="tip-title">{formatInstantRange(bin.start, bin.end, display)}</b>
          <span>
            <i className="key key-total" /> {bin.total.toLocaleString("en-US")} events
          </span>
          {shownIds ? (
            <span>
              <i className="key key-shown" /> {bin.shown.toLocaleString("en-US")} visible
            </span>
          ) : (
            <span>
              <i className="key key-attention" /> {bin.attention.toLocaleString("en-US")} need attention
            </span>
          )}
          {!compact ? (
            <span>
              {overlapping.toLocaleString("en-US")} window{overlapping === 1 ? "" : "s"}
            </span>
          ) : null}
        </>
      );
    }
    return null;
  })();
  const legend = activity ? (
    <>
      {shownIds ? (
        <>
          <span>
            <i className="key key-shown" /> Visible ({(shownIds?.size ?? 0).toLocaleString("en-US")}
            {activity.shownTimed < (shownIds?.size ?? 0)
              ? ` · ${((shownIds?.size ?? 0) - activity.shownTimed).toLocaleString("en-US")} without reliable time`
              : ""}
            )
          </span>
          <span>
            <i className="key key-ghost" /> Filtered out
          </span>
        </>
      ) : (
        <>
          <span>
            <i className="key key-attention" /> Needs attention
          </span>
          <span>
            <i className="key key-other" /> Other events
          </span>
          {dense ? (
            <span>
              <i className="key key-density" /> Windows starting per interval
            </span>
          ) : incidents.length ? (
            <span className="legend-windows">
              Windows
              <i className="key key-window tone-high" /> High
              <i className="key key-window tone-medium" /> Medium
              <i className="key key-window tone-info" /> Info
            </span>
          ) : null}
        </>
      )}
    </>
  ) : null;
  const tipAt =
    hover?.kind === "bin"
      ? hover.x
      : hover?.kind === "window"
        ? position(hover.incident.start)
        : hover?.kind === "campaign"
          ? position(hover.campaign.start)
          : null;

  const laneHeight = (campaigns.length ? CAMPAIGN_ROW : 0) + (dense ? LANE : packed.lanes * LANE) + 4;

  return (
    <section className={`time-spine ${compact ? "compact" : ""} ${reveal ? "reveal" : ""}`} aria-labelledby={headingId}>
      {compact ? (
        <h2 id={headingId} className="sr-only">
          {title}
        </h2>
      ) : (
        <SectionHeading
          title={title}
          id={headingId}
          aside={
            activity &&
            onRange && (
              <button
                type="button"
                className="text-button range-toggle"
                aria-expanded={!!selection}
                onClick={() => setBrush(selection ? null : { events, first: 0, last: activity.bins.length - 1 })}
              >
                {selection ? "Clear range" : "Select range"}
              </button>
            )
          }
        />
      )}
      {activity ? (
        <>
          <div className="spine-readout" aria-hidden="true">
            {legend}
            {onRange && !compact ? <span className="spine-hint">Drag across the chart to select a range</span> : null}
          </div>
          <div className="spine-stage">
            <div className="spine-scale" aria-hidden="true" title={activity.peak.toLocaleString("en-US")}>
              <span>{formatCompact(activity.peak)}</span>
              {activity.peak >= 2 && activity.peak % 2 === 0 ? <span>{formatCompact(activity.peak / 2)}</span> : null}
              <span>0</span>
            </div>
            <div
              className={`spine-track ${onRange ? "can-brush" : ""} ${hover?.kind === "bin" ? "probing" : ""}`}
              onPointerMove={onPointerMove}
              onPointerLeave={() => setHover(null)}
              onPointerDown={beginRange}
              onLostPointerCapture={() => {
                drag.current = null;
              }}
              onPointerCancel={() => {
                if (drag.current) setBrush(null);
                drag.current = null;
              }}
            >
              <div
                className="spine-plot"
                role="img"
                aria-label={`Event volume over time. ${activity.timed.toLocaleString("en-US")} timestamped events. Peak of ${activity.peak.toLocaleString("en-US")} in one interval.${
                  shownIds
                    ? ` ${activity.shownTimed.toLocaleString("en-US")} timestamped events visible with the current filters.`
                    : ""
                } ${compact ? "Analysis lists the counts per interval." : "Counts are available below."}`}
              >
                <div className="spine-bars">
                  {activity.bins.map((bin, index) => (
                    <div
                      className={`spine-slot ${hover?.kind === "bin" && hover.index === index ? "hot" : ""}`}
                      key={bin.start}
                      style={{ "--i": index / activity.bins.length } as CSSProperties}
                    >
                      {shownIds ? (
                        <>
                          <div className="bar-ghost" style={{ height: `${(bin.total / scale) * 100}%` }} />
                          <div className="bar-shown" style={{ height: `${(bin.shown / scale) * 100}%` }} />
                        </>
                      ) : (
                        <>
                          <div
                            className="bar-other"
                            style={{ height: `${((bin.total - bin.attention) / scale) * 100}%` }}
                          />
                          <div className="bar-attention" style={{ height: `${(bin.attention / scale) * 100}%` }} />
                        </>
                      )}
                    </div>
                  ))}
                </div>
              </div>
              {ruler?.segments.length ? (
                <div className="evidence-scale" aria-hidden="true">
                  <div className="scale-bar">
                    {ruler.segments.map((segment) => (
                      <i
                        key={segment.from}
                        className={segment.dark ? "dark" : undefined}
                        style={{ left: `${segment.from * 100}%`, width: `${(segment.to - segment.from) * 100}%` }}
                      />
                    ))}
                  </div>
                  <div className="scale-labels">
                    {ruler.ticks.map((tick) =>
                      tick.at < 0.97 ? (
                        <span
                          key={tick.at}
                          className={tick.day ? "day" : undefined}
                          style={{ left: `${tick.at * 100}%` }}
                        >
                          {tick.label}
                        </span>
                      ) : null,
                    )}
                  </div>
                </div>
              ) : null}
              {!compact && (campaigns.length || packed.placed.length || density) ? (
                <div
                  className="spine-lanes"
                  ref={lanesRef}
                  role={focusables.length ? "group" : undefined}
                  aria-label={
                    focusables.length ? "Windows on the time axis. Use the arrow keys to move along time." : undefined
                  }
                  onKeyDown={onLanesKeyDown}
                  style={{ height: `${laneHeight}px` }}
                >
                  {axisCampaigns.map((campaign) => {
                    const from = position(campaign.start) ?? 0;
                    const to = Math.max(from, position(campaign.end) ?? from);
                    const members = membersByCampaign.get(campaign.id) ?? [];
                    const dimmed = lens ? !members.some(lens) : false;
                    const key = `c:${campaign.id}`;
                    return (
                      <button
                        type="button"
                        key={campaign.id}
                        data-key={key}
                        tabIndex={tabKey === key ? 0 : -1}
                        className={`spine-campaign tone-${severityTone(campaign.severity)} ${dimmed ? "dimmed" : ""} ${
                          members.some((member) => member.id === activeIncidentId) ? "active" : ""
                        }`}
                        style={
                          {
                            left: `min(${from * 100}%, calc(100% - 10px))`,
                            width: `max(10px, ${(to - from) * 100}%)`,
                            "--i": from,
                          } as CSSProperties
                        }
                        aria-label={`Campaign: ${campaign.title}, ${campaign.incident_ids.length} windows, ${campaign.event_count} events`}
                        onPointerEnter={() => setHover({ kind: "campaign", campaign })}
                        onPointerLeave={() => setHover(null)}
                        onFocus={() => {
                          setRovingKey(key);
                          setHover({ kind: "campaign", campaign });
                        }}
                        onBlur={() => setHover(null)}
                        onClick={() => onSelectCampaign?.(campaign)}
                      >
                        <span className="campaign-line" aria-hidden="true" />
                        {members.length <= DENSE_THRESHOLD &&
                          members.map((member) => {
                            const at = position(member.start);
                            return at === null ? null : (
                              <i
                                key={member.id}
                                className="campaign-tick"
                                style={{ left: `${to > from ? ((at - from) / (to - from)) * 100 : 0}%` }}
                              />
                            );
                          })}
                      </button>
                    );
                  })}
                  {packed.placed.map(({ incident, lane, left, width }) => {
                    const key = `w:${incident.id}`;
                    return (
                      <button
                        type="button"
                        key={incident.id}
                        data-key={key}
                        tabIndex={tabKey === key ? 0 : -1}
                        className={`spine-window tone-${severityTone(incident.severity)} ${
                          incident.id === activeIncidentId ? "active" : ""
                        } ${lens && !lens(incident) ? "dimmed" : ""}`}
                        style={
                          {
                            left: `min(${left * 100}%, calc(100% - 10px))`,
                            width: `max(10px, ${width * 100}%)`,
                            top: `${(campaigns.length ? CAMPAIGN_ROW : 0) + lane * LANE + 3}px`,
                            "--i": left,
                          } as CSSProperties
                        }
                        aria-label={`Incident window: ${incident.title}, ${incident.severity}, ${incident.original_count} ${
                          incident.original_count === 1 ? "event" : "events"
                        }`}
                        onPointerEnter={() => setHover({ kind: "window", incident })}
                        onPointerLeave={() => setHover(null)}
                        onFocus={() => {
                          setRovingKey(key);
                          setHover({ kind: "window", incident });
                        }}
                        onBlur={() => setHover(null)}
                        onClick={() => onSelectIncident?.(incident)}
                      />
                    );
                  })}
                  {density ? (
                    <div
                      className="spine-density"
                      aria-hidden="true"
                      style={{ top: `${campaigns.length ? CAMPAIGN_ROW + 2 : 2}px` }}
                    >
                      {density.cells.map((cell, index) => (
                        <span
                          key={activity.bins[index].start}
                          className={cell.tone ? `tone-${cell.tone}` : undefined}
                          style={
                            {
                              opacity: cell.count ? 0.3 + 0.7 * (cell.count / density.peak) : 0,
                              "--i": index / density.cells.length,
                            } as CSSProperties
                          }
                        />
                      ))}
                    </div>
                  ) : null}
                </div>
              ) : null}
              {activeBand && activeBand[0] !== null ? (
                <div
                  className="spine-band active-band"
                  aria-hidden="true"
                  style={{
                    left: `${activeBand[0] * 100}%`,
                    width: `max(2px, ${((activeBand[1] ?? activeBand[0]) - activeBand[0]) * 100}%)`,
                  }}
                />
              ) : null}
              {hoverBand && hoverBand[0] !== null ? (
                <div
                  className="spine-band hover-band"
                  aria-hidden="true"
                  style={{
                    left: `${hoverBand[0] * 100}%`,
                    width: `max(2px, ${((hoverBand[1] ?? hoverBand[0]) - hoverBand[0]) * 100}%)`,
                  }}
                />
              ) : null}
              {selectedX !== null ? (
                <div className="spine-marker" aria-hidden="true" style={{ left: `${selectedX * 100}%` }} />
              ) : null}
              {hoverX !== null && (
                <div className="spine-crosshair row-hover" aria-hidden="true" style={{ left: `${hoverX * 100}%` }} />
              )}
              {selection && (
                <div
                  className="range-shade"
                  aria-hidden="true"
                  style={{
                    left: `${(100 * selection.first) / activity.bins.length}%`,
                    width: `${(100 * (selection.last - selection.first + 1)) / activity.bins.length}%`,
                  }}
                />
              )}
              {hover?.kind === "bin" ? (
                <div className="spine-crosshair" aria-hidden="true" style={{ left: `${hover.x * 100}%` }} />
              ) : null}
              {tip && tipAt !== null ? (
                <div
                  className={`spine-tip ${hover?.kind === "bin" ? "" : "spine-tip-window"}`}
                  aria-hidden="true"
                  style={{ "--x": tipAt } as CSSProperties}
                >
                  {tip}
                </div>
              ) : null}
            </div>
          </div>
          <div className="spine-axis">
            <span>{formatInstant(activity.start, display)}</span>
            <span className="spine-zone">{zone}</span>
            <span>{activity.start !== activity.end ? formatInstant(activity.end, display) : ""}</span>
          </div>
          {selection && onRange && (
            <div className="range-editor" role="group" aria-label="Time range">
              <label>
                From
                <select
                  value={selection.first}
                  onChange={(event) => {
                    const first = Number(event.target.value);
                    setBrush({ events, first, last: Math.max(selection.last, first) });
                  }}
                >
                  {activity.bins.map((bin, index) => (
                    <option key={bin.start} value={index}>
                      {formatInstant(bin.start, display)}.
                      {String(new Date(bin.start).getUTCMilliseconds()).padStart(3, "0")}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Through
                <select
                  value={selection.last}
                  onChange={(event) => {
                    const last = Number(event.target.value);
                    setBrush({ events, first: Math.min(selection.first, last), last });
                  }}
                >
                  {activity.bins.map((bin, index) => (
                    <option key={bin.end} value={index}>
                      {formatInstant(bin.end, display)}.
                      {String(new Date(bin.end).getUTCMilliseconds()).padStart(3, "0")}
                    </option>
                  ))}
                </select>
              </label>
              <span aria-live="polite">
                {selectionCount.toLocaleString("en-US")} {selectionCount === 1 ? "event" : "events"}
              </span>
              <button
                className="primary-button"
                type="button"
                disabled={!selectionCount}
                onClick={() => {
                  onRange(activity.bins[selection.first].start, activity.bins[selection.last].end);
                  setBrush(null);
                }}
              >
                {compact ? "Zoom to range" : "Zoom in Timeline"}
              </button>
              {compact && (
                <button className="text-button" type="button" onClick={() => setBrush(null)}>
                  Clear range
                </button>
              )}
            </div>
          )}
          {axisCampaigns !== campaigns && (
            <p className="spine-note">Campaigns are listed below the chart due to their volume.</p>
          )}
          {!compact ? (
            <>
              {dense ? (
                <p className="spine-note">
                  {standalone.length.toLocaleString("en-US")} standalone windows are summarised per interval; every
                  window is listed in the register below.
                </p>
              ) : packed.overflow ? (
                <p className="spine-note">
                  {packed.overflow.toLocaleString("en-US")} window{packed.overflow === 1 ? " does" : "s do"} not fit in{" "}
                  {MAX_LANES} lanes and {packed.overflow === 1 ? "is" : "are"} listed only in the register below.
                </p>
              ) : null}
              <details className="activity-detail">
                <summary>Interval counts</summary>
                <table>
                  <caption>Event counts by interval ({zone})</caption>
                  <thead>
                    <tr>
                      <th scope="col">Interval start</th>
                      <th scope="col">All events</th>
                      <th scope="col">Need attention</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activity.bins.map((bin) => (
                      <tr key={bin.start}>
                        <th scope="row">{formatInstant(bin.start, display)}</th>
                        <td>{bin.total.toLocaleString("en-US")}</td>
                        <td>{bin.attention.toLocaleString("en-US")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </details>
            </>
          ) : null}
          {activity.timed < events.length && !compact ? (
            <p className="spine-note">
              {(events.length - activity.timed).toLocaleString("en-US")}{" "}
              {events.length - activity.timed === 1 ? "event" : "events"} excluded due to missing or unreliable
              timestamps.
            </p>
          ) : null}
        </>
      ) : (
        <p className="spine-empty">
          {events.length
            ? "No reliable timestamps are available for this chart."
            : "This log contains no events to place on the time axis."}
        </p>
      )}
    </section>
  );
});
