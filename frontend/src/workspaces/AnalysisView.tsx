import { startTransition, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import "../analysis.css";
import { firstReveal, motionOn } from "../app/motion";
import { CountUp } from "../components/CountUp";
import type { Analysis, Campaign, Incident } from "../types";
import { formatInstant, formatDate, formatRange, statusLabel } from "../app/format";
import { analysisIndex } from "../app/indexes";
import { coveringIncidents } from "../app/overlap";
import type { TimestampDisplay } from "../app/model";
import { timeIndex, type TimeIndex } from "../app/timeIndex";
import { needsAttention } from "../filter";
import { Icon } from "../components/icons";
import { TimeSpine } from "../components/TimeSpine";
import { EmptyState, SectionHeading, WorkspaceHeader } from "../components/states";

const PAGE_SIZE = 60;
const SEVERITY_RANK: Record<string, number> = { critical: 3, error: 2, warning: 1, info: 0 };

type SeverityLens = "all" | "high" | "medium" | "info";
type RegisterSort = "severity" | "time" | "evidence";

const LENS_LABELS: Record<SeverityLens, string> = { all: "All", high: "High", medium: "Medium", info: "Info" };

export function severityBand(severity: string): Exclude<SeverityLens, "all"> {
  return severity === "critical" || severity === "error" ? "high" : severity === "warning" ? "medium" : "info";
}

/** Short range for the register; the full range stays available on hover. */
function compactRange(start: string | null, end: string | null, display: TimestampDisplay) {
  if (!start) return "Unknown time";
  if (end && formatDate(start, display) !== formatDate(end, display)) return formatRange(start, end, display);
  const from = formatInstant(Date.parse(start), display, false);
  const to = end ? formatInstant(Date.parse(end), display, false) : from;
  return (from === to ? from : `${from} – ${to}`) + (display === "utc" ? " UTC" : "");
}

function matchesLens(lens: SeverityLens, severity: string) {
  return lens === "all" || severityBand(severity) === lens;
}

/** Above this, a campaign row shows its whole span instead of every window. */
const MAX_TRACK_WINDOWS = 60;

export type LedgerTarget = "events" | "attention" | "incidents" | "campaigns";

function Ledger({
  data,
  attention,
  statusDetail,
  onExplore,
}: {
  data: Analysis;
  attention: number;
  statusDetail: string;
  onExplore: (target: LedgerTarget) => void;
}) {
  // The figures count up once, when this analysis first appears.
  const [reveal] = useState(() => firstReveal(data));
  const inCampaigns = useMemo(() => data.incidents.filter((incident) => incident.campaign_id).length, [data]);
  const status = data.parse?.status ?? "complete";
  const count = (value: number, one: string, many: string) => (
    <>
      <strong>
        <CountUp value={value} animate={reveal} />
      </strong>{" "}
      {value === 1 ? one : many}
    </>
  );
  const campaigns = (data.campaigns ?? []).length;
  return (
    <section className="ledger" aria-label="Analysis summary">
      <p className="finding">
        <span>
          <span>
            <button
              type="button"
              className="ledger-cell"
              data-metric="events"
              title={
                data.parse
                  ? `Open every event in Timeline. ${data.parse.records_seen.toLocaleString("en-US")} records were seen.`
                  : "Open every event in Timeline"
              }
              onClick={() => onExplore("events")}
            >
              {count(data.events.length, "event parsed", "events parsed")}
            </button>
            ,
          </span>{" "}
          <span>
            <button
              type="button"
              className="ledger-cell"
              data-metric="attention"
              title="Open the warnings, errors and audit failures in Timeline"
              disabled={!attention}
              onClick={() => onExplore("attention")}
            >
              {count(attention, "needs attention", "need attention")}
            </button>
            .
          </span>
        </span>{" "}
        <span>
          <span>
            <button
              type="button"
              className="ledger-cell"
              data-metric="incidents"
              title="Go to the incident register"
              disabled={!data.incidents.length}
              onClick={() => onExplore("incidents")}
            >
              {count(data.incidents.length, "incident window", "incident windows")}
            </button>
            {campaigns ? "," : "."}
          </span>
          {campaigns ? (
            <>
              {" "}
              <span>
                <button
                  type="button"
                  className="ledger-cell"
                  data-metric="campaigns"
                  title="Go to the campaigns: recurring rule activity"
                  onClick={() => onExplore("campaigns")}
                >
                  {count(campaigns, "campaign", "campaigns")}
                </button>
                .
              </span>
            </>
          ) : null}
        </span>
      </p>
      <p className={`ledger-status status-${status}`}>
        <span>Analysis status</span>
        <strong>
          <i className="status-dot" aria-hidden="true" />
          {statusLabel(data)}
        </strong>
        <span>{statusDetail}</span>
        {campaigns ? (
          <span>
            {(data.incidents.length - inCampaigns).toLocaleString("en-US")} standalone,{" "}
            {inCampaigns.toLocaleString("en-US")} in campaigns
          </span>
        ) : null}
      </p>
    </section>
  );
}

/** Where a window sits on the same time axis as the chart above, so the list and the chart read as one. */
function RowTrack({ spans, extent }: { spans: [string | null, string | null][]; extent: TimeIndex }) {
  const length = extent.end - extent.start;
  return (
    <span className="register-track" aria-hidden="true">
      {spans.map(([start, end], index) => {
        const from = start ? Date.parse(start) : NaN;
        if (!Number.isFinite(from) || !extent.timed) return null;
        const until = end ? Date.parse(end) : from;
        const share = (time: number) => (length > 0 ? Math.min(1, Math.max(0, (time - extent.start) / length)) : 0.5);
        const left = share(from);
        return (
          <i
            key={index}
            style={{
              left: `min(${left * 100}%, calc(100% - 5px))`,
              width: `max(5px, ${Math.max(0, share(Number.isFinite(until) ? until : from) - left) * 100}%)`,
            }}
          />
        );
      })}
    </span>
  );
}

function CampaignRow({
  campaign,
  extent,
  members,
  timestampDisplay,
  active,
  onOpen,
  onWindow,
  onHover,
}: {
  campaign: Campaign;
  extent: TimeIndex;
  members: Incident[];
  timestampDisplay: TimestampDisplay;
  active: boolean;
  onOpen: () => void;
  onWindow: (incident: Incident) => void;
  onHover: (incident: Incident | Campaign | null) => void;
}) {
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  const [offset, setOffset] = useState(0);
  const pageSize = 10;
  return (
    <div role="listitem" className="campaign-entry">
      <button
        type="button"
        className={`register-row campaign-row band-${severityBand(campaign.severity)} ${active ? "active" : ""}`}
        onClick={onOpen}
        onPointerEnter={() => onHover(campaign)}
        onPointerLeave={() => onHover(null)}
        onFocus={() => onHover(campaign)}
        onBlur={() => onHover(null)}
      >
        <span className="register-severity">
          <i aria-hidden="true" title={`${LENS_LABELS[severityBand(campaign.severity)]} severity`} />
          <span>{LENS_LABELS[severityBand(campaign.severity)]}</span>
        </span>
        <span className="register-title">
          <strong title={campaign.title}>{campaign.title}</strong>
        </span>
        <RowTrack
          extent={extent}
          spans={
            members.length > MAX_TRACK_WINDOWS
              ? [[campaign.start, campaign.end]]
              : members.map((member) => [member.start, member.end])
          }
        />
        <span className="register-range" title={formatRange(campaign.start, campaign.end, timestampDisplay)}>
          {compactRange(campaign.start, campaign.end, timestampDisplay)}
        </span>
        <span className="register-count">
          <b>{campaign.event_count.toLocaleString("en-US")} events</b>
        </span>
        <span className="register-go" aria-hidden="true">
          <Icon name="arrow-right" />
        </span>
      </button>
      <button
        type="button"
        className="campaign-expand"
        aria-expanded={expanded}
        aria-controls={id}
        onClick={() => setExpanded(!expanded)}
      >
        {members.length.toLocaleString("en-US")} windows
        <Icon name="arrow-right" />
      </button>
      <div className="campaign-children" id={id} hidden={!expanded}>
        {expanded &&
          members.slice(offset, offset + pageSize).map((member, index) => (
            <button
              type="button"
              key={member.id}
              onClick={() => onWindow(member)}
              onFocus={() => onHover(member)}
              onBlur={() => onHover(null)}
              onPointerEnter={() => onHover(member)}
              onPointerLeave={() => onHover(null)}
            >
              <span>Window {offset + index + 1}</span>
              <b>{member.title}</b>
              <span>{compactRange(member.start, member.end, timestampDisplay)}</span>
              <span>
                {member.original_count.toLocaleString("en-US")} {member.original_count === 1 ? "event" : "events"}
              </span>
            </button>
          ))}
        {expanded && members.length > pageSize && (
          <nav aria-label="Campaign windows">
            <button
              type="button"
              className="text-button"
              disabled={!offset}
              onClick={() => setOffset(offset - pageSize)}
            >
              Previous
            </button>
            <span aria-live="polite">
              {offset + 1}–{Math.min(offset + pageSize, members.length)} of {members.length}
            </span>
            <button
              type="button"
              className="text-button"
              disabled={offset + pageSize >= members.length}
              onClick={() => setOffset(offset + pageSize)}
            >
              Next
            </button>
          </nav>
        )}
      </div>
    </div>
  );
}

export function AnalysisView({
  data,
  timestampDisplay,
  activeIncidentId,
  onOpen,
  onOpenCampaign,
  onRange,
  onExplore,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  timestampDisplay: TimestampDisplay;
  activeIncidentId: string;
  onOpen: (incident: Incident) => void;
  onOpenCampaign: (campaign: Campaign) => void;
  onRange: (start: number, end: number) => void;
  onExplore: (target: "events" | "attention") => void;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  const [visible, setVisible] = useState(PAGE_SIZE);
  const [lens, setLens] = useState<SeverityLens>("all");
  const [sort, setSort] = useState<RegisterSort>("severity");
  const [hovered, setHovered] = useState<Incident | Campaign | null>(null);
  const [campaignLimit, setCampaignLimit] = useState(PAGE_SIZE);
  // A new log starts with a clean view: no lens, sort, paging or hover left over from the previous one.
  const [viewFor, setViewFor] = useState(data);
  if (viewFor !== data) {
    setViewFor(data);
    setVisible(PAGE_SIZE);
    setLens("all");
    setSort("severity");
    setHovered(null);
    setCampaignLimit(PAGE_SIZE);
  }
  const registerRef = useRef<HTMLDivElement>(null);
  const focusRowAt = useRef<number | null>(null);
  useEffect(() => {
    if (focusRowAt.current === null) return;
    registerRef.current?.querySelectorAll<HTMLElement>(".register-row")[focusRowAt.current]?.focus();
    focusRowAt.current = null;
  }, [visible]);
  // Fluid lens and sort: rows that stay glide to their new place, rows that arrive fade in (FLIP).
  const rowTops = useRef<Map<string, number> | null>(null);
  const captureRows = () => {
    rowTops.current = null;
    if (!motionOn() || !registerRef.current) return;
    const tops = new Map<string, number>();
    registerRef.current
      .querySelectorAll<HTMLElement>(".register-row[data-id]")
      .forEach((row) => tops.set(row.dataset.id ?? "", row.getBoundingClientRect().top));
    rowTops.current = tops;
  };
  useLayoutEffect(() => {
    const before = rowTops.current;
    rowTops.current = null;
    const list = registerRef.current;
    if (!before || !list) return;
    let arriving = 0;
    const limit = window.innerHeight + 200;
    list.querySelectorAll<HTMLElement>(".register-row[data-id]").forEach((row) => {
      const top = row.getBoundingClientRect().top;
      if (top > limit) return;
      const old = before.get(row.dataset.id ?? "");
      if (old === undefined)
        row.animate(
          [
            { opacity: 0, transform: "translateY(6px)" },
            { opacity: 1, transform: "none" },
          ],
          {
            duration: 260,
            delay: Math.min(arriving++, 12) * 18,
            easing: "cubic-bezier(.2,.7,.2,1)",
            fill: "backwards",
          },
        );
      else if (Math.abs(old - top) > 1)
        row.animate([{ transform: `translateY(${old - top}px)` }, { transform: "none" }], {
          duration: 320,
          easing: "cubic-bezier(.2,.7,.2,1)",
        });
    });
  }, [sort, lens]);
  const incidents = useMemo(() => data?.incidents ?? [], [data]);
  const { attentionCount, hosts, accounts, priority } = useMemo(() => {
    let attentionCount = 0;
    const hosts = new Set<string>();
    const accounts = new Set<string>();
    let priority: Incident | undefined;
    for (const event of data?.events ?? []) {
      if (needsAttention(event)) attentionCount++;
      if (event.computer) hosts.add(event.computer);
      if (event.fields) {
        for (const key of ["TargetUserName", "SubjectUserName"]) {
          const value = event.fields["EventData." + key] ?? event.fields[key];
          if (value && value !== "-") accounts.add(value);
        }
      }
    }
    for (const incident of incidents) {
      if (!priority || SEVERITY_RANK[incident.severity] > SEVERITY_RANK[priority.severity]) priority = incident;
    }
    return { attentionCount, hosts: [...hosts], accounts: [...accounts], priority };
  }, [data, incidents]);
  const lensCounts = useMemo(() => {
    const counts: Record<SeverityLens, number> = { all: incidents.length, high: 0, medium: 0, info: 0 };
    for (const incident of incidents) counts[severityBand(incident.severity)]++;
    return counts;
  }, [incidents]);
  const covering = useMemo(() => coveringIncidents(incidents), [incidents]);
  // Incidents inside a campaign are summarized by the campaign row; the rest form the register.
  const standalone = useMemo(() => {
    const list = incidents
      .map((incident, order) => ({ incident, order }))
      .filter(({ incident }) => !incident.campaign_id && matchesLens(lens, incident.severity));
    const time = (incident: Incident) => (incident.start ? Date.parse(incident.start) : Number.POSITIVE_INFINITY);
    list.sort((a, b) =>
      sort === "time"
        ? time(a.incident) - time(b.incident) || a.order - b.order
        : sort === "evidence"
          ? b.incident.original_count - a.incident.original_count || a.order - b.order
          : (SEVERITY_RANK[b.incident.severity] ?? 0) - (SEVERITY_RANK[a.incident.severity] ?? 0) || a.order - b.order,
    );
    return list.map(({ incident }) => incident);
  }, [incidents, lens, sort]);
  const membersByCampaign = useMemo(() => {
    if (!data) return new Map<string, Incident[]>();
    const byId = analysisIndex(data).incidentById;
    return new Map(
      (data.campaigns ?? []).map((campaign) => [
        campaign.id,
        campaign.incident_ids.flatMap((id) => {
          const incident = byId.get(id);
          return incident ? [incident] : [];
        }),
      ]),
    );
  }, [data]);
  const visibleCampaigns = useMemo(
    () =>
      (data?.campaigns ?? []).filter((campaign) =>
        (membersByCampaign.get(campaign.id) ?? []).some((incident) => matchesLens(lens, incident.severity)),
      ),
    [data, membersByCampaign, lens],
  );
  const lensedMembers = useMemo(
    () => incidents.filter((incident) => incident.campaign_id && matchesLens(lens, incident.severity)).length,
    [incidents, lens],
  );
  // A stable lens function keeps the (memoised) time axis from re-rendering on sort and paging.
  const lensFn = useMemo(
    () => (lens === "all" ? undefined : (incident: Incident) => matchesLens(lens, incident.severity)),
    [lens],
  );

  if (!data)
    return (
      <>
        <WorkspaceHeader title="Analysis" description="A compact overview of the current event-log reconstruction." />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  const statusDetail = data.parse
    ? `${data.parse.missing_records ? `${data.parse.missing_records.toLocaleString("en-US")} missing · ` : ""}${data.parse.skipped_records} skipped · ${data.parse.issue_count} parser issue${data.parse.issue_count === 1 ? "" : "s"}`
    : "Deterministic demo fixture";
  const campaigns = data.campaigns ?? [];
  const extent = timeIndex(data.events);
  const shown = standalone.slice(0, visible);

  return (
    <>
      <WorkspaceHeader
        title="Analysis"
        description="Completeness first, then where in time the incident windows sit."
      />
      <div className="analysis-hero">
        <Ledger
          data={data}
          attention={attentionCount}
          statusDetail={statusDetail}
          onExplore={(target) => {
            if (target === "events" || target === "attention") onExplore(target);
            else
              document
                .getElementById(target === "campaigns" ? "campaigns-heading" : "incidents-heading")
                ?.scrollIntoView({ behavior: motionOn() ? "smooth" : "auto", block: "start" });
          }}
        />
        <div className="analysis-brief">
          {priority && (
            <button
              type="button"
              className={`brief-priority band-${severityBand(priority.severity)}`}
              onClick={() => onOpen(priority)}
            >
              <strong>
                {lensCounts[severityBand(priority.severity)]}{" "}
                {LENS_LABELS[severityBand(priority.severity)].toLowerCase()} severity
              </strong>
              <span>{priority.title}</span>
              <Icon name="arrow-right" />
            </button>
          )}
          {hosts.length || accounts.length ? (
            <details className="analysis-entities">
              <summary>
                {hosts.length.toLocaleString("en-US")} {hosts.length === 1 ? "host" : "hosts"} ·{" "}
                {accounts.length.toLocaleString("en-US")} account {accounts.length === 1 ? "name" : "names"}
              </summary>
              {hosts.length > 0 && (
                <p>
                  <b>Hosts</b> {hosts.slice(0, 20).join(" · ")}
                  {hosts.length > 20 && " … (first 20)"}
                </p>
              )}
              {accounts.length > 0 && (
                <p>
                  <b>Subject and target names</b> {accounts.slice(0, 20).join(" · ")}
                  {accounts.length > 20 && " … (first 20)"}
                </p>
              )}
            </details>
          ) : null}
        </div>
      </div>
      <TimeSpine
        events={data.events}
        display={timestampDisplay}
        incidents={incidents}
        campaigns={campaigns}
        activeIncidentId={activeIncidentId}
        externalHover={hovered}
        lens={lensFn}
        onSelectIncident={onOpen}
        onSelectCampaign={onOpenCampaign}
        onRange={onRange}
      />
      {incidents.length ? (
        <div className="lens-bar">
          <div className="lens-track" role="group" aria-label="Severity lens">
            {(Object.keys(LENS_LABELS) as SeverityLens[]).map((value) => (
              <button
                type="button"
                key={value}
                className={`lens-chip band-${value} ${lens === value ? "active" : ""}`}
                aria-pressed={lens === value}
                disabled={value !== "all" && !lensCounts[value]}
                onClick={() => {
                  captureRows();
                  startTransition(() => {
                    setLens(value);
                    setVisible(PAGE_SIZE);
                    setCampaignLimit(PAGE_SIZE);
                  });
                }}
              >
                {value !== "all" ? <i aria-hidden="true" /> : null}
                {LENS_LABELS[value]}
                <b>{lensCounts[value].toLocaleString("en-US")}</b>
              </button>
            ))}
          </div>
          {lens !== "all" ? (
            <span className="lens-sum">
              {(standalone.length + lensedMembers).toLocaleString("en-US")} of{" "}
              {incidents.length.toLocaleString("en-US")} windows
            </span>
          ) : null}
        </div>
      ) : null}
      {campaigns.length ? (
        <section className="analysis-section" aria-labelledby="campaigns-heading">
          <SectionHeading
            title="Campaigns"
            id="campaigns-heading"
            aside={
              lens !== "all" ? (
                <span className="section-count">
                  {visibleCampaigns.length.toLocaleString("en-US")} of {campaigns.length.toLocaleString("en-US")}
                </span>
              ) : undefined
            }
          />
          {visibleCampaigns.length ? (
            <div className="register" role="list">
              {visibleCampaigns.slice(0, campaignLimit).map((campaign) => {
                const members = membersByCampaign.get(campaign.id) ?? [];
                return (
                  <CampaignRow
                    key={campaign.id}
                    campaign={campaign}
                    extent={extent}
                    members={members}
                    timestampDisplay={timestampDisplay}
                    active={members.some((member) => member.id === activeIncidentId)}
                    onHover={setHovered}
                    onWindow={onOpen}
                    onOpen={() => onOpenCampaign(campaign)}
                  />
                );
              })}
              {visibleCampaigns.length > campaignLimit && (
                <button
                  className="secondary-button show-more"
                  type="button"
                  onClick={() => setCampaignLimit((current) => current + PAGE_SIZE)}
                >
                  Show more campaigns ({visibleCampaigns.length - campaignLimit} remaining)
                </button>
              )}
            </div>
          ) : (
            <p className="quiet-line">No campaign contains a {LENS_LABELS[lens].toLowerCase()}-severity window.</p>
          )}
        </section>
      ) : null}
      <section className="analysis-section" aria-labelledby="incidents-heading">
        <SectionHeading
          title="Incident windows"
          id="incidents-heading"
          aside={
            <span className="section-count">
              {standalone.length.toLocaleString("en-US")}
              {lensedMembers
                ? ` · ${lensedMembers.toLocaleString("en-US")} more in the ${visibleCampaigns.length === 1 ? "campaign" : "campaigns"} above`
                : ""}
            </span>
          }
        />
        {standalone.length ? (
          <>
            <div className="register-head" role="group" aria-label="Sort incident windows">
              {(
                [
                  ["severity", "Severity"],
                  [null, "Incident"],
                  [null, "On the axis"],
                  ["time", "Window"],
                  ["evidence", "Evidence"],
                ] as [RegisterSort | null, string][]
              ).map(([value, label]) =>
                value ? (
                  <button
                    type="button"
                    key={label}
                    className={sort === value ? "active" : ""}
                    aria-pressed={sort === value}
                    title={`Sort by ${label.toLowerCase()}`}
                    onClick={() => {
                      captureRows();
                      startTransition(() => setSort(value));
                    }}
                  >
                    {label}
                    <i aria-hidden="true">{sort === value ? "↓" : ""}</i>
                  </button>
                ) : (
                  <span key={label}>{label}</span>
                ),
              )}
            </div>
            <div className="register" role="list" aria-label="Incident windows" ref={registerRef}>
              {shown.map((incident) => (
                <div role="listitem" key={incident.id}>
                  <button
                    type="button"
                    data-id={incident.id}
                    className={`register-row band-${severityBand(incident.severity)} ${
                      activeIncidentId === incident.id ? "active" : ""
                    }`}
                    onClick={() => onOpen(incident)}
                    onPointerEnter={() => setHovered(incident)}
                    onPointerLeave={() => setHovered(null)}
                    onFocus={() => setHovered(incident)}
                    onBlur={() => setHovered(null)}
                  >
                    <span className="register-severity">
                      <i aria-hidden="true" title={`${LENS_LABELS[severityBand(incident.severity)]} severity`} />
                      <span>{LENS_LABELS[severityBand(incident.severity)]}</span>
                    </span>
                    <span className="register-title">
                      <strong title={incident.title}>{incident.title}</strong>
                      {covering.has(incident.id) && (
                        <small className="register-overlap">
                          Also evidence in “{covering.get(incident.id)?.title}”
                        </small>
                      )}
                    </span>
                    <RowTrack extent={extent} spans={[[incident.start, incident.end]]} />
                    <span
                      className="register-range"
                      title={formatRange(incident.start, incident.end, timestampDisplay)}
                    >
                      {compactRange(incident.start, incident.end, timestampDisplay)}
                    </span>
                    <span className="register-count">
                      <b>{incident.original_count.toLocaleString("en-US")}</b>
                      <small>
                        {incident.compressed_count !== incident.original_count
                          ? `${incident.compressed_count.toLocaleString("en-US")} distinct`
                          : incident.original_count === 1
                            ? "event"
                            : "events"}
                      </small>
                    </span>
                    <span className="register-go" aria-hidden="true">
                      <Icon name="arrow-right" />
                    </span>
                  </button>
                </div>
              ))}
            </div>
            {standalone.length > shown.length ? (
              <button
                type="button"
                className="secondary-button show-more"
                onClick={() => {
                  // Keep the keyboard where the reader was: on the first newly shown row.
                  focusRowAt.current = shown.length;
                  setVisible((count) => count + PAGE_SIZE);
                }}
              >
                Show {Math.min(PAGE_SIZE, standalone.length - shown.length)} more of{" "}
                {(standalone.length - shown.length).toLocaleString("en-US")} remaining
              </button>
            ) : null}
          </>
        ) : (
          <div className="quiet-empty">
            <h3>
              {lens !== "all"
                ? `No standalone ${LENS_LABELS[lens].toLowerCase()}-severity windows`
                : campaigns.length
                  ? "No other incident windows"
                  : "No incident windows found"}
            </h3>
            <p>
              {lens !== "all"
                ? "Switch the lens back to All to see every window."
                : campaigns.length
                  ? "Every window belongs to a campaign above."
                  : !data.events.length
                    ? "The log contained no readable events, so no rule could match."
                    : attentionCount
                      ? `No rule grouped the ${attentionCount.toLocaleString("en-US")} warning or error event${attentionCount === 1 ? "" : "s"} into a window. Review them in Timeline.`
                      : `All ${data.events.length.toLocaleString("en-US")} events are informational; no rule raised a window.`}
            </p>
          </div>
        )}
      </section>
      {!data.parse ? (
        <p className="analysis-note">
          <Icon name="info" />
          <span>
            Select a window on the time axis or in the register to open its evidence in Timeline. Hunting searches every
            normalized event.
          </span>
        </p>
      ) : null}
    </>
  );
}
