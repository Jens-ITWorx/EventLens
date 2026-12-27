import { Commands } from "../components/Commands";
import { Icon } from "../components/icons";
import {
  type ChangeEvent,
  type DragEvent,
  useDeferredValue,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { saveFile, useReports } from "../reports";
import {
  INVESTIGATION_EXTENSION,
  InvestigationError,
  isInvestigationFile,
  readInvestigation,
  saveInvestigation,
  type InvestigationState,
} from "../investigation";
import { exportStem } from "./format";
import { API, processingLabel } from "./processing";
import { InvestigationDialog } from "../components/InvestigationDialog";
import { NotesField } from "../components/NotesField";
import { analysisIndex } from "./indexes";
import { createNarrowingFilter, filterEvents, needsAttention, uniqueProviders, type EventFilters } from "../filter";
import type { Analysis, Campaign, EventItem, Incident } from "../types";
import {
  DEFAULT_SETTINGS,
  EMPTY_FILTERS,
  EMPTY_HUNTING,
  ROW_HEIGHTS,
  WORKSPACES,
  SETTINGS_KEY,
  readSettings,
  prefersReducedMotion,
  type FilterState,
  type HuntingState,
  type InspectorTab,
  type UiSettings,
  type Workspace,
  workspaceFromHash,
} from "./model";
import { SERVICE_UNAVAILABLE, SIGN_IN_EXPIRED, analysisErrorMessage, signInExpired } from "./serviceErrors";
import { uploadProblem } from "./upload";
import { isAnalysis } from "./validation";
import { readJsonResponse, retainAnalysisBytes } from "../transfer";
import { withViewTransition } from "./motion";
import { followTheme } from "./theme";
import { AppTopbar, GlobalActions, InvestigationContext, ShortcutsOverlay, Statusbar } from "../components/shell";
import { AttemptContext, ErrorBanner, ParserIssueNotice, PartialAnalysisWarning } from "../components/states";
import { AnalysisView } from "../workspaces/AnalysisView";
import { HuntingView } from "../workspaces/HuntingView";
import { ReportsView } from "../workspaces/ReportsView";
import { SettingsView } from "../workspaces/SettingsView";
import { TimelineView } from "../workspaces/TimelineView";

const APP_VERSION = import.meta.env.VITE_EVENTLENS_VERSION ?? "development";

/** The reader's own work, to notice whether it changed since it was saved or since a load started. */
const workKey = (notes: string, bookmarks: Iterable<string>) => JSON.stringify([notes, [...bookmarks].sort()]);
const NO_WORK = workKey("", []);

export function App() {
  const [settings, setSettings] = useState<UiSettings>(readSettings);
  const [activeWorkspace, setActiveWorkspace] = useState<Workspace>(
    () => workspaceFromHash() ?? readSettings().defaultWorkspace,
  );
  const [data, setData] = useState<Analysis | null>(null);
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
  }, [activeWorkspace]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [activeIncidentId, setActiveIncidentId] = useState("");

  const [filters, setFilters] = useState<FilterState>(() => EMPTY_FILTERS(readSettings().defaultNoise === "attention"));
  const [hunting, setHunting] = useState<HuntingState>(EMPTY_HUNTING);
  const [redactExports, setRedactExports] = useState(() => readSettings().defaultRedaction);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("details");
  const [settingsNotice, setSettingsNotice] = useState("");
  const [settingsPersistenceFailed, setSettingsPersistenceFailed] = useState(false);
  const [settingsStorageConfirmed, setSettingsStorageConfirmed] = useState(false);
  const [bookmarks, setBookmarks] = useState<Set<string>>(() => new Set());
  const [pending, setPending] = useState<File[] | "demo" | "clear" | null>(null);
  /** A finished analysis that waits for a decision, because notes or bookmarks were made while it loaded. */
  const [arrived, setArrived] = useState<{ analysis: Analysis; state?: InvestigationState } | null>(null);
  const [notesOpen, setNotesOpen] = useState(false);
  const [savedWork, setSavedWork] = useState(NO_WORK);
  const [reviewing, setReviewing] = useState(false);
  const [restoredNotes, setRestoredNotes] = useState("");
  const [saveNotice, setSaveNotice] = useState("");
  const [campaignId, setCampaignId] = useState("");
  const [detachedEvent, setDetachedEvent] = useState<string | null>(null);
  const [focusedId, setFocusedId] = useState("");
  const activeCampaign = useMemo(() => data?.campaigns?.find((c) => c.id === campaignId) ?? null, [data, campaignId]);
  const focusIncident = !!focusedId || !!activeCampaign;
  function setFocusIncident(value: boolean) {
    setCampaignId("");
    setFocusedId(value ? activeIncidentId : "");
  }
  useLayoutEffect(() => followTheme(settings.theme), [settings.theme]);
  useEffect(() => {
    if (!settings.followSystem) return;
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const change = () => setSettings((current) => ({ ...current, motion: !media.matches }));
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, [settings.followSystem]);
  const [commandsOpen, setCommandsOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  // After a jump into Timeline, keyboard focus follows to the selected evidence instead of falling to <body>.
  const focusAfterNavigation = useRef(false);
  useEffect(() => {
    if (!focusAfterNavigation.current || activeWorkspace !== "timeline") return;
    focusAfterNavigation.current = false;
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => {
        const target =
          document.querySelector<HTMLElement>(".event-row.active") ??
          // Not the search box: focus there would swallow the single-key shortcuts.
          document.querySelector<HTMLElement>(".workspace-header h1");
        target?.focus({ preventScroll: true });
        if (window.matchMedia("(max-width:980px)").matches) target?.scrollIntoView({ block: "center" });
      });
    });
    return () => cancelAnimationFrame(frame);
  }, [activeWorkspace]);
  const requestRef = useRef<AbortController | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
      setSettingsPersistenceFailed(false);
      setSettingsStorageConfirmed(true);
      setSettingsNotice((notice) => {
        if (notice === "Saving preferences…") return "Preferences saved";
        if (notice === "Resetting preferences…") return "Preferences reset to defaults";
        return notice;
      });
    } catch {
      setSettingsPersistenceFailed(true);
      setSettingsStorageConfirmed(false);
      setSettingsNotice("Preferences changed for this session only");
    }
  }, [settings]);
  useEffect(() => {
    if (!settingsNotice) return;
    const timeout = window.setTimeout(() => setSettingsNotice(""), 2_500);
    return () => window.clearTimeout(timeout);
  }, [settingsNotice]);

  useEffect(() => {
    const onHashChange = () => setActiveWorkspace(workspaceFromHash() ?? settings.defaultWorkspace);
    window.addEventListener("hashchange", onHashChange);
    if (!workspaceFromHash()) window.history.replaceState(null, "", `#${activeWorkspace}`);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, [activeWorkspace, settings.defaultWorkspace]);

  /**
   * Switching workspaces cross-fades through a view transition (when Motion is on). A source element given a
   * transition name, such as the clicked window on the time axis, morphs into its counterpart on the next view.
   */
  const navigate = (workspace: Workspace, source?: Element | null) => {
    if (workspace === activeWorkspace && window.location.hash === `#${workspace}`) return;
    const named = source instanceof HTMLElement ? source : null;
    if (named && settings.motion) named.style.viewTransitionName = "evidence-window";
    withViewTransition(
      () => {
        window.location.hash = workspace;
        setActiveWorkspace(workspace);
      },
      settings.motion,
      () => {
        if (named) named.style.viewTransitionName = "";
      },
    );
  };

  const index = useMemo(() => (data ? analysisIndex(data) : null), [data]);
  // Filtering 100,000 events runs at a lower priority than typing, so inputs stay responsive.
  const deferredFilters = useDeferredValue(filters);
  const deferredHunting = useDeferredValue(hunting);
  const activeIncident = useMemo(() => index?.incidentById.get(activeIncidentId) ?? null, [index, activeIncidentId]);
  const selected = useMemo(
    () => (selectedEventId ? index?.eventById.get(selectedEventId) : null) ?? null,
    [index, selectedEventId],
  );
  const anchorCandidate = selected?.timestamp ?? activeIncident?.start ?? null;
  const evidenceIds = useMemo(() => {
    if (!index) return null;
    if (activeCampaign) {
      const ids = new Set<string>();
      for (const id of activeCampaign.incident_ids)
        index.incidentById.get(id)?.evidence_event_ids.forEach((eventId) => ids.add(eventId));
      return ids;
    }
    return focusedId ? new Set(index.incidentById.get(focusedId)?.evidence_event_ids ?? []) : null;
  }, [index, activeCampaign, focusedId]);
  const timelineMarks = deferredFilters.bookmarkedOnly ? bookmarks : undefined;
  const huntingMarks = deferredHunting.bookmarkedOnly ? bookmarks : undefined;
  const providers = useMemo(() => uniqueProviders(data?.events ?? []), [data]);
  // Typing a longer search only re-searches the previous results (see createNarrowingFilter).
  const [timelineFilter] = useState(createNarrowingFilter);
  const [huntingFilter] = useState(createNarrowingFilter);
  const visibleEvents = useMemo(() => {
    const eventFilters: EventFilters = {
      search: deferredFilters.search,
      bookmarks: timelineMarks,
      outcome: deferredFilters.outcome,
      range: deferredFilters.range,
      category: deferredFilters.category,
      level: deferredFilters.level,
      provider: deferredFilters.provider,
      noiseMode: deferredFilters.attentionOnly ? "attention" : "all",
      evidenceIds,
      windowMinutes: deferredFilters.windowMinutes,
      anchorTimestamp: deferredFilters.windowAnchor,
    };
    return timelineFilter(data?.events ?? [], eventFilters);
  }, [data, deferredFilters, timelineMarks, evidenceIds, timelineFilter]);
  // When Timeline shows nothing, say whether the noise filter is what hides the events (and how many).
  const hiddenByNoise = useMemo(() => {
    if (visibleEvents.length || !deferredFilters.attentionOnly || evidenceIds) return 0;
    return filterEvents(data?.events ?? [], {
      search: deferredFilters.search,
      bookmarks: timelineMarks,
      outcome: deferredFilters.outcome,
      range: deferredFilters.range,
      category: deferredFilters.category,
      level: deferredFilters.level,
      provider: deferredFilters.provider,
      noiseMode: "all",
      windowMinutes: deferredFilters.windowMinutes,
      anchorTimestamp: deferredFilters.windowAnchor,
    }).length;
  }, [data, visibleEvents, deferredFilters, timelineMarks, evidenceIds]);
  const incidentEventIds = useMemo(() => index?.incidentEventIds ?? new Set<string>(), [index]);
  const huntingResults = useMemo(() => {
    const filtered = huntingFilter(data?.events ?? [], {
      search: deferredHunting.search,
      bookmarks: huntingMarks,
      outcome: deferredHunting.outcome,
      range: deferredHunting.range,
      category: deferredHunting.category,
      level: deferredHunting.level,
      provider: deferredHunting.additionalProviders.length ? "" : deferredHunting.provider,
      noiseMode: "all",
      windowMinutes: deferredHunting.windowMinutes,
      anchorTimestamp: deferredHunting.windowAnchor,
    });
    const ids = new Set(deferredHunting.eventId.split(/[ ,;]+/).filter(Boolean));
    const selectedProviders = new Set(deferredHunting.additionalProviders);
    if (deferredHunting.provider) selectedProviders.add(deferredHunting.provider);
    const field = deferredHunting.fieldName.trim().toLowerCase();
    const value = deferredHunting.fieldValue.trim().toLowerCase();
    if (
      !ids.size &&
      !field &&
      !value &&
      !deferredHunting.additionalProviders.length &&
      !deferredHunting.computer &&
      !deferredHunting.incidentOnly
    )
      return filtered;
    return filtered.filter(
      (event) =>
        (!ids.size || ids.has(String(event.event_id ?? ""))) &&
        (!selectedProviders.size || selectedProviders.has(event.provider)) &&
        ((!field && !value) ||
          Object.entries(event.fields ?? {}).some(([key, text]) => {
            const name = key.toLowerCase();
            return (!field || name === field || name.endsWith("." + field)) && text.toLowerCase().includes(value);
          })) &&
        (!deferredHunting.computer ||
          (event.computer ?? "").toLowerCase().includes(deferredHunting.computer.toLowerCase())) &&
        (!deferredHunting.incidentOnly || incidentEventIds.has(event.id)),
    );
  }, [data, deferredHunting, huntingMarks, incidentEventIds, huntingFilter]);

  const reports = useReports({
    data,
    initialNotes: restoredNotes,
    onReports: activeWorkspace === "reports",
    redactExports,
    activeIncident,
    activeCampaign:
      activeCampaign ??
      (activeIncident?.campaign_id ? (index?.campaignById.get(activeIncident.campaign_id) ?? null) : null),
    visibleEvents,
    huntingResults,
    bookmarks,
  });
  const work = workKey(reports.notes, bookmarks);
  const latestWork = useRef(work);
  latestWork.current = work;
  const unsavedWork = !!data && work !== savedWork && work !== NO_WORK;
  useEffect(() => {
    if (!unsavedWork) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [unsavedWork]);
  const rowHeight = ROW_HEIGHTS[settings.density];
  // The filter bar of Timeline and Hunting already states "n of N"; the strip does not repeat it.
  const contextVisible = undefined;

  function updateSettings(patch: Partial<UiSettings>) {
    setSettingsStorageConfirmed(false);
    setSettings((current) => ({
      ...current,
      ...patch,
      ...(patch.motion !== undefined ? { followSystem: false } : {}),
      ...(patch.followSystem === true ? { motion: !prefersReducedMotion() } : {}),
    }));
    setSettingsNotice("Saving preferences…");
    if (patch.defaultNoise)
      setFilters((current) => ({ ...current, attentionOnly: patch.defaultNoise === "attention" }));
    if (typeof patch.defaultRedaction === "boolean") setRedactExports(patch.defaultRedaction);
  }

  function resetSettings() {
    setSettingsStorageConfirmed(false);
    setSettings({ ...DEFAULT_SETTINGS, motion: !prefersReducedMotion() });
    setFocusIncident(false);
    setFilters(EMPTY_FILTERS(true));
    setRedactExports(true);
    setSettingsNotice("Resetting preferences…");
  }

  /** Choosing a time window pins it to the current selection; later selections do not move it. */
  function windowPatch<T extends { windowMinutes: number; windowAnchor: string | null }>(
    current: T,
    patch: Partial<T>,
  ): T {
    const next = { ...current, ...patch };
    if (patch.windowMinutes && "range" in next) next.range = null;
    if (patch.windowMinutes !== undefined && patch.windowAnchor === undefined)
      next.windowAnchor =
        patch.windowMinutes > 0
          ? current.windowMinutes > 0 && current.windowAnchor
            ? current.windowAnchor
            : anchorCandidate
          : null;
    return next;
  }

  function resetFilters() {
    setFilters(EMPTY_FILTERS(settings.defaultNoise === "attention"));
    setFocusIncident(false);
  }

  function resetHunting() {
    setHunting(EMPTY_HUNTING());
  }

  function toggleBookmark(id: string) {
    setBookmarks((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function resetView(next: Analysis | null, saved?: InvestigationState) {
    setData(next);
    setRestoredNotes(saved?.notes ?? "");
    setSavedWork(workKey(saved?.notes ?? "", saved?.bookmarks ?? []));
    setArrived(null);
    if (!next) setNotesOpen(false);
    setSaveNotice("");
    setDetachedEvent(null);
    setBookmarks(new Set(saved?.bookmarks));
    setError("");
    setRedactExports(settings.defaultRedaction);
    // The noise filter would hide a saved selection that is not a problem, and Timeline would then pick another.
    const savedEvent = saved?.selectedEventId && next?.events.find((event) => event.id === saved.selectedEventId);
    const attentionOnly = settings.defaultNoise === "attention" && !(savedEvent && !needsAttention(savedEvent));
    const first = next && (attentionOnly ? next.events.find(needsAttention) : next.events[0]);
    const selectedId = saved?.selectedEventId ?? first?.id ?? null;
    setSelectedEventId(selectedId);
    setActiveIncidentId(
      saved?.activeIncidentId ||
        (selectedId && next ? (analysisIndex(next).incidentByEvent.get(selectedId)?.id ?? "") : ""),
    );
    setFocusIncident(false);
    setFilters(EMPTY_FILTERS(attentionOnly));
    resetHunting();
    setInspectorTab("details");
    if (window.location.hash === "#settings" || !next) navigate("analysis");
  }

  /** Show a finished analysis, unless that would silently discard work done since the load started. */
  function deliver(analysis: Analysis, workAtStart: string, state?: InvestigationState) {
    if (latestWork.current !== workAtStart && latestWork.current !== NO_WORK) setArrived({ analysis, state });
    else resetView(analysis, state);
  }

  function confirmAction() {
    if (arrived) return resetView(arrived.analysis, arrived.state);
    setPending(null);
    if (pending === "clear") {
      requestRef.current?.abort();
      requestRef.current = null;
      setLoading(false);
      resetView(null);
    } else if (pending === "demo") void loadDemo(true);
    else if (pending) void analyzeFiles(pending, true);
  }

  const protectSession = !!data && (!!data.parse || !!data.source_info || !!reports.notes || bookmarks.size > 0);
  async function loadDemo(confirmed = false) {
    if (protectSession && !confirmed) return setPending("demo");
    const workAtStart = latestWork.current;
    setArrived(null);
    requestRef.current?.abort();
    setReviewing(false);
    const controller = new AbortController();
    requestRef.current = controller;
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/demo`, {
        cache: "no-store",
        redirect: "manual",
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (signInExpired(response)) return setError(SIGN_IN_EXPIRED);
      setReviewing(true);
      const { body, bytes } = await readJsonResponse(response);
      if (!response.ok) throw new Error("Demo request failed");
      if (!isAnalysis(body)) throw new Error("Demo returned an invalid response");
      if (requestRef.current !== controller || controller.signal.aborted) return;
      if (bytes) retainAnalysisBytes(body, bytes);
      deliver(body, workAtStart);
    } catch (reason) {
      if (requestRef.current === controller && !controller.signal.aborted)
        setError(
          reason instanceof Error && reason.message === "Demo returned an invalid response"
            ? reason.message
            : SERVICE_UNAVAILABLE,
        );
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null;
        setLoading(false);
      }
    }
  }

  async function analyzeFiles(files: File[], confirmed = false) {
    requestRef.current?.abort();
    requestRef.current = null;
    const problem = uploadProblem(files);
    if (problem) {
      setLoading(false);
      setError(problem);
      return;
    }
    if (!confirmed && protectSession) {
      setLoading(false);
      return setPending(files);
    }
    setReviewing(false);
    const controller = new AbortController();
    requestRef.current = controller;
    setLoading(true);
    setError("");
    const workAtStart = latestWork.current;
    setArrived(null);
    if (isInvestigationFile(files[0])) return openInvestigation(files[0], controller, workAtStart);
    const form = new FormData();
    for (const file of files) form.append("file", file);
    try {
      const response = await fetch(`${API}/api/analyze`, {
        method: "POST",
        body: form,
        cache: "no-store",
        redirect: "manual",
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (signInExpired(response)) return setError(SIGN_IN_EXPIRED);
      setReviewing(true);
      const { body, bytes } = await readJsonResponse(response);
      if (requestRef.current !== controller || controller.signal.aborted) return;
      if (!response.ok) {
        setError(analysisErrorMessage(response.status, body));
        return;
      }
      if (!isAnalysis(body)) throw new Error("Analysis returned an invalid response.");
      if (bytes) retainAnalysisBytes(body, bytes);
      deliver(body, workAtStart);
    } catch (reason) {
      if (requestRef.current === controller && !controller.signal.aborted)
        setError(
          reason instanceof Error && reason.message === "Analysis returned an invalid response."
            ? reason.message
            : SERVICE_UNAVAILABLE,
        );
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null;
        setLoading(false);
      }
    }
  }

  /** Stays in this browser: a saved investigation is never uploaded. */
  async function openInvestigation(file: File, controller: AbortController, workAtStart: string) {
    try {
      const { analysis, bytes, state } = await readInvestigation(file);
      if (requestRef.current !== controller) return;
      retainAnalysisBytes(analysis, bytes);
      deliver(analysis, workAtStart, state);
    } catch (reason) {
      if (requestRef.current === controller)
        setError(reason instanceof InvestigationError ? reason.message : "The investigation could not be opened.");
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null;
        setLoading(false);
      }
    }
  }

  async function saveCurrent() {
    if (!data) return;
    setSaveNotice("Preparing the file…");
    try {
      const state = { bookmarks: [...bookmarks], notes: reports.notes, selectedEventId, activeIncidentId };
      const filename = exportStem(data.source) + INVESTIGATION_EXTENSION;
      saveFile(filename, await saveInvestigation(data, state, APP_VERSION));
      setSavedWork(work);
      setSaveNotice("Download requested · " + filename);
    } catch {
      setSaveNotice("Unable to save the investigation. Try again.");
    }
  }

  async function upload(event: ChangeEvent<HTMLInputElement>) {
    const files = Array.from(event.target.files ?? []);
    event.target.value = "";
    if (files.length) await analyzeFiles(files);
  }

  async function drop(event: DragEvent<HTMLElement>) {
    event.preventDefault();
    setDragging(false);
    const files = Array.from(event.dataTransfer.files ?? []);
    if (files.length) await analyzeFiles(files);
  }

  function selectIncident(id: string, openTimeline = false) {
    const incident = index?.incidentById.get(id);
    if (!incident) {
      setDetachedEvent(selectedEventId);
      setFocusIncident(false);
      setActiveIncidentId("");
      return;
    }
    setDetachedEvent(null);
    setActiveIncidentId(id);
    setSelectedEventId(incident.evidence_event_ids[0] ?? null);
    setInspectorTab("details");
    if (openTimeline) {
      setFilters(EMPTY_FILTERS(filters.attentionOnly));
      setCampaignId("");
      setFocusedId(id);
      focusAfterNavigation.current = activeWorkspace !== "timeline";
      // The window that was clicked on the time axis (or its campaign) zooms into the Timeline's axis.
      const source =
        document.querySelector(`.spine-window[data-key="w:${CSS.escape(id)}"]`) ??
        (incident.campaign_id
          ? document.querySelector(`.spine-campaign[data-key="c:${CSS.escape(incident.campaign_id)}"]`)
          : null);
      navigate("timeline", source);
    } else if (focusIncident) {
      setFocusedId(id);
      setCampaignId("");
      setFilters(EMPTY_FILTERS(filters.attentionOnly));
    } else if (!visibleEvents.some((event) => event.id === incident.evidence_event_ids[0])) {
      const first = index?.eventById.get(incident.evidence_event_ids[0]);
      setFilters(EMPTY_FILTERS(!!first && filters.attentionOnly && needsAttention(first)));
    } else if (filters.windowMinutes > 0 && incident.start) {
      setFilters((current) => ({ ...current, windowAnchor: incident.start }));
    }
  }

  function openCampaign(campaign: Campaign) {
    const first = index?.incidentById.get(campaign.incident_ids[0]);
    if (!first) return;
    setDetachedEvent(null);
    setCampaignId(campaign.id);
    setFocusedId("");
    setActiveIncidentId(first.id);
    setSelectedEventId(first.evidence_event_ids[0] ?? null);
    setInspectorTab("details");
    setFilters(EMPTY_FILTERS(filters.attentionOnly));
    focusAfterNavigation.current = true;
    navigate("timeline", document.querySelector('.spine-campaign[data-key="c:' + CSS.escape(campaign.id) + '"]'));
  }

  function openRange(start: number, end: number) {
    setFocusIncident(false);
    setFilters({ ...EMPTY_FILTERS(false), range: [start, end] });
    setSelectedEventId(null);
    setInspectorTab("details");
    focusAfterNavigation.current = true;
    navigate("timeline");
  }

  function stepIncident(delta: number) {
    if (!data?.incidents.length) return;
    const position = data.incidents.findIndex((item) => item.id === activeIncidentId);
    const next = data.incidents[(position + delta + data.incidents.length) % data.incidents.length];
    selectIncident(next.id, true);
  }

  function searchValue(value: string) {
    setHunting({ ...EMPTY_HUNTING(), search: value });
    navigate("hunting");
    requestAnimationFrame(() => window.scrollTo(0, 0));
  }

  /** Ledger cells open Timeline with exactly the set they count. */
  function exploreEvents(target: "events" | "attention") {
    setFocusIncident(false);
    setFilters(EMPTY_FILTERS(target === "attention"));
    focusAfterNavigation.current = true;
    navigate("timeline");
  }

  function openHuntingResult() {
    if (!selected) return;
    if (!visibleEvents.includes(selected)) {
      setFocusIncident(false);
      setFilters(EMPTY_FILTERS(filters.attentionOnly && needsAttention(selected)));
    }
    setActiveIncidentId(index?.incidentByEvent.get(selected.id)?.id ?? "");
    focusAfterNavigation.current = true;
    navigate("timeline");
  }

  function selectEvent(event: EventItem) {
    setDetachedEvent(null);
    setSelectedEventId(event.id);
    if (activeIncident?.evidence_event_ids.includes(event.id)) return;
    const incident = index?.incidentByEvent.get(event.id);
    setActiveIncidentId(incident?.id ?? "");
    if (!incident) setFocusIncident(false);
  }

  function moveSelection(delta: number, events: EventItem[]) {
    if (!events.length) return;
    const index = selected ? events.findIndex((event) => event.id === selected.id) : -1;
    const next =
      index < 0 ? (delta > 0 ? 0 : events.length - 1) : Math.min(events.length - 1, Math.max(0, index + delta));
    selectEvent(events[next]);
  }

  function inspectRow(event: EventItem) {
    if (activeWorkspace === "hunting" && !huntingResults.includes(event)) resetHunting();
    if (activeWorkspace === "timeline" && !visibleEvents.includes(event)) {
      setFilters(EMPTY_FILTERS(filters.attentionOnly && needsAttention(event)));
      if (!evidenceIds?.has(event.id)) setFocusIncident(false);
    }
    selectEvent(event);
    if (window.matchMedia("(max-width: 980px)").matches) {
      requestAnimationFrame(() => {
        const heading = document.getElementById("selected-evidence-heading");
        heading?.focus({ preventScroll: true });
        heading?.scrollIntoView({ block: "start" });
      });
    }
  }

  useEffect(() => {
    if (activeWorkspace !== "hunting" && activeWorkspace !== "timeline") return;
    if (activeWorkspace === "hunting" ? deferredHunting !== hunting : deferredFilters !== filters) return;
    const scopedEvents = activeWorkspace === "hunting" ? huntingResults : visibleEvents;
    const next = selected && scopedEvents.includes(selected) ? selected : scopedEvents[0];
    if (selected !== (next ?? null)) setSelectedEventId(next?.id ?? null);
    if (!next) {
      if (!focusIncident) setActiveIncidentId("");
      return;
    }
    if (detachedEvent === next.id && !focusIncident) return;
    if (detachedEvent) setDetachedEvent(null);
    if (!activeIncident?.evidence_event_ids.includes(next.id))
      setActiveIncidentId(index?.incidentByEvent.get(next.id)?.id ?? "");
  }, [
    activeWorkspace,
    detachedEvent,
    huntingResults,
    visibleEvents,
    selected,
    index,
    activeIncident,
    focusIncident,
    deferredFilters,
    filters,
    deferredHunting,
    hunting,
  ]);

  // Global shortcuts: never while typing, never with modifier keys (browser shortcuts stay intact).
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (document.querySelector("dialog[open]")) return;
      const target = event.target as HTMLElement | null;
      if (event.key === "Escape") {
        // Esc that closes a native dropdown, or that a control already handled, is not meant for the page.
        if (event.defaultPrevented || target?.closest("select")) return;
        if (shortcutsOpen) setShortcutsOpen(false);
        else if (error && data) setError("");
        return;
      }
      // AltGr arrives as Ctrl+Alt on Windows; layouts that type "/" or "?" with it must still reach the shortcuts.
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k" && !shortcutsOpen) {
        event.preventDefault();
        setCommandsOpen(true);
        return;
      }
      const altGraph = event.getModifierState?.("AltGraph");
      if (((event.ctrlKey || event.altKey) && !altGraph) || event.metaKey || event.defaultPrevented) return;
      if (event.repeat) return;
      if (target?.isContentEditable || target?.closest("input, textarea, select")) return;
      if (shortcutsOpen) return;
      const workspace = WORKSPACES[Number(event.key) - 1];
      if (/^[1-5]$/.test(event.key) && workspace) {
        event.preventDefault();
        navigate(workspace);
      } else if (event.key === "?") {
        event.preventDefault();
        setShortcutsOpen(true);
      } else if (event.key === "m" || event.key === "M") {
        event.preventDefault();
        updateSettings({ motion: !settings.motion });
      } else if (event.key === "/" && (activeWorkspace === "timeline" || activeWorkspace === "hunting")) {
        const search = document.querySelector<HTMLInputElement>(
          activeWorkspace === "timeline"
            ? 'input[aria-label="Search normalized evidence"]'
            : 'input[aria-label="Search hunting evidence"]',
        );
        if (search) {
          event.preventDefault();
          search.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const attempt = useMemo(() => ({ loading, error: data ? "" : error }), [loading, error, data]);
  const tone = loading ? "loading" : error ? "alert" : !data ? "idle" : (data.parse?.status ?? "complete");
  const statusNotice = error ? (
    <ErrorBanner
      message={error}
      source={data?.source}
      onDismiss={() => setError("")}
      onDemo={() => void loadDemo()}
      onReload={error === SIGN_IN_EXPIRED ? () => window.location.reload() : undefined}
    />
  ) : loading ? (
    <div className="loading-banner" role="status" aria-live="polite">
      <span className="loading-pulse" aria-hidden="true" />
      {reviewing ? "Checking analysis results…" : "Waiting for analysis…"} The workspace stays available.
      <button
        type="button"
        className="text-button"
        onClick={() => {
          requestRef.current?.abort();
          requestRef.current = null;
          setLoading(false);
        }}
      >
        Cancel
      </button>
    </div>
  ) : null;

  return (
    <main
      className={`event-app-shell density-${settings.density}`}
      data-ambient={settings.ambient ? "on" : "off"}
      data-motion={settings.motion ? "on" : "off"}
      data-presentation={settings.presentation ? "on" : "off"}
      data-tone={tone}
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false);
      }}
      onDrop={drop}
    >
      <div className="app-rail-slot" inert={shortcutsOpen}>
        <AppTopbar activeWorkspace={activeWorkspace} onNavigate={navigate} version={APP_VERSION} />
      </div>
      {dragging ? (
        <div className="drop-zone" aria-hidden="true">
          <span>Release to analyze · {processingLabel}</span>
        </div>
      ) : null}
      <section className="event-main" aria-label={`${activeWorkspace} workspace`} inert={shortcutsOpen}>
        {loading ? <div className="load-scan" aria-hidden="true" /> : null}
        <div className={`dossier-strip ${dragging ? "dragging" : ""}`}>
          <InvestigationContext
            data={data}
            visibleCount={contextVisible}
            workspace={activeWorkspace}
            sessionOnly={settingsPersistenceFailed}
          />
          <div className="strip-actions">
            <button
              type="button"
              className="strip-command"
              aria-keyshortcuts="Control+k Meta+k"
              aria-label="Quick actions"
              title="Quick actions (Ctrl+K)"
              onClick={() => setCommandsOpen(true)}
            >
              <Icon name="search" />
              <span aria-hidden="true">Quick actions</span>
              <kbd aria-hidden="true">Ctrl K</kbd>
            </button>
            {data && activeWorkspace !== "reports" ? (
              <button
                type="button"
                className="strip-command notes-command"
                aria-expanded={notesOpen}
                onClick={() => setNotesOpen((open) => !open)}
              >
                Notes
              </button>
            ) : null}
            {data || activeWorkspace === "settings" || loading || dragging ? (
              <GlobalActions
                loading={loading}
                dragging={dragging}
                onOpen={() => fileInput.current?.click()}
                onDemo={() => void loadDemo()}
                workspace={activeWorkspace}
              />
            ) : null}
          </div>
        </div>
        <input
          className="hidden-input"
          aria-label="Choose EVTX file"
          ref={fileInput}
          type="file"
          accept=".evtx,.eventlens"
          multiple
          onChange={upload}
        />
        {data?.parse?.status === "partial" ? (
          <PartialAnalysisWarning
            parse={data.parse}
            timestampDisplay={settings.timestampDisplay}
            files={data.sources?.length}
          />
        ) : null}
        {data?.parse && data.parse.status !== "partial" && data.parse.issues.length ? (
          <ParserIssueNotice parse={data.parse} />
        ) : null}
        <AttemptContext.Provider value={attempt}>
          <div className="workspace-content">
            {activeWorkspace === "analysis" ? (
              <AnalysisView
                data={data}
                timestampDisplay={settings.timestampDisplay}
                activeIncidentId={activeIncidentId}
                onOpen={(incident: Incident) => selectIncident(incident.id, true)}
                onExplore={exploreEvents}
                onOpenCampaign={openCampaign}
                onRange={openRange}
                onOpenFile={() => fileInput.current?.click()}
                onDemo={() => void loadDemo()}
              />
            ) : null}
            {activeWorkspace === "timeline" ? (
              <TimelineView
                data={data}
                bookmarks={bookmarks}
                onBookmark={toggleBookmark}
                onSearchValue={searchValue}
                anchorCandidate={anchorCandidate}
                filters={filters}
                providers={providers}
                visibleEvents={visibleEvents}
                hiddenByNoise={hiddenByNoise}
                selected={selected}
                activeIncident={activeIncident}
                activeIncidentId={activeIncidentId}
                focusIncident={focusIncident}
                activeCampaign={activeCampaign}
                onStepIncident={stepIncident}
                defaultAttention={settings.defaultNoise === "attention"}
                timestampDisplay={settings.timestampDisplay}
                rowHeight={rowHeight}
                inspectorTab={inspectorTab}
                onFilterChange={(patch) =>
                  setFilters((current) =>
                    windowPatch(current, {
                      ...patch,
                      ...(patch.outcome === "success" || patch.bookmarkedOnly ? { attentionOnly: false } : {}),
                    }),
                  )
                }
                onResetFilters={resetFilters}
                onFocusChange={setFocusIncident}
                onSelectIncident={selectIncident}
                onSelectEvent={inspectRow}
                onMove={(delta) => moveSelection(delta, visibleEvents)}
                onTab={setInspectorTab}
                onOpenFile={() => fileInput.current?.click()}
                onDemo={() => void loadDemo()}
              />
            ) : null}
            {activeWorkspace === "hunting" ? (
              <HuntingView
                data={data}
                bookmarks={bookmarks}
                onBookmark={toggleBookmark}
                onSearchValue={searchValue}
                anchorCandidate={anchorCandidate}
                state={hunting}
                providers={providers}
                results={huntingResults}
                selected={selected}
                activeIncident={activeIncident}
                timestampDisplay={settings.timestampDisplay}
                inspectorTab={inspectorTab}
                incidentEventIds={incidentEventIds}
                onChange={(patch) => setHunting((current) => windowPatch(current, patch))}
                onReset={resetHunting}
                onSelectEvent={inspectRow}
                onMove={(delta) => moveSelection(delta, huntingResults)}
                onTab={setInspectorTab}
                onOpenTimeline={openHuntingResult}
                onOpenFile={() => fileInput.current?.click()}
                onDemo={() => void loadDemo()}
              />
            ) : null}
            {activeWorkspace === "reports" ? (
              <ReportsView
                data={data}
                redactExports={redactExports}
                {...reports}
                onRedactionChange={setRedactExports}
                onSave={() => void saveCurrent()}
                saveNotice={saveNotice}
                timestampDisplay={settings.timestampDisplay}
                onOpenFile={() => fileInput.current?.click()}
                onDemo={() => void loadDemo()}
              />
            ) : null}
            {activeWorkspace === "settings" ? (
              <SettingsView
                settings={settings}
                saveNotice={settingsPersistenceFailed ? "Preferences changed for this session only" : settingsNotice}
                storageFailed={settingsPersistenceFailed}
                storageConfirmed={settingsStorageConfirmed}
                onChange={updateSettings}
                onReset={resetSettings}
                onClear={data ? () => setPending("clear") : undefined}
              />
            ) : null}
          </div>
        </AttemptContext.Provider>
        {data && notesOpen && activeWorkspace !== "reports" ? (
          <aside id="notes-panel" className="notes-panel panel" aria-label="Notes">
            <NotesField notes={reports.notes} onChange={reports.setNotes} />
            <button type="button" className="text-button" onClick={() => setNotesOpen(false)}>
              Close notes
            </button>
          </aside>
        ) : null}
        <Statusbar notice={statusNotice} onShortcuts={() => setShortcutsOpen(true)} />
      </section>
      {(pending || arrived) && data && (
        <InvestigationDialog
          action={arrived ? "arrived" : (pending ?? "clear")}
          source={data.source}
          onCancel={() => {
            setPending(null);
            setArrived(null);
          }}
          onConfirm={confirmAction}
        />
      )}
      {commandsOpen && (
        <Commands
          onClose={() => setCommandsOpen(false)}
          onNavigate={navigate}
          onOpen={() => fileInput.current?.click()}
          onHunt={(patch) => {
            setHunting({ ...EMPTY_HUNTING(), ...patch });
            navigate("hunting");
          }}
          onClear={data ? () => setPending("clear") : undefined}
          onSave={() => {
            navigate("reports");
            void saveCurrent();
          }}
          bookmarks={Array.from(bookmarks).flatMap((id) => index?.eventById.get(id) ?? [])}
        />
      )}
      {shortcutsOpen ? <ShortcutsOverlay onClose={() => setShortcutsOpen(false)} /> : null}
    </main>
  );
}
