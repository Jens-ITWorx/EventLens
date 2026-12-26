import type { Analysis } from "../types";
import type { TimestampDisplay } from "./model";

export function sourceLabel(source: string): string {
  return source.split(/[\\/]/).pop() || source;
}

/** The file a record came from, when the analysis was made from several files. */
export function originOf(data: Analysis, eventId: string): { number: number; name: string } | null {
  if (!data.sources?.length) return null;
  const number = Number(eventId.slice(0, eventId.indexOf(":")));
  const file = data.sources[number - 1];
  return file ? { number, name: file.name } : null;
}

export function safeDate(timestamp: string | null): Date | null {
  if (!timestamp) return null;
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** One number style everywhere: the UI is English, so counts use en-US grouping (100,000). */
const NUMBER_FORMAT = new Intl.NumberFormat("en-US");
const COMPACT_FORMAT = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

export function formatCount(value: number): string {
  return NUMBER_FORMAT.format(value);
}

/** Short form for tight scales: 1,390 → 1.4K. Small values stay exact. */
export function formatCompact(value: number): string {
  return value < 1000 ? NUMBER_FORMAT.format(value) : COMPACT_FORMAT.format(value);
}

const partFormatters = new Map<string, Intl.DateTimeFormat>();

/** ISO-style parts (YYYY-MM-DD, HH:MM:SS) in UTC or the browser's zone, independent of the browser locale. */
function zoneParts(date: Date, display: TimestampDisplay) {
  const key = display;
  let formatter = partFormatters.get(key);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-CA", {
      timeZone: display === "utc" ? "UTC" : undefined,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    partFormatters.set(key, formatter);
  }
  const parts = Object.fromEntries(formatter.formatToParts(date).map((part) => [part.type, part.value]));
  return {
    date: `${parts.year}-${parts.month}-${parts.day}`,
    minutes: `${parts.hour}:${parts.minute}`,
    seconds: `${parts.hour}:${parts.minute}:${parts.second}`,
  };
}

/** The zone label shown next to times: "UTC", or the browser's own zone name. */
export function zoneLabel(display: TimestampDisplay): string {
  return display === "utc" ? "UTC" : Intl.DateTimeFormat().resolvedOptions().timeZone;
}

export function formatClock(timestamp: string | null, display: TimestampDisplay): string {
  const date = safeDate(timestamp);
  if (!date) return "Unknown time";
  const { minutes } = zoneParts(date, display);
  return display === "utc" ? `${minutes} UTC` : minutes;
}

export function formatDate(timestamp: string | null, display: TimestampDisplay): string {
  const date = safeDate(timestamp);
  if (!date) return "Unknown date";
  return zoneParts(date, display).date;
}

/** Date and time to the second for axes and readouts: "2026-09-09 08:31:02". Accepts epoch milliseconds. */
export function formatInstant(value: number, display: TimestampDisplay, withDate = true): string {
  const { date, seconds } = zoneParts(new Date(value), display);
  return withDate ? `${date} ${seconds}` : seconds;
}

/** A range that only repeats the date when it changes: "2026-09-09 08:41:53 – 08:42:20". */
export function formatInstantRange(start: number, end: number, display: TimestampDisplay): string {
  const from = zoneParts(new Date(start), display);
  const to = zoneParts(new Date(end), display);
  return from.date === to.date
    ? `${from.date} ${from.seconds} – ${to.seconds}`
    : `${from.date} ${from.seconds} – ${to.date} ${to.seconds}`;
}

export function formatDateTime(timestamp: string | null, display: TimestampDisplay): string {
  const date = safeDate(timestamp);
  if (!date) return "Unknown — timestamp is not reliable";
  if (display === "utc") return `${date.toISOString().replace("T", " ").replace("Z", "")} (UTC)`;
  const { date: day, seconds } = zoneParts(date, display);
  return `${day} ${seconds} (${zoneLabel(display)})`;
}

export function formatRange(start: string | null, end: string | null, display: TimestampDisplay): string {
  if (!start) return "Unknown time";
  const startDate = formatDate(start, display);
  const endDate = formatDate(end, display);
  const endLabel =
    end && endDate !== startDate ? `${endDate} · ${formatClock(end, display)}` : formatClock(end, display);
  return `${startDate} · ${formatClock(start, display)} – ${end ? endLabel : "unknown"}`;
}

export function levelLabel(level: string): string {
  return level === "error" || level === "critical"
    ? "High"
    : level === "warning"
      ? "Medium"
      : level === "information"
        ? "Info"
        : level;
}

export function statusLabel(data: Analysis | null): string {
  if (!data) return "No analysis loaded";
  if (!data.parse) return "Complete";
  return data.parse.status === "complete" ? "Complete" : data.parse.status === "partial" ? "Partial" : "Failed";
}

export function downloadText(filename: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 0);
}

export function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

export function exportStem(source: string): string {
  const base = sourceLabel(source).replace(/\.evtx$/i, "");
  return base.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80) || "eventlens";
}
