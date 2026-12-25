import type { TimestampDisplay } from "./model";
import { formatInstant } from "./format";

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** Round steps a reader recognises on a ruler, from one millisecond up to a year. */
const STEPS = [
  ...[1, 2, 5, 10, 20, 50, 100, 200, 500],
  ...[1, 2, 5, 10, 15, 30].map((n) => n * SECOND),
  ...[1, 2, 5, 10, 15, 30].map((n) => n * MINUTE),
  ...[1, 2, 3, 6, 12].map((n) => n * HOUR),
  ...[1, 2, 7, 14, 30, 90, 365].map((n) => n * DAY),
];

export type RulerSegment = { from: number; to: number; dark: boolean };
export type RulerTick = { at: number; label: string; day: boolean };

function label(time: number, step: number, display: TimestampDisplay): { label: string; day: boolean } {
  const [date, clock] = formatInstant(time, display).split(" ");
  if (step >= DAY) return { label: step >= 365 * DAY ? date : date.slice(5), day: true };
  if (step >= MINUTE)
    return clock.startsWith("00:00") ? { label: date.slice(5), day: true } : { label: clock.slice(0, 5), day: false };
  if (step >= SECOND) return { label: clock, day: false };
  return { label: `${clock.slice(3)}.${String(new Date(time).getUTCMilliseconds()).padStart(3, "0")}`, day: false };
}

/**
 * The evidence scale: equal black and white lengths, like the ruler laid beside an object in a forensic
 * photograph. Boundaries fall on round times, so one length always stands for one readable duration.
 */
export function timeRuler(start: number, end: number, display: TimestampDisplay, maxTicks = 10) {
  const span = end - start;
  if (!(span > 0)) return { segments: [] as RulerSegment[], ticks: [] as RulerTick[] };
  const step = STEPS.find((candidate) => span / candidate <= maxTicks) ?? Math.ceil(span / maxTicks / DAY) * DAY;
  const offset = display === "local" ? -new Date(start).getTimezoneOffset() * MINUTE : 0;
  const first = Math.floor((start + offset) / step);
  const segments: RulerSegment[] = [];
  const ticks: RulerTick[] = [];
  for (let index = first; index * step - offset < end; index++) {
    const from = index * step - offset;
    segments.push({
      from: Math.max(0, (from - start) / span),
      to: Math.min(1, (from + step - start) / span),
      dark: index % 2 === 0,
    });
    if (from >= start) ticks.push({ at: (from - start) / span, ...label(from, step, display) });
  }
  return { segments, ticks };
}
