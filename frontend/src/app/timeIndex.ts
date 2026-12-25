import type { EventItem } from "../types";
import { needsAttention } from "../filter";

export type TimeIndex = { times: Float64Array; attention: Uint8Array; start: number; end: number; timed: number };
const timeIndexes = new WeakMap<EventItem[], TimeIndex>();

function eventTime(event: EventItem): number {
  return event.timestamp && event.timestamp_valid !== false ? Date.parse(event.timestamp) : NaN;
}

/** Parsing 100,000 timestamps is the expensive part of binning; it happens once per loaded event list. */
export function timeIndex(events: EventItem[]): TimeIndex {
  const cached = timeIndexes.get(events);
  if (cached) return cached;
  const times = new Float64Array(events.length);
  const attention = new Uint8Array(events.length);
  let start = Infinity;
  let end = -Infinity;
  let timed = 0;
  events.forEach((event, index) => {
    const time = eventTime(event);
    times[index] = time;
    attention[index] = needsAttention(event) ? 1 : 0;
    if (Number.isFinite(time)) {
      if (time < start) start = time;
      if (time > end) end = time;
      timed++;
    }
  });
  const index = { times, attention, start, end, timed };
  timeIndexes.set(events, index);
  return index;
}
