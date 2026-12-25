import type { HuntingState } from "./model";

const FIELD_TOKEN_RE = /(?:^|\s)([A-Za-z][\w.]+):("[^"]+"|[^\s\\/]\S*)/;
const EVENT_ID_NAMES = new Set(["eventid", "event_id", "id"]);

/**
 * Free-text search has no query syntax, so "EventID:4625 svc" matches nothing. When the search contains a
 * name:value token, this returns the hunting patch that moves it to the matching facet, for a one-click hint.
 */
export function fieldSearchSuggestion(
  search: string,
): { label: string; patch: Partial<Pick<HuntingState, "search" | "eventId" | "fieldName" | "fieldValue">> } | null {
  const match = FIELD_TOKEN_RE.exec(search);
  if (!match) return null;
  const [token, name, raw] = match;
  const value = raw.replace(/^"|"$/g, "");
  const rest = search.replace(token, " ").replace(/\s+/g, " ").trim();
  if (EVENT_ID_NAMES.has(name.toLowerCase()) && /^\d+(?:,\d+)*$/.test(value))
    return { label: `Filter on event ID ${value}`, patch: { search: rest, eventId: value } };
  return {
    label: `Search field ${name} for “${value}”`,
    patch: { search: rest, fieldName: name, fieldValue: value },
  };
}
