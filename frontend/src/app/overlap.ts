import type { Incident } from "../types";

/**
 * Some rules deliberately reuse evidence: a password-spray window also contains the single failed sign-ins that
 * the failed-logon rule reports on their own. For each incident whose evidence lies entirely inside a broader
 * incident, this returns that broader incident (the one with the most evidence), so the register can say so.
 */
export function coveringIncidents(incidents: Incident[]): Map<string, Incident> {
  const byEvent = new Map<string, Incident[]>();
  for (const incident of incidents)
    for (const id of incident.evidence_event_ids) {
      const list = byEvent.get(id);
      if (list) list.push(incident);
      else byEvent.set(id, [incident]);
    }
  const covering = new Map<string, Incident>();
  for (const incident of incidents) {
    const own = incident.evidence_event_ids;
    if (!own.length) continue;
    let best: Incident | null = null;
    for (const candidate of byEvent.get(own[0]) ?? []) {
      if (candidate === incident || candidate.evidence_event_ids.length <= own.length) continue;
      const theirs = new Set(candidate.evidence_event_ids);
      if (!own.every((id) => theirs.has(id))) continue;
      if (!best || candidate.evidence_event_ids.length > best.evidence_event_ids.length) best = candidate;
    }
    if (best) covering.set(incident.id, best);
  }
  return covering;
}
