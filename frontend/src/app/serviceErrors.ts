export const SERVICE_UNAVAILABLE = "The EventLens service is unavailable. Check the service and retry.";
export const SIGN_IN_EXPIRED = "Your sign-in has expired. Reload the page to sign in again.";

const MESSAGES: Record<string, string> = {
  no_readable_events: "No readable Windows events were found in this file.",
  parser_rejected_input: "The EVTX parser rejected the input. Check the file and retry.",
  parser_internal_error: "The analysis failed unexpectedly. Retry; if it happens again, report it with the file size.",
  analysis_crashed:
    "This file is too damaged to analyze: reading it stopped the parser. Export the log again and retry.",
  analysis_timeout: "The analysis took too long and was stopped. Export a shorter period and retry.",
  parse_capacity_exceeded: "EventLens is busy analyzing another upload; retry shortly.",
  upload_timeout: "The upload stalled and was stopped. Check the connection and retry.",
  upload_storage_failed: "The server has no temporary storage left for this upload. Retry later.",
};

export function analysisErrorMessage(status: number, body: unknown): string {
  const detail = typeof body === "object" && body !== null && "detail" in body ? body.detail : null;
  const code = typeof detail === "object" && detail !== null && "code" in detail ? detail.code : null;
  const file = typeof detail === "object" && detail !== null && "file" in detail ? detail.file : null;
  if (typeof code === "string" && Object.hasOwn(MESSAGES, code))
    return typeof file === "string" ? `${file}: ${MESSAGES[code]}` : MESSAGES[code];
  if (status === 400) return "Upload a Windows .evtx file.";
  if (status === 413) return "The upload exceeds the 50 MiB limit.";
  if (status >= 500) return SERVICE_UNAVAILABLE;
  return `Analysis failed (HTTP ${status}).`;
}

/**
 * EventLens itself never redirects or asks for a login. A sign-on proxy in front of it does, once the session
 * has expired; requests are sent with `redirect: "manual"` so that this is visible instead of a network error.
 */
export function signInExpired(response: Pick<Response, "type" | "status">): boolean {
  return response.type === "opaqueredirect" || response.status === 401 || response.status === 403;
}
