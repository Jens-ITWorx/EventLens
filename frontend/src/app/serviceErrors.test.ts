import { describe, expect, it } from "vitest";
import { SIGN_IN_EXPIRED, analysisErrorMessage, signInExpired } from "./serviceErrors";

const detail = (code: string) => ({ detail: { code, message: "server text" } });

describe("analysisErrorMessage", () => {
  it.each([
    [422, detail("no_readable_events"), "No readable Windows events"],
    [422, detail("parser_rejected_input"), "rejected"],
    [422, detail("analysis_crashed"), "damaged"],
    [422, detail("analysis_timeout"), "took too long"],
    [408, detail("upload_timeout"), "upload stalled"],
    [503, detail("parse_capacity_exceeded"), "busy"],
    [507, detail("upload_storage_failed"), "storage"],
    [500, detail("parser_internal_error"), "failed unexpectedly"],
    [413, detail("request_body_too_large"), "50 MiB"],
    [502, null, "unavailable"],
    [418, null, "HTTP 418"],
  ])("explains status %i with %j", (status, body, text) => {
    expect(analysisErrorMessage(status, body)).toContain(text);
  });
});

describe("signInExpired", () => {
  it.each([
    [{ type: "opaqueredirect", status: 0 }, true],
    [{ type: "basic", status: 401 }, true],
    [{ type: "basic", status: 403 }, true],
    [{ type: "basic", status: 200 }, false],
    [{ type: "basic", status: 502 }, false],
  ])("judges %j as %s", (response, expected) => {
    expect(signInExpired(response as Response)).toBe(expected);
  });

  it("tells the reader what to do", () => {
    expect(SIGN_IN_EXPIRED).toMatch(/sign in again/);
  });
});
