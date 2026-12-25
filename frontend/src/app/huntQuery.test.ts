import { describe, expect, it } from "vitest";
import { fieldSearchSuggestion } from "./huntQuery";

describe("fieldSearchSuggestion", () => {
  it("moves an event ID token to the event ID facet and keeps the rest of the search", () => {
    expect(fieldSearchSuggestion("EventID:4625 svc")).toEqual({
      label: "Filter on event ID 4625",
      patch: { search: "svc", eventId: "4625" },
    });
  });

  it("moves other name:value tokens to the field search", () => {
    expect(fieldSearchSuggestion('TargetUserName:"svc backup"')).toEqual({
      label: "Search field TargetUserName for “svc backup”",
      patch: { search: "", fieldName: "TargetUserName", fieldValue: "svc backup" },
    });
  });

  it("leaves plain text, paths and URLs alone", () => {
    expect(fieldSearchSuggestion("svc-backup")).toBeNull();
    expect(fieldSearchSuggestion("C:\\Windows\\Temp")).toBeNull();
    expect(fieldSearchSuggestion("10:41")).toBeNull();
    expect(fieldSearchSuggestion("https://example.invalid/a")).toBeNull();
  });
});
