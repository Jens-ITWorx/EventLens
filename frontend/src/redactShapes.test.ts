import { describe, expect, it } from "vitest";
import { fieldCategory, redactAnalysis } from "./redact";
import type { Analysis, EventItem } from "./types";

const event = (fields: Record<string, string>, summary = "x", over: Partial<EventItem> = {}): EventItem => ({
  id: over.id ?? "e1",
  timestamp: "2026-12-01T10:00:00Z",
  provider: "Prov",
  event_id: 1,
  level: "information",
  category: "system",
  computer: "",
  summary,
  fields,
  ...over,
});
const mask = (...events: EventItem[]) => {
  const source: Analysis = { source: "a.evtx", events, incidents: [], campaigns: [] };
  return redactAnalysis(source).analysis.events;
};
const text = (value: string) => mask(event({}, value))[0].summary;
const field = (key: string, value: string, over: Partial<EventItem> = {}) =>
  mask(event({ [key]: value }, "x", over))[0].fields?.[key] ?? "";

describe("shapes in which personal data used to survive", () => {
  it.each([
    [String.raw`HostApplication=powershell.exe -Command net use Z: \\nas01\hr /user:ACME\jan.peeters Zomer2026!`],
    [String.raw`net use \\nas01\hr Zomer2026! /user:jan.peeters`],
    [String.raw`cmdkey /add:srv /user:ACME\jan.peeters /pass:Zomer2026!`],
    [String.raw`schtasks /create /tn x /ru jan.peeters /rp Zomer2026!`],
    [String.raw`psexec \\srv -u jan.peeters -p Zomer2026! cmd`],
    [`wmic /user:jan.peeters /password:"Zomer2026!" os`],
    [`tool --password=Zomer2026! --user jan.peeters`],
    [`tool -pass Zomer,2026! -username jan.peeters`],
    [String.raw`User:ACME\jan.peeters logged on`],
  ])("masks accounts and passwords in %s", (command) => {
    const masked = text(command);
    expect(masked).not.toMatch(/zomer|2026|jan|peeters|acme/i);
    expect(masked).toContain("[REDACTED_");
  });

  it("masks an encoded command", () => {
    const encoded = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA";
    expect(text(`powershell -nop -enc ${encoded}`)).not.toContain(encoded);
    expect(text(`powershell -EncodedCommand ${encoded}`)).not.toContain(encoded);
  });

  it("keeps ordinary switches readable", () => {
    expect(text("powershell -ExecutionPolicy Bypass -File")).toBe("powershell -ExecutionPolicy Bypass -File");
    expect(text("ping -n 4")).toBe("ping -n 4");
    expect(text("The user signed in")).toBe("The user signed in");
  });

  it("masks an address at the end of a sentence", () => {
    expect(text("Logon failed from 10.0.0.5.")).toBe("Logon failed from [REDACTED_IP_1].");
    expect(text("Interface:2001:db8:0:0:0:0:0:1 up")).toBe("Interface:[REDACTED_IP_1] up");
  });

  it("masks a SID that is glued to other text", () => {
    expect(text("GoogleUpdateTaskUserS-1-5-21-111-222-333-1001Core")).toBe(
      "GoogleUpdateTaskUser[REDACTED_IDENTITY_1]Core",
    );
    expect(text("Events-1-2-3")).toBe("Events-1-2-3");
  });

  it.each([
    [String.raw`C:\Data\Dossier 2.0 Jan Peeters.docx`],
    [String.raw`\\nas\hr\Dossier 2.0 Jan Peeters.docx`],
    [String.raw`C:\Data\Jan.Peeters notes.docx`],
    [String.raw`Signed in as ACME\Jan Peeters`],
    ["https://intranet.acme.example/hr/jan-peeters.pdf"],
    ["Subject CN=Jan Peeters,OU=Sales,DC=acme,DC=local"],
  ])("leaves no part of the name in %s", (value) => {
    expect(text(value)).not.toMatch(/jan|peeters|acme/i);
  });

  it("ends a path at its extension", () => {
    expect(text(String.raw`C:\Tools\agent.exe stopped`)).toBe("[REDACTED_PATH_1] stopped");
  });

  it.each([
    ["EventData.ClientName", "LAPTOP-JANP", {}],
    ["EventData.ObjectDN", "CN=Jan Peeters,OU=Sales", {}],
    ["EventData.AttributeValue", "+32 470 00 00 00", {}],
    ["EventData.ServiceName", "svc-payroll", { provider: "Microsoft-Windows-Security-Auditing", event_id: 4769 }],
    ["EventData.Name", "Peeters-Thuis", { provider: "Microsoft-Windows-NetworkProfile", event_id: 10000 }],
    [
      "UserData.EventXML.Param1",
      "jan",
      { provider: "Microsoft-Windows-TerminalServices-RemoteConnectionManager", event_id: 1149 },
    ],
    ["UserData.DocumentPrinted.Param2", "Ontslagbrief", { provider: "Microsoft-Windows-PrintService", event_id: 307 }],
    ["UserData.EventXML.User", "jan", {}],
  ])("masks %s", (key, value, over) => {
    expect(field(key, value, over)).toMatch(/^\[REDACTED_[A-Z]+_1\]$/);
  });

  it("keeps the name of an installed service", () => {
    expect(field("EventData.ServiceName", "PSEXESVC", { provider: "Service Control Manager", event_id: 7045 })).toBe(
      "PSEXESVC",
    );
  });

  it("does not take every UserData field for an account", () => {
    expect(fieldCategory("UserData.X.Success")).toBeNull();
    expect(fieldCategory("UserData.LogFileCleared.SubjectUserName")).toBe("identities");
    const [, other] = mask(
      event({ "UserData.X.Success": "true", "EventData.TargetUserName": "true" }),
      event({ "EventData.Elevated": "true" }, "Service Spooler", { id: "e2" }),
    );
    expect(other.fields?.["EventData.Elevated"]).toBe("true");
  });

  it("masks known names in providers and channels", () => {
    const [masked] = mask(event({}, "x", { computer: "PC-JAN", channel: "PC-JAN/Admin", provider: "Agent PC-JAN" }));
    expect(masked.channel).not.toContain("JAN");
    expect(masked.provider).not.toContain("JAN");
  });
});
