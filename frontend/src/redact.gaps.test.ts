import { describe, expect, it } from "vitest";
import { redactAnalysis } from "./redact";
import type { Analysis, EventItem } from "./types";

/** Values that identified someone or something in an export that was labelled as redacted. */

function event(overrides: Partial<EventItem>): EventItem {
  return {
    id: "1",
    timestamp: "2026-09-09T10:00:00Z",
    provider: "Test",
    event_id: 1,
    level: "information",
    category: "other",
    summary: "",
    computer: "",
    fields: {},
    ...overrides,
  };
}

function analysis(...events: EventItem[]): Analysis {
  return { source: "a.evtx", incidents: [], events };
}

const summaryOf = (text: string, fields: Record<string, string> = {}, computer = "") =>
  redactAnalysis(analysis(event({ summary: text, fields, computer }))).analysis.events[0].summary;

const field = (key: string, value: string) =>
  redactAnalysis(analysis(event({ fields: { [key]: value } }))).analysis.events[0].fields![key];

describe("paths in free text", () => {
  it.each([
    ["a file in the root of a drive", "Blocked C:\\payroll-smith.exe today", ["payroll", "smith"]],
    ["forward slashes", "Opened C:/Users/smith/notes.txt", ["smith", "notes"]],
    ["a file URL", "Opened file:///C:/Users/smith/notes.txt now", ["smith", "notes"]],
    [
      "a folder with spaces and no extension",
      "Deleted C:\\Users\\smith\\My Secret Project",
      ["smith", "Secret", "Project"],
    ],
    ["a device path", "\\Device\\HarddiskVolume3\\Users\\smith\\tool.exe", ["smith", "tool"]],
    ["a long-path prefix", "Opened \\\\?\\C:\\Users\\smith\\notes.txt", ["smith", "notes"]],
    ["a Linux home folder", "Mounted /home/smith/data", ["smith", "data"]],
    [
      "two paths in one sentence",
      "Copied C:\\Users\\smith\\Old Work to D:\\Archive\\Jones Files",
      ["smith", "Work", "Archive", "Jones"],
    ],
  ])("masks %s", (_name, text, secrets) => {
    const result = summaryOf(text);
    for (const secret of secrets) expect(result).not.toContain(secret);
    expect(result).toContain("[REDACTED_PATH_1]");
  });

  it("keeps the text behind a file name", () => {
    expect(summaryOf("C:\\Program Files\\Tool\\agent.exe was blocked by policy")).toBe(
      "[REDACTED_PATH_1] was blocked by policy",
    );
  });
});

describe("hosts and domains", () => {
  it.each(["intranet.corp", "dc01.local", "nas.lan", "example.com", "contoso.be"])("masks %s in free text", (name) => {
    expect(summaryOf(`Lookup of ${name} failed`)).toBe("Lookup of [REDACTED_DOMAIN_1] failed");
  });

  it.each(["app.exe", "kernel32.dll", "System.Net", "ASP.NET", "Microsoft.NET", "config.json", "1.2"])(
    "keeps %s",
    (name) => {
      expect(summaryOf(`Loaded ${name} again`)).toBe(`Loaded ${name} again`);
    },
  );

  it("masks the short name of a computer that is only recorded with its full name", () => {
    expect(summaryOf("Sync with PC-SMITH done", {}, "PC-SMITH.corp.example.com")).not.toContain("SMITH");
  });

  it("masks the parts of a combined account name elsewhere", () => {
    const fields = { "EventData.TargetUserName": "CONTOSO\\smith", "EventData.Upn": "jdoe@contoso.example" };
    const result = summaryOf("smith on CONTOSO replaced jdoe", fields);
    for (const secret of ["smith", "CONTOSO", "jdoe"]) expect(result).not.toContain(secret);
  });

  it("masks hardware addresses", () => {
    const result = summaryOf("Lease for 00-1A-2B-3C-4D-5E and 00:1a:2b:3c:4d:5f");
    expect(result).toBe("Lease for [REDACTED_HOST_1] and [REDACTED_HOST_2]");
  });
});

describe("names next to other characters", () => {
  it("masks a known account behind an underscore", () => {
    expect(summaryOf("Started OneSyncSvc_smith", { "EventData.TargetUserName": "smith" })).not.toContain("smith");
  });

  it("masks accented names", () => {
    expect(summaryOf("Welcome Zoë.", { "EventData.TargetUserName": "Zoë" })).toBe("Welcome [REDACTED_IDENTITY_1].");
  });

  it("does not damage earlier replacements", () => {
    const result = summaryOf("host for 192.0.2.7", {
      "EventData.TargetUserName": "IP",
      "EventData.WorkstationName": "redacted",
    });
    expect(result).toBe("host for [REDACTED_IP_1]");
  });

  it("keeps report sentences readable when an account has an everyday name", () => {
    const source = analysis(event({ fields: { "EventData.TargetUserName": "account" } }));
    source.incidents = [
      {
        id: "i1",
        rule_id: "r",
        start: null,
        end: null,
        title: "Account lockout",
        category: "authentication",
        severity: "warning",
        reasons: ["Security Auditing recorded an account lockout (4740)."],
        evidence_event_ids: ["1"],
        original_count: 1,
        compressed_count: 1,
      },
    ];
    const result = redactAnalysis(source).analysis;
    expect(result.incidents[0].title).toBe("Account lockout");
    expect(result.incidents[0].reasons).toEqual(["Security Auditing recorded an account lockout (4740)."]);
    expect(result.events[0].fields!["EventData.TargetUserName"]).toBe("[REDACTED_IDENTITY_1]");
  });
});

describe("secrets", () => {
  it.each([
    ["a name in a URL", "GET https://smith:hunter2@files.example.com/x", ["smith", "hunter2"]],
    ["a name without password in a URL", "GET ftp://smith@files.example.com/x", ["smith"]],
    ["a password argument", "tool -Password hunter2 -Verbose", ["hunter2"]],
    ["a quoted password", 'Password = "hunter two"; next', ["hunter", "two"]],
    ["a secure string", "ConvertTo-SecureString 'hunter two' -AsPlainText", ["hunter", "two"]],
    ["net user", "net user smith hunter2 /add", ["smith", "hunter2"]],
    ["a bearer token", "Authorization: Bearer abc.def-ghi", ["abc.def"]],
  ])("masks %s in free text", (_name, text, secrets) => {
    const result = summaryOf(text);
    for (const secret of secrets) expect(result).not.toContain(secret);
  });

  it.each(["EventData.ScriptBlockText", "EventData.Payload", "EventData.ContextInfo"])("masks all of %s", (key) => {
    expect(field(key, "$x = 'anything at all'")).toMatch(/^\[REDACTED_[A-Z]+_1\]$/);
  });
});

describe("field names", () => {
  it.each([
    "DisplayName",
    "TaskName",
    "FullName",
    "OwnerName",
    "HomeDirectory",
    "ShareLocalPath",
    "ObjectName",
    "MacAddress",
    "SSID",
    "BSSID",
    "TargetInfo",
  ])("masks the value of %s", (key) => {
    expect(field(`EventData.${key}`, "Smith value")).toMatch(/^\[REDACTED_[A-Z]+_1\]$/);
  });

  it("does not take a network name for a security identifier", () => {
    expect(field("EventData.SSID", "Smith Wifi")).toBe("[REDACTED_DOMAIN_1]");
    expect(field("EventData.TargetUserSid", "S-1-5-21-1-2-3-4")).toBe("[REDACTED_IDENTITY_1]");
  });

  it("lists a field that is only partly masked", () => {
    const { summary } = redactAnalysis(
      analysis(
        event({
          fields: {
            "EventData.Note": "Visit of Smith from 192.0.2.7",
            "EventData.Origin": "192.0.2.7",
            "EventData.Plain": "Smith",
          },
        }),
      ),
    );
    expect(summary.partlyMaskedFieldKeys).toEqual(["EventData.Note"]);
    expect(summary.untouchedFieldKeys).toEqual(["EventData.Plain"]);
  });
});

describe("many long values", () => {
  const command = (id: number) => `C:\\Tools\\run.exe --job ${id} --note ${"x".repeat(260)}`;

  it("masks a long known value inside other text", () => {
    const fields = { "EventData.CommandLine": "backup --owner smith --target vault-7" };
    expect(summaryOf("Ran BACKUP --owner smith --target vault-7.", fields)).toBe("Ran [REDACTED_PATH_1].");
    expect(summaryOf("Ran backup --owner smith --target vault-77", fields)).toContain("vault-77");
  });

  it("stays fast with tens of thousands of different command lines", () => {
    const events = Array.from({ length: 40_000 }, (_, index) =>
      event({ id: String(index), fields: { "EventData.CommandLine": command(index), "EventData.Note": "job done" } }),
    );
    const started = performance.now();
    const result = redactAnalysis(analysis(...events));
    expect(performance.now() - started).toBeLessThan(4_000);
    expect(result.summary.distinct.paths).toBe(40_000);
  });

  it("does not treat a process number as a name", () => {
    expect(field("EventData.ProcessId", "0x2a4")).toBe("0x2a4");
    expect(field("EventData.NewProcessName", "C:\\a.exe")).toBe("[REDACTED_PATH_1]");
  });
});

describe("names that only the context gives away", () => {
  const dcom = event({
    provider: "Microsoft-Windows-DistributedCOM",
    event_id: 10016,
    channel: "System",
    fields: {
      "EventData.param1": "application-specific",
      "EventData.param2": "Local",
      "EventData.param3": "Activation",
      "EventData.param6": "SMITHPC",
      "EventData.param7": "smith",
      "EventData.param8": "S-1-5-21-1-2-3-1001",
    },
  });

  it("knows the account in a DCOM permission error, and masks it in other events", () => {
    const [first, second] = redactAnalysis(analysis(dcom, event({ id: "2", summary: "User name: smith" }))).analysis
      .events;
    expect(first.fields).toMatchObject({
      "EventData.param1": "application-specific",
      "EventData.param3": "Activation",
      "EventData.param6": "[REDACTED_DOMAIN_1]",
      "EventData.param7": expect.stringMatching(/^\[REDACTED_IDENTITY_\d\]$/),
    });
    expect(second.summary).toBe(`User name: ${first.fields?.["EventData.param7"]}`);
  });

  it("leaves the same field name of another event alone", () => {
    expect(field("EventData.param7", "Activation")).toBe("Activation");
  });

  it("learns the account from its profile folder", () => {
    const fields = { "EventData.Info": "C:\\Users\\smith\\AppData\\x.dll" };
    expect(summaryOf("User login name: Smith", fields)).toBe("User login name: [REDACTED_IDENTITY_1]");
    expect(summaryOf("Public use by default", { a: "C:\\Users\\Public\\a.txt C:\\Users\\Default\\b.txt" })).toBe(
      "Public use by default",
    );
  });
});
