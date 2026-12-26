import { describe, expect, it } from "vitest";
import { originOf } from "./format";
import { analysisErrorMessage } from "./serviceErrors";
import { MAX_UPLOAD_BYTES, uploadLabel, uploadProblem } from "./upload";
import type { Analysis } from "../types";

const file = (name: string, size = 10) => ({ name, size });

describe("uploadProblem", () => {
  it("accepts one or several event logs", () => {
    expect(uploadProblem([file("System.evtx")])).toBe("");
    expect(uploadProblem([file("System.evtx"), file("Security.EVTX")])).toBe("");
  });

  it("names the file that is no event log", () => {
    expect(uploadProblem([])).toBe("Choose a Windows .evtx file.");
    expect(uploadProblem([file("notes.txt")])).toBe("Choose a Windows .evtx file.");
    expect(uploadProblem([file("System.evtx"), file("notes.txt")])).toBe("notes.txt is not a Windows .evtx file.");
  });

  it("limits the number of files and their size together", () => {
    expect(uploadProblem(Array.from({ length: 9 }, (_, n) => file(`${n}.evtx`)))).toContain("up to 8");
    expect(uploadProblem([file("a.evtx", MAX_UPLOAD_BYTES)])).toBe("");
    expect(uploadProblem([file("a.evtx", MAX_UPLOAD_BYTES + 1)])).toBe("EVTX file exceeds the 50 MiB limit.");
    expect(uploadProblem([file("a.evtx", MAX_UPLOAD_BYTES), file("b.evtx", 1)])).toContain("Together");
  });

  it("accepts a saved investigation, but only on its own", () => {
    expect(uploadProblem([file("case.eventlens", MAX_UPLOAD_BYTES + 1)])).toBe("");
    expect(uploadProblem([file("case.eventlens"), file("a.evtx")])).toContain("on its own");
  });

  it("describes what will be opened", () => {
    expect(uploadLabel([file("a.evtx")])).toBe("a.evtx");
    expect(uploadLabel([file("a.evtx"), file("b.evtx")])).toBe("2 files (a.evtx, b.evtx)");
  });
});

describe("several files", () => {
  const sources = [{ name: "a.evtx" }, { name: "b.evtx" }];
  it("knows which file a record came from", () => {
    expect(originOf({ sources } as Analysis, "2:15")).toEqual({ number: 2, name: "b.evtx" });
    expect(originOf({ sources: [] } as unknown as Analysis, "15")).toBeNull();
    expect(originOf({} as Analysis, "15")).toBeNull();
  });

  it("names the file the server could not read", () => {
    const detail = { code: "parser_rejected_input", message: "x", file: "b.evtx" };
    expect(analysisErrorMessage(422, { detail })).toMatch(/^b\.evtx: The EVTX parser rejected/);
  });
});
