import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

// More than 32 events, so exports take the worker path with transferred, packed JSON.
const COUNT = 600;
const analysis = {
  source: "SECRET-HOST-7 capture.evtx",
  events: Array.from({ length: COUNT }, (_, index) => ({
    id: `rec-${index}`,
    timestamp: "2026-09-09T10:00:00Z",
    timestamp_source: "event",
    timestamp_valid: true,
    provider: "Microsoft-Windows-Security-Auditing",
    event_id: 4625,
    level: "information",
    channel: "Security",
    computer: "SECRET-HOST-7.corp.example",
    category: "authentication",
    summary: `Failed sign-in for mallory${index % 3}`,
    outcome: "failure",
    fields: { "EventData.TargetUserName": `mallory${index % 3}`, "EventData.IpAddress": "10.9.8.7" },
  })),
  incidents: [],
};

test("large redacted and raw exports from transferred buffers keep masking and completeness", async ({ page }) => {
  // One step alone may wait 30 s on a busy machine, so the default 30 s for the whole test is too little.
  test.setTimeout(90_000);
  await page.addInitScript(() => {
    const post = Worker.prototype.postMessage;
    const seen: string[] = ((window as unknown as { posted: string[] }).posted = []);
    Worker.prototype.postMessage = function (this: Worker, message: unknown, ...rest: [Transferable[]]) {
      seen.push(message && typeof message === "object" && "packed" in message ? "packed" : "object");
      return post.call(this, message, ...rest);
    };
  });
  await page.route("**/api/demo", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(analysis) }),
  );
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await page.getByRole("button", { name: "Reports", exact: false }).click();
  await expect(page.getByRole("button", { name: "Export JSON" })).toBeEnabled({ timeout: 30_000 });

  for (const button of ["Export JSON", "Export Markdown"]) {
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: button }).click();
    const text = await readFile((await (await download).path()) as string, "utf-8");
    for (const secret of ["SECRET-HOST-7", "mallory", "10.9.8.7", "corp.example"]) expect(text).not.toContain(secret);
    if (button === "Export JSON") {
      const report = JSON.parse(text);
      expect(report.events).toHaveLength(COUNT);
      expect(report.events[0].computer).toMatch(/^\[REDACTED_HOST_\d+\]$/);
    } else expect(text.match(/^- Record: /gm)).toHaveLength(COUNT);
  }

  await page.getByRole("checkbox", { name: "Redact export" }).press("Space");
  const raw = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  const report = JSON.parse(await readFile((await (await raw).path()) as string, "utf-8"));
  expect(report.events).toHaveLength(COUNT);
  expect(report.events[0].computer).toBe("SECRET-HOST-7.corp.example");
  // One redaction plus three exports, all as transferred packed bytes rather than cloned object graphs.
  expect(await page.evaluate(() => (window as unknown as { posted: string[] }).posted)).toEqual(
    Array(4).fill("packed"),
  );
});
