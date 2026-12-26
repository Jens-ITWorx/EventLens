import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

/** A small real EVTX file with failed sign-ins and a success, made by the backend's test builder. */
function eventLog(computer: string, channel: string, minute: number): Buffer {
  const script = `
import sys
sys.path.insert(0, "tests")
from datetime import UTC, datetime, timedelta
from evtx_builder import build_evtx, event
start = datetime(2026, 1, 1, 8, ${minute}, tzinfo=UTC)
def item(number):
    moment = start + timedelta(seconds=number)
    kind = 4624 if number == 6 else 4625
    data = [("TargetUserName", "alice"), ("IpAddress", "203.0.113.7")]
    return number, moment, event(number, moment, provider="Microsoft-Windows-Security-Auditing", event_id=kind,
                                 channel="${channel}", computer="${computer}", data=data)
sys.stdout.buffer.write(build_evtx([[item(number) for number in range(1, 7)]]))
`;
  const command = [
    "-m",
    "uv",
    "run",
    "--directory",
    "../backend",
    "--locked",
    "--extra",
    "dev",
    "python",
    "-c",
    script,
  ];
  return execFileSync("python", command);
}

test("two logs share one timeline, and the investigation can be saved and resumed", async ({ page }) => {
  test.setTimeout(90_000);
  const mimeType = "application/octet-stream";
  const input = page.locator('input[type="file"]');
  const context = page.getByRole("region", { name: "Current investigation context" });
  await page.goto("/#analysis");
  await input.setInputFiles([
    { name: "PC-A.evtx", mimeType, buffer: eventLog("PC-A", "Security", 0) },
    { name: "PC-B.evtx", mimeType, buffer: eventLog("PC-B", "Security", 30) },
  ]);
  await expect(context).toContainText("2 files", { timeout: 40_000 });
  await expect(page.locator('.ledger-cell[data-metric="events"]')).toContainText("12");
  await expect(page.getByText("Successful sign-in after repeated failures: alice").first()).toBeVisible();

  await page.getByRole("button", { name: "Hunting", exact: true }).click();
  await page.locator(".hunting-result").last().click();
  const file = page.locator(".fact-grid > div").filter({ hasText: "Source file" });
  await expect(file).toContainText("PC-B.evtx (file 2)");
  await page.getByRole("button", { name: "Bookmark", exact: true }).click();

  await page.getByRole("button", { name: "Reports", exact: true }).click();
  await expect(page.locator(".source-files li")).toHaveCount(2);
  await page.getByText("Investigation notes").click();
  await page.getByLabel("Investigation notes").fill("Ask PC-B's owner");
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Save investigation" }).click();
  const download = await downloading;
  expect(download.suggestedFilename()).toMatch(/\.eventlens$/);
  const saved = await readFile(await download.path());

  await page.reload();
  let uploads = 0;
  page.on("request", (request) => (uploads += Number(request.url().includes("/api/"))));
  await input.setInputFiles({ name: "case.eventlens", mimeType, buffer: saved });
  await expect(context).toContainText("2 files");
  await page.getByText("Investigation notes").click();
  await expect(page.getByLabel("Investigation notes")).toHaveValue("Ask PC-B's owner");
  await page.getByRole("button", { name: "Hunting", exact: true }).click();
  await expect(page.locator(".bookmark-marker")).toHaveCount(1);
  await expect(file).toContainText("PC-B.evtx (file 2)");
  expect(uploads, "a saved investigation stays in the browser").toBe(0);

  await input.setInputFiles({ name: "broken.eventlens", mimeType, buffer: Buffer.from("nothing") });
  await page.getByRole("button", { name: "Replace investigation" }).click();
  await expect(page.getByRole("alert")).toContainText("not a readable EventLens investigation");
  await expect(context).toContainText("2 files");
});
