import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { expect, test } from "@playwright/test";

const fixture = process.env.EVENTLENS_EVTX_FIXTURE;

test("pinned real EVTX fixture survives the browser upload path", async ({ page }) => {
  test.skip(!fixture || !existsSync(fixture), "CI supplies the hash-verified public EVTX fixture");
  // The only journey with a real analysis: starting its process alone may take the 30 s allowed below.
  test.setTimeout(90_000);
  await page.goto("/#analysis");
  await page.locator('input[type="file"]').setInputFiles(fixture!);
  await expect(page.locator('.ledger-cell[data-metric="events"]')).toContainText("7", { timeout: 30_000 });
  await expect(page.getByText(/events parsed/)).toBeVisible();
  await page.getByRole("button", { name: "Timeline", exact: false }).click();
  await expect(page.locator(".result-count")).toHaveText("6 of 7 visible");
  await expect(page.locator(".event-row .audit-outcome.failure")).toHaveCount(6);
  await expect(page.locator(".incident-context option:checked")).toHaveText("No incident selected");
  await page.getByLabel("Hide informational noise").uncheck();
  await expect(page.locator(".event-row").first()).toBeVisible();
  await expect(page.getByRole("button", { name: /4625/ })).toBeVisible();
  await page.getByRole("button", { name: "Reports", exact: false }).click();
  await expect(page.getByRole("heading", { name: "Export report", exact: true })).toBeVisible();
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: /Export JSON/ }).click();
  const report = JSON.parse(await readFile(await (await downloading).path(), "utf8"));
  expect(report.events).toHaveLength(7);
  expect(report.parse.parsed_events).toBe(7);
  expect(report.parse.skipped_records).toBe(0);
  expect(report.source_info.sha256).toBe("50c87926d2dfed9776906ffbcc77e61577940910a71fb1c1871860a4e2213456");
});
