import { expect, test, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
async function demo(page: Page, view = "analysis") {
  await page.goto("/#" + view);
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await expect(page.getByText("bundled-demo", { exact: true })).toBeVisible();
}

test("campaign focus contains both windows, and resetting removes focus", async ({ page }) => {
  await demo(page);
  await page.locator(".campaign-expand").first().click();
  await expect(page.locator(".campaign-children button:visible")).toHaveCount(2);
  await page.locator(".campaign-row").first().click();
  await expect(page.locator(".result-count")).toHaveText("5 of 19 visible");
  await expect(page.locator(".event-row")).toHaveCount(5);
  await page.locator(".filter-toolbar .reset-button").click();
  await expect(page.locator(".result-count")).toHaveText("11 of 19 visible");
  await expect(page.getByRole("button", { name: "Stop focus" })).toHaveCount(0);
});

test("automatic selection and incident attribution follow each other", async ({ page }) => {
  await demo(page, "timeline");
  const selected = page.locator(".incident-context option:checked");
  await expect(selected).toContainText("Service failure recorded");
  await page.getByLabel("Search normalized evidence").fill("DNS name resolution");
  await expect(selected).toContainText("DNS timeout recorded");
  await page.getByRole("button", { name: "Focus incident" }).click();
  await page.locator(".incident-context select").selectOption("");
  await expect(selected).toHaveText("No incident selected");
  await expect(page.getByRole("button", { name: "Stop focus" })).toHaveCount(0);
  await page.locator(".filter-toolbar .reset-button").click();
  await page
    .locator(".filter-toolbar select")
    .filter({ has: page.locator('option[value="failure"]') })
    .selectOption("failure");
  await expect(page.locator(".result-count")).toHaveText("8 of 19 visible");
  await expect(page.locator(".event-row").first()).toContainText(/failure/i);
});

test("system preference survives a reset, and all mobile destinations fit", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/#settings");
  await page.getByRole("button", { name: "Reset all preferences" }).click();
  await expect(page.locator("main")).toHaveAttribute("data-motion", "off");
  for (const tab of await page.getByRole("navigation").getByRole("button").all())
    await expect(tab).toBeInViewport({ ratio: 1 });
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await expect(page.locator("main")).toHaveAttribute("data-motion", "on");
});

test("replace and clear retain the file until explicitly accepted", async ({ page }) => {
  const fixture = process.env.EVENTLENS_EVTX_FIXTURE;
  test.skip(!fixture, "Requires the CI EVTX sample");
  await page.goto("/#settings");
  await page.locator("input[type=file]").setInputFiles(fixture!);
  await expect(page.locator('.ledger-cell[data-metric="events"]')).toContainText("7", { timeout: 30000 });
  await page.getByRole("button", { name: "Load demo" }).click();
  await page.getByRole("dialog").getByText("Cancel").click();
  await expect(page.locator('.ledger-cell[data-metric="events"]')).toContainText("7");
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await page.getByRole("button", { name: "Clear investigation" }).click();
  await page.getByRole("dialog").getByText("Clear investigation", { exact: true }).click();
  await expect(page.getByRole("heading", { name: "Open an event log to see what happened" })).toBeVisible();
  await expect(page.locator(".event-row")).toHaveCount(0);
});

test("campaign export includes five events with complete links", async ({ page }) => {
  await demo(page);
  await page.locator(".campaign-row").first().click();
  await expect(page.locator(".result-count")).toHaveText("5 of 19 visible");
  await page.getByRole("button", { name: "Reports", exact: true }).click();
  await page.locator('select:has(option[value="campaign"])').selectOption("campaign");
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON", exact: true }).click();
  const artifact = JSON.parse(await readFile(await (await downloading).path(), "utf8"));
  expect(artifact.events).toHaveLength(5);
  expect(artifact.incidents).toHaveLength(2);
  expect(artifact.campaigns).toHaveLength(1);
  expect(artifact.campaigns[0].incident_ids.sort()).toEqual(artifact.incidents.map((i: { id: string }) => i.id).sort());
});

test("zoom opens the exact interval, including informational records", async ({ page }) => {
  await demo(page);
  await page.getByRole("button", { name: "Select range", exact: true }).click();
  await page.getByLabel("Through").selectOption("0");
  await page.getByRole("button", { name: "Zoom in Timeline" }).click();
  await expect(page.locator(".result-count")).toHaveText("2 of 19 visible");
  await expect(page.locator(".event-row")).toHaveCount(2);
  await page.locator(".filter-chips button").first().click();
  await expect(page.locator(".result-count")).toHaveText("19 of 19 visible");
});
test("bookmark comparison survives workspace navigation without persisting evidence", async ({ page }) => {
  await demo(page, "timeline");
  await page.locator(".evidence-bookmark").click();
  await page.getByRole("button", { name: "Next evidence", exact: true }).click();
  await page.locator(".evidence-bookmark").click();
  await page.keyboard.press("Control+k");
  await page.getByRole("button", { name: "Compare bookmarks", exact: true }).click();
  const comparison = page.getByRole("dialog");
  await expect(comparison).toContainText("7031");
  await expect(comparison).toContainText("1014");
  await page.keyboard.press("Escape");
  await page.getByLabel("Bookmarks only").check();
  await expect(page.locator(".result-count")).toHaveText("2 of 19 visible");
  await page.getByRole("button", { name: "Load demo", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Replace investigation" }).click();
  await expect(page.getByText("Bookmarks only (0)", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain("bookmarks");
});
test("mobile filters and inspector leave room for evidence", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await demo(page, "timeline");
  await expect(page.locator(".event-row").first()).toBeInViewport({ ratio: 1 });
  await page.getByRole("button", { name: "Show filters" }).click();
  await page.getByLabel("Filter by audit outcome").selectOption("failure");
  await expect(page.locator(".result-count")).toHaveText("8 of 19 visible");
  await page.getByRole("button", { name: "Hide filters" }).click();
  await page.locator(".event-row").first().click();
  await page.getByRole("button", { name: "Expand details" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Back to list" }).click();
  await expect(page.locator(".event-row.active")).toBeInViewport();
});

test("hunting combines event IDs and constrains matches to the named field", async ({ page }) => {
  await demo(page, "hunting");
  await page.getByLabel("Hunting event ID").fill("1014, 7031");
  await expect(page.locator(".hunting-result")).toHaveCount(2);
  await page.getByLabel("Hunting event ID").fill("4625");
  await page.locator(".advanced-hunt summary").click();
  await page.getByLabel("Field name").fill("TargetUserName");
  await page.getByLabel("Value contains").fill("svc-backup");
  await expect(page.locator(".hunting-result")).toHaveCount(5);
  await page.getByLabel("Field name").fill("IpAddress");
  await expect(page.locator(".hunting-result")).toHaveCount(0);
});
