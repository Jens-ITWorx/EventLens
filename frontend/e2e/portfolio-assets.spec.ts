import { expect, test } from "@playwright/test";
import type { Page, TestInfo } from "@playwright/test";

/** The README images are only replaced on request; an ordinary run must not change tracked files. */
function capture(page: Page, testInfo: TestInfo, name: string) {
  const path = process.env.EVENTLENS_UPDATE_ASSETS === "1" ? `../docs/assets/${name}` : testInfo.outputPath(name);
  return page.screenshot({ path });
}

test("capture deterministic portfolio views", async ({ page }, testInfo) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Incident windows", exact: true })).toBeVisible();
  await capture(page, testInfo, "eventlens-demo-overview.png");

  await page.getByText("Service failure recorded", { exact: true }).click();
  await expect(page.getByRole("heading", { name: "Event timeline", exact: true })).toBeVisible();
  await capture(page, testInfo, "eventlens-timeline-evidence.png");

  await page.getByRole("button", { name: "Stop focus", exact: true }).click();
  await page.getByRole("textbox", { name: "Search normalized evidence" }).fill("DNS name resolution");
  await expect(page.locator(".event-row")).toHaveCount(1);
  await capture(page, testInfo, "eventlens-filter-search.png");

  await page.getByRole("button", { name: "Hunting", exact: false }).click();
  await expect(page.getByRole("heading", { name: "Hunting", exact: true })).toBeVisible();
  await capture(page, testInfo, "eventlens-hunting.png");

  await page.getByRole("button", { name: "Reports", exact: false }).click();
  await expect(page.getByRole("heading", { name: "Export report", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Export JSON", exact: true })).toBeEnabled();
  await capture(page, testInfo, "eventlens-redaction-export.png");

  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Local data & privacy", exact: true })).toBeVisible();
  await capture(page, testInfo, "eventlens-settings.png");
});
