import { expect, test } from "@playwright/test";

const EVTX = { name: "a.evtx", mimeType: "application/octet-stream", buffer: Buffer.from("synthetic") };

test("an expired sign-in is recognised and offers a reload", async ({ page }) => {
  // A single sign-on proxy answers with a redirect to its own sign-in page on another origin.
  await page.route("**/api/*", (route) =>
    route.fulfill({ status: 302, headers: { location: "https://auth.example.test/start" } }),
  );
  await page.goto("/#analysis");
  await page.locator('input[type="file"]').setInputFiles(EVTX);
  await expect(page.getByText(/sign-in has expired/).first()).toBeVisible();
  await expect(page.getByText(/service is unavailable/)).toHaveCount(0);
  await page.evaluate(() => Object.assign(window, { beforeReload: true }));
  await page.getByRole("button", { name: "Reload page" }).first().click();
  await expect.poll(() => page.evaluate(() => "beforeReload" in window)).toBe(false);
});

for (const [workspace, row] of [
  ["Timeline", ".event-row"],
  ["Hunting", ".hunting-result"],
] as const) {
  test(`arrow keys move through the evidence in ${workspace}`, async ({ page }) => {
    await page.goto("/#analysis");
    await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
    await page.getByRole("button", { name: workspace, exact: true }).click();
    const rows = page.locator(row);
    await rows.first().click();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await expect(rows.nth(2)).toHaveAttribute("aria-current", "true");
    await expect(rows.nth(2)).toBeFocused();
    await page.keyboard.press("ArrowUp");
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press("Home");
    await expect(rows.first()).toBeFocused();
  });
}

test("arrow keys keep the focused row in view in a long list", async ({ page }) => {
  const events = Array.from({ length: 2_000 }, (_, index) => ({
    id: String(index),
    timestamp: "2026-09-09T10:00:00Z",
    timestamp_source: "event",
    timestamp_valid: true,
    provider: "Synthetic",
    event_id: index,
    level: "warning",
    category: "other",
    summary: `Event ${index}`,
  }));
  await page.route("**/api/demo", (route) => route.fulfill({ json: { source: "long.evtx", events, incidents: [] } }));
  await page.goto("/#timeline");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await page.locator(".event-row").first().click();
  await page.keyboard.press("End");
  await expect(page.locator(".event-row.active")).toContainText("Event 1999");
  await expect(page.locator(".event-row.active")).toBeFocused();
  await expect(page.locator(".event-row.active")).toBeInViewport();
});
