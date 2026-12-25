import { expect, test } from "@playwright/test";

function largeAnalysis(count: number) {
  return {
    source: "synthetic-large.evtx",
    events: Array.from({ length: count }, (_, index) => ({
      id: String(index),
      timestamp: "2026-09-09T10:00:00Z",
      timestamp_source: "event",
      timestamp_valid: true,
      provider: "Synthetic Provider",
      event_id: index,
      level: "warning",
      channel: "Application",
      computer: "TEST-PC",
      category: "other",
      summary: `Synthetic event ${index}`,
      fields: { message: `Synthetic event ${index}` },
    })),
    incidents: [],
  };
}

test("large timelines virtualize DOM rows and keep search usable", async ({ page }) => {
  const analysis = largeAnalysis(10_000);
  await page.route("**/api/demo", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(analysis) }),
  );
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await expect(page.getByText("10,000", { exact: false }).first()).toBeVisible();
  expect(await page.locator(".event-row").count()).toBeLessThan(80);
  await page.getByRole("button", { name: "Timeline", exact: false }).click();
  await page.getByRole("textbox", { name: "Search normalized evidence" }).fill("Synthetic event 9999");
  await expect(page.locator(".event-row")).toHaveCount(1);
  await expect(page.locator(".event-row").first()).toContainText("9999");
});

test("a burst of 5000 linked events only renders visible related rows", async ({ page }) => {
  const source = largeAnalysis(5000);
  const incident = {
    id: "cluster",
    rule_id: "windows.generic.attention",
    title: "Repeated warnings",
    category: "other",
    severity: "warning",
    reasons: ["Repeated warnings"],
    start: source.events[0].timestamp,
    end: source.events[0].timestamp,
    original_count: 5000,
    compressed_count: 1,
    evidence_event_ids: source.events.map((event) => event.id),
  };
  await page.route("**/api/demo", (route) => route.fulfill({ json: { ...source, incidents: [incident] } }));
  await page.goto("/#timeline");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await page.getByRole("tab", { name: /^Related/ }).click();
  const rows = page.locator(".related-event");
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeLessThan(80);
});
