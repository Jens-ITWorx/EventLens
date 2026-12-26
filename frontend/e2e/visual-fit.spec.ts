import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";

/** Text that is cut off: wider or taller than the box that hides it. */
const clipped = (locator: Locator) =>
  locator.evaluateAll((nodes) =>
    nodes
      .filter((node) => node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 2)
      .map((node) => node.textContent),
  );

async function openDemo(page: Page, width: number, height: number) {
  await page.setViewportSize({ width, height });
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Incident windows", exact: true })).toBeVisible();
}

for (const [width, height] of [
  [390, 844],
  [820, 1100],
  [1440, 900],
]) {
  test(`content fits at ${width}px`, async ({ page }) => {
    await openDemo(page, width, height);
    // The program name comes last in a crash title, so cutting the title off hides what crashed.
    expect(await clipped(page.locator(".register-title :is(strong, .register-overlap)"))).toEqual([]);

    await page.goto("/#hunting");
    await expect(page.locator(".hunting-result").first()).toBeVisible();
    expect(await clipped(page.locator(".result-main > span"))).toEqual([]);

    await page.goto("/#reports");
    const stats = page.locator(".redaction-stats");
    await expect(stats).toBeVisible();
    const empty = await stats.evaluate((grid) => {
      const area = (node: Element) => node.getBoundingClientRect().width * node.getBoundingClientRect().height;
      return 1 - [...grid.children].reduce((sum, tile) => sum + area(tile), 0) / area(grid);
    });
    expect(empty, "part of the redaction grid without a tile").toBeLessThan(0.05);

    await page.goto("/#settings");
    await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
    expect(await clipped(page.locator(".preferences-context :is(b, small)"))).toEqual([]);
    const hint = await page.locator(".shortcut-hint").boundingBox();
    expect(Math.min(hint!.width, hint!.height)).toBeGreaterThanOrEqual(24);
  });
}

test("evidence tabs and the search hint fit on a phone", async ({ page }) => {
  await openDemo(page, 360, 800);
  await page.goto("/#hunting");
  const search = page.getByRole("textbox").first();
  await expect(search).toBeVisible();
  const spare = await search.evaluate((input: HTMLInputElement) => {
    const style = getComputedStyle(input);
    const context = document.createElement("canvas").getContext("2d")!;
    context.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    const room = input.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    return room - context.measureText(input.placeholder).width;
  });
  expect(spare).toBeGreaterThanOrEqual(0);

  await page.locator(".event-row, .result-row, [role=listitem] button").first().click();
  const tops = await page
    .getByRole("tablist", { name: "Evidence views" })
    .getByRole("tab")
    .evaluateAll((tabs) => tabs.map((tab) => Math.round(tab.getBoundingClientRect().top)));
  expect(new Set(tops).size, "rows used by the evidence tabs").toBe(1);
});
