import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

const theme = (page: Page) => page.evaluate(() => document.documentElement.dataset.theme);

/** Text with less contrast against its background than WCAG AA asks (4.5, or 3 for large text). */
const lowContrast = (page: Page) =>
  page.evaluate(() => {
    const context = document.createElement("canvas").getContext("2d", { willReadFrequently: true })!;
    const rgba = (colour: string) => {
      context.clearRect(0, 0, 1, 1);
      context.fillStyle = colour;
      context.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = context.getImageData(0, 0, 1, 1).data;
      return [r, g, b, a / 255];
    };
    const over = (top: number[], under: number[]) => [
      ...[0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3])),
      1,
    ];
    const light = (colour: number[]) =>
      [0.2126, 0.7152, 0.0722].reduce((sum, weight, i) => {
        const value = colour[i] / 255;
        return sum + weight * (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
      }, 0);
    const found: string[] = [];
    for (const node of document.querySelectorAll<HTMLElement>("main *")) {
      const text = [...node.childNodes].filter((child) => child.nodeType === 3 && child.textContent?.trim());
      if (!text.length || !node.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
      if (node.closest(":disabled, [aria-hidden=true], .sr-only, option")) continue;
      const layers: number[][] = [];
      for (let current: Element | null = node; current; current = current.parentElement)
        layers.push(rgba(getComputedStyle(current).backgroundColor));
      const under = layers.reduceRight((below, layer) => over(layer, below), [255, 255, 255, 1]);
      const style = getComputedStyle(node);
      const [a, b] = [light(over(rgba(style.color), under)), light(under)];
      const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      const size = parseFloat(style.fontSize);
      const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
      if (ratio < (large ? 3 : 4.5))
        found.push(`${ratio.toFixed(2)} ${node.className} "${node.textContent?.slice(0, 30)}"`);
    }
    return [...new Set(found)];
  });

test("the interface follows the device until a theme is chosen, and remembers the choice", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/#settings");
  expect(await theme(page)).toBe("dark");
  await expect(page.getByRole("radio", { name: /^Follow device/ })).toBeChecked();
  await page.emulateMedia({ colorScheme: "light" });
  await expect.poll(() => theme(page)).toBe("light");

  await page.locator("label.preference-option").filter({ hasText: "Always dark" }).click();
  expect(await theme(page)).toBe("dark");
  await page.reload();
  expect(await theme(page)).toBe("dark");
  await expect(page.getByRole("radio", { name: /^Dark/ })).toBeChecked();

  await page.getByRole("button", { name: "Reset all preferences" }).click();
  await expect.poll(() => theme(page)).toBe("light");
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`all text is readable in the ${colorScheme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
    await page.goto("/#analysis");
    expect(await lowContrast(page), "start page").toEqual([]);
    await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
    await expect(page.getByRole("heading", { name: "Incident windows", exact: true })).toBeVisible();
    for (const workspace of ["analysis", "timeline", "hunting", "reports", "settings"]) {
      await page.goto(`/#${workspace}`);
      if (workspace === "reports") await expect(page.locator(".redaction-stats")).toBeVisible();
      await page.waitForTimeout(300); // transitions between colours
      expect(await lowContrast(page), workspace).toEqual([]);
    }
  });
}
