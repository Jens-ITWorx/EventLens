import { expect, test } from "@playwright/test";

test("severity lens, ledger and spine stay arithmetically consistent", async ({ page }) => {
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  const ledgerTotal = Number(await page.locator('.ledger-cell[data-metric="incidents"] strong').innerText());
  const lens = page.getByRole("group", { name: "Severity lens" });
  const count = async (name: string) =>
    Number(
      await lens
        .getByRole("button", { name: new RegExp(`^${name}`) })
        .locator("b")
        .innerText(),
    );
  expect(await count("All")).toBe(ledgerTotal);
  expect((await count("High")) + (await count("Medium")) + (await count("Info"))).toBe(ledgerTotal);

  // Every standalone window in the register has exactly one bracket on the spine.
  const rows = page.getByRole("list", { name: "Incident windows" }).getByRole("listitem");
  await expect(page.locator(".spine-window")).toHaveCount(await rows.count());

  await lens.getByRole("button", { name: /^High/ }).click();
  await expect(lens.getByRole("button", { name: /^High/ })).toHaveAttribute("aria-pressed", "true");
  await expect(rows).toHaveCount(await count("High"));
  await expect(page.locator(".spine-window.dimmed")).toHaveCount(ledgerTotal - 2 - (await count("High")));
});

test("motion switch really stops ambient animation and persists", async ({ page }) => {
  await page.goto("/#analysis");
  const shell = page.locator(".event-app-shell");
  await expect(shell).toHaveAttribute("data-motion", "on");
  const running = () =>
    page.evaluate(() => document.getAnimations().filter((animation) => animation.playState === "running").length);
  expect(await running()).toBeGreaterThan(0);
  await page.keyboard.press("m");
  await expect(shell).toHaveAttribute("data-motion", "off");
  await expect.poll(running).toBe(0);
  await page.reload();
  await expect(shell).toHaveAttribute("data-motion", "off");
  await page.keyboard.press("m");
  await expect(shell).toHaveAttribute("data-motion", "on");
});

test("keyboard shortcuts switch workspaces and Esc closes overlays and notices", async ({ page }) => {
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  // "/" needs the search field, which Timeline only shows once there is an analysis.
  await expect(page.locator(".ledger-cell").first()).toBeVisible();
  await page.keyboard.press("2");
  await expect(page).toHaveURL(/#timeline$/);
  await page.keyboard.press("/");
  await expect(page.getByRole("textbox", { name: "Search normalized evidence" })).toBeFocused();
  await page.getByRole("textbox", { name: "Search normalized evidence" }).blur();
  await page.keyboard.press("?");
  await expect(page.getByRole("dialog", { name: "Shortcuts" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Shortcuts" })).toHaveCount(0);
  await page
    .locator("input[type=file]")
    .setInputFiles({ name: "invalid.txt", mimeType: "text/plain", buffer: Buffer.from("invalid") });
  await expect(page.getByRole("alert")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("presentation mode raises contrast without changing the data", async ({ page }) => {
  await page.goto("/#settings");
  await page.getByRole("switch", { name: "Presentation mode" }).press("Space");
  await expect(page.locator(".event-app-shell")).toHaveAttribute("data-presentation", "on");
  const ink = await page.evaluate(() =>
    getComputedStyle(document.querySelector(".event-app-shell")!).getPropertyValue("--ink").trim(),
  );
  expect(ink).toMatch(/^#0{3,6}$/);
});

test("ledger cells open exactly the set they count", async ({ page }) => {
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  const attention = Number(await page.locator('.ledger-cell[data-metric="attention"] strong').innerText());
  await page.locator('.ledger-cell[data-metric="attention"]').click();
  await expect(page).toHaveURL(/#timeline$/);
  await expect(page.locator(".filter-toolbar")).toContainText(`${attention} of 19 visible`);
  await page.keyboard.press("1");
  await page.locator('.ledger-cell[data-metric="events"]').click();
  await expect(page.locator(".filter-toolbar")).toContainText("19 of 19 visible");
});

test("the spine is one tab stop, arrows move along time, and a jump to Timeline keeps focus", async ({ page }) => {
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  const tabbable = page.locator(".spine-lanes [tabindex='0']");
  await expect(tabbable).toHaveCount(1);
  await tabbable.focus();
  const first = await page.evaluate(() => document.activeElement?.getAttribute("aria-label"));
  await page.keyboard.press("ArrowRight");
  const second = await page.evaluate(() => document.activeElement?.getAttribute("aria-label"));
  expect(second).not.toBe(first);
  await expect(page.locator(".spine-lanes [tabindex='0']")).toHaveCount(1);
  await page.locator(".register-row").nth(1).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#timeline$/);
  await expect(page.locator(".event-row.active")).toBeFocused();
});

test("the shortcuts dialog keeps keyboard focus inside", async ({ page }) => {
  await page.goto("/#analysis");
  await page.keyboard.press("?");
  const dialog = page.getByRole("dialog", { name: "Shortcuts" });
  await expect(dialog).toBeVisible();
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => Boolean(document.activeElement?.closest('[role="dialog"]')))).toBe(true);
  }
});

test("hundreds of windows collapse into a density row instead of unreadable brackets", async ({ page }) => {
  const events = Array.from({ length: 400 }, (_, i) => ({
    id: `e${i}`,
    timestamp: new Date(Date.UTC(2026, 8, 1) + i * 60_000).toISOString(),
    timestamp_source: "event",
    timestamp_valid: true,
    provider: "Synthetic",
    event_id: 4625,
    level: "warning",
    channel: "Security",
    computer: "TEST-PC",
    category: "authentication",
    summary: `Synthetic failure ${i}`,
    fields: {},
  }));
  const incidents = events.slice(0, 200).map((event, i) => ({
    id: `i${i}`,
    rule_id: "synthetic.rule",
    start: event.timestamp,
    end: event.timestamp,
    title: `Synthetic window ${i}`,
    category: "authentication",
    severity: i % 10 === 0 ? "critical" : "warning",
    reasons: ["Synthetic"],
    evidence_event_ids: [event.id],
    original_count: 1,
    compressed_count: 1,
  }));
  await page.route("**/api/demo", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ source: "dense.evtx", events, incidents }),
    }),
  );
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await expect(page.locator(".spine-density")).toBeVisible();
  await expect(page.locator(".spine-window")).toHaveCount(0);
  await expect(page.getByText("200 standalone windows are summarised per interval")).toBeVisible();
});
