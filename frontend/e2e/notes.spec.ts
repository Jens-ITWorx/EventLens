import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";

const notes = (page: Page) => page.getByLabel("Investigation notes");

async function openDemo(page: Page) {
  await page.goto("/#analysis");
  await page.getByRole("button", { name: /demo/i }).first().click();
  await expect(page.locator('.ledger-cell[data-metric="events"]')).toBeVisible();
}

test("notes can be written next to the evidence and leaving the page asks first", async ({ page }) => {
  await openDemo(page);
  await page.getByRole("button", { name: "Timeline", exact: true }).click();
  await page.getByRole("button", { name: "Notes", exact: true }).click();
  await notes(page).fill("Ask the owner of this PC");
  await expect(page.locator(".notes-field small")).toContainText("24 of 20,000");

  let asked = 0;
  page.on("dialog", async (dialog) => {
    if (dialog.type() === "beforeunload") asked += 1;
    await dialog.accept();
  });
  await page.getByRole("button", { name: "Reports", exact: true }).click();
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Save investigation" }).click();
  await downloading;
  await page.getByText("Investigation notes").click();
  await notes(page).fill("Changed after saving");
  await page.reload();
  expect(asked, "unsaved notes").toBe(1);

  await openDemo(page);
  await page.reload();
  expect(asked, "nothing to lose").toBe(1);
});

test("notes written while a log is loading are not discarded", async ({ page }) => {
  await openDemo(page);
  let answer = () => {};
  const wait = new Promise<void>((resolve) => (answer = resolve));
  await page.route("**/api/demo", async (route) => {
    await wait;
    await route.continue();
  });
  await page.getByRole("button", { name: "Quick actions" }).waitFor();
  await page.getByRole("button", { name: /demo/i }).first().click();
  await page.getByRole("button", { name: "Notes", exact: true }).click();
  await notes(page).fill("Important finding");
  answer();
  await expect(page.getByRole("dialog")).toContainText("while it was loading");
  await page.getByRole("button", { name: "Keep the current one" }).click();
  await expect(notes(page)).toHaveValue("Important finding");
});

test("resuming keeps a selected event that is not a problem", async ({ page }) => {
  await openDemo(page);
  await page.getByRole("button", { name: "Hunting", exact: true }).click();
  // Not a warning or an error, and not evidence of an incident.
  await page.locator(".hunting-result", { hasText: "Network connection established" }).click();
  const heading = page.locator("#selected-evidence-heading");
  const selected = await heading.innerText();
  await page.getByRole("button", { name: "Reports", exact: true }).click();
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Save investigation" }).click();
  const buffer = await readFile(await (await downloading).path());
  await page.reload();
  await page
    .locator('input[type="file"]')
    .setInputFiles({ name: "case.eventlens", mimeType: "application/octet-stream", buffer });
  await expect(page.getByText("Saved investigation", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Timeline", exact: true }).click();
  await expect(heading).toHaveText(selected);
});
