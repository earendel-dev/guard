import { test, expect } from "@playwright/test";

test("a signed application update is selected only after reviewing its exact package", async ({ page }) => {
  await page.addInitScript(() => {
    let picked = false;
    (window as any).selectionCalls = [];
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE" }),
      ApplicationUpdatesEnabled: async () => true,
      StageApplicationUpdate: async () => {
        if (!picked) {
          picked = true;
          throw Error("Invalid package signature");
        }
        return { version: "1.0-alpha", sequence: "9007199254740993", manifest_sha256: "d".repeat(64) };
      },
      SelectApplicationUpdate: async (...args: string[]) => {
        (window as any).selectionCalls.push(args);
      },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  const updates = page.getByRole("region", { name: "Guard updates" });
  const choose = updates.getByRole("button", { name: "Choose update folder" });
  const select = updates.getByRole("button", { name: "Use on next launch" });
  await expect(select).toHaveCount(0);
  await choose.click();
  await expect(updates.getByRole("alert")).toContainText("Invalid package signature");
  await expect(select).toHaveCount(0);
  await choose.click();
  await expect(updates.getByRole("status")).toContainText("1.0-alpha");
  expect(await page.evaluate(() => (window as any).selectionCalls)).toEqual([]);
  await select.click();
  await expect(updates.getByRole("status")).toContainText("Update selected.");
  expect(await page.evaluate(() => (window as any).selectionCalls)).toEqual([["9007199254740993", "d".repeat(64)]]);
});
