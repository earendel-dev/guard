import { test, expect } from "@playwright/test";

test("extended acquisition requires its own consent and dispatches to the native method", async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).__extendedCalls = [];
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE", report: null }),
      Devices: async () => [{ serial: "FIXTURE", state: "device", description: "Synthetic" }],
      Start: async () => { throw Error("unexpected basic dispatch"); },
      StartExtended: async (...args: unknown[]) => { (window as any).__extendedCalls.push(args); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Check phone", exact: true }).click();
  const dialog = page.getByRole("dialog");
  const extra = dialog.getByLabel("I also authorize collection");
  const start = dialog.getByRole("button", { name: "Start check" });
  await expect(extra).not.toBeChecked();
  await extra.check();
  await expect(start).toBeDisabled();
  await dialog.getByLabel("I authorize read-only ADB").check();
  await start.click();
  await expect.poll(() => page.evaluate(() => (window as any).__extendedCalls)).toEqual([["FIXTURE", true, true, false]]);
});
