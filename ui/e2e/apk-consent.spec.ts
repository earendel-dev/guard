import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };

test("APK acquisition requires both consents and uses the deep native entry point", async ({ page }) => {
  await page.addInitScript(() => {
    const calls: unknown[][] = [];
    (window as any).__deepCalls = calls;
    (window as any).go = { main: { Desktop: {
      Status: async () => calls.length
        ? { running: true, progress: "ACQUISITION_APK", apk_package_number: 2, apk_package_total: 7, report: null }
        : { running: false, progress: "IDLE", report: null },
      Devices: async () => [{ serial: "FIXTURE", state: "device", description: "Synthetic" }],
      Start: async () => { throw Error("unexpected basic dispatch"); },
      StartExtended: async () => { throw Error("unexpected metadata dispatch"); },
      StartDeep: async (...args: unknown[]) => { calls.push(args); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Check phone", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("FIXTURE");
  const extra = dialog.getByLabel("I also authorize collection");
  const apk = dialog.getByLabel(en.apkConsent, { exact: true });
  await expect(apk).toBeDisabled();
  await extra.check();
  await apk.check();
  await extra.uncheck();
  await expect(apk).not.toBeChecked();
  await extra.check();
  await apk.check();
  await dialog.getByLabel("I authorize read-only ADB").check();
  await dialog.getByRole("button", { name: "Start check" }).click();
  await expect.poll(() => page.evaluate(() => (window as any).__deepCalls)).toEqual([["FIXTURE", true, true, true, false]]);
  await expect(page.getByRole("status").filter({ hasText: "Checking app package 2 of 7…" })).toBeVisible();
});
