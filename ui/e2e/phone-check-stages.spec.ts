import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };

test("direct AndroidQF can switch Android vendors and requires consent for the active phone", async ({ page }) => {
  await page.addInitScript(() => {
    let report: unknown;
    const calls: unknown[][] = [];
    (window as any).androidqfCalls = calls;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE", androidqf_metadata: true, report }),
      Devices: async () => [
        { serial: "FIRST", description: "Android test device A", state: "device" },
        { serial: "SECOND", description: "Google Pixel", state: "device" },
      ],
      ApplePhonePresent: async () => false,
      CollectAndroidQFMetadata: async (...args: unknown[]) => {
        calls.push(args);
        report = { case_id: "androidqf-test", conclusion: "INCONCLUSIVE", device: {}, host: {}, checks: [], findings: [], limitations: [] };
        return "case";
      },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.quickCheck, exact: true }).click();
  const selection = page.getByLabel(en.selectDevice, { exact: true });
  const review = page.getByRole("button", { name: en.reviewPhoneCheck, exact: true });
  const dialog = page.getByRole("dialog", { name: en.confirmTitle });
  const action = dialog.getByRole("button", { name: en.androidqfMetadataAction, exact: true });
  const consent = dialog.getByLabel(en.androidqfMetadataConsent, { exact: true });
  await selection.selectOption("FIRST");
  await review.click();
  await dialog.getByText(en.phoneAdditionalCheck, { exact: true }).click();
  await expect(action).toBeDisabled();
  await consent.check();
  await dialog.getByRole("button", { name: en.back, exact: true }).click();
  await selection.selectOption("SECOND");
  await review.click();
  await dialog.getByText(en.phoneAdditionalCheck, { exact: true }).click();
  await expect(action).toBeDisabled();
  await consent.check();
  await action.click();
  await expect(page.getByRole("heading", { name: "Full report", exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).androidqfCalls)).toEqual([["SECOND", true]]);
});

test("one attached phone opens the check options without a device picker", async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE", androidqf_metadata: true }),
      Devices: async () => [{ serial: "ONLY", description: "Android test device B", state: "device" }],
      CollectAndroidQFMetadata: async () => { throw new Error("Unexpected collection"); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.quickCheck, exact: true }).click();
  const dialog = page.getByRole("dialog", { name: en.confirmTitle });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Android test device B");
  await expect(page.getByLabel(en.selectDevice, { exact: true })).toHaveCount(0);
  const direct = dialog.getByRole("button", { name: en.androidqfMetadataAction, exact: true, includeHidden: true });
  await expect(direct).toBeHidden();
  await dialog.getByText(en.phoneAdditionalCheck, { exact: true }).click();
  await expect(direct).toBeVisible();
  await expect(direct).toBeDisabled();
});

test("a blocked close shows a message while the check continues", async ({ page }) => {
  await page.addInitScript(() => {
    let running = true;
    Object.assign(window, {
      go: { main: { Desktop: { Status: async () => ({ running, progress: running ? "ANALYSIS" : "FINISHED" }) } } },
      runtime: { EventsOn: (name: string, handler: () => void) => {
        if (name === "close-blocked") window.addEventListener("native-close-blocked", handler);
        return () => window.removeEventListener("native-close-blocked", handler);
      } },
    });
    window.addEventListener("finish-test-check", () => { running = false; });
  });
  await page.goto("/");
  await expect(page.getByRole("button", { name: en.cancel, exact: true })).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new Event("native-close-blocked")));
  const notice = page.getByText(en.closeBlocked, { exact: true });
  await expect(notice).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new Event("finish-test-check")));
  await expect(notice).toBeHidden();
});

for (const phone of ["samsung", "other", "ios"] as const) {
  test(`the same check button leads to the correct backup action for ${phone}`, async ({ page }) => {
    await page.setViewportSize({ width: 720, height: 640 });
    await page.addInitScript((kind) => {
      const calls: unknown[][] = [];
      let report: unknown;
      (window as any).checkCalls = calls;
      const finishImport = async (...args: unknown[]) => {
        calls.push(args);
        return "fixture-copy";
      };
      (window as any).go = { main: { Desktop: {
        Devices: async () => kind === "ios" ? [] : [{ serial: "fixture", state: "device", description: "Test Android" }],
        ApplePhonePresent: async () => kind === "ios",
        Status: async () => ({ running: false, progress: report ? "FINISHED" : "IDLE", report, has_report: !!report }),
        Start: async (...args: unknown[]) => {
          calls.push(args);
          report = {
            case_id: "fixture-case", conclusion: "INCONCLUSIVE", high_risk: args[2],
            device: { serial: "fixture", manufacturer: kind === "samsung" ? "Samsung" : "DemoVendor" },
            host: {}, checks: [], findings: [], limitations: [],
          };
        },
        StartPhoneBackup: async (...args: unknown[]) => {
          calls.push(args);
          return kind === "ios" ? "UNAVAILABLE" : "OPENED";
        },
        ImportAndroidQF: finishImport,
        ImportSamsungBackup: finishImport,
        ImportIOSBackup: finishImport,
        OpenOfficialBackupGuide: async () => {},
      } } };
    }, phone);
    await page.goto("/");
    await page.getByRole("button", { name: "Check phone", exact: true }).click();
    if (phone !== "ios") {
      const dialog = page.getByRole("dialog");
      await dialog.getByLabel("I authorize read-only ADB").check();
      await dialog.getByRole("button", { name: "Start check", exact: true }).click();
      await expect(page.getByRole("heading", { name: "Full report", exact: true })).toBeVisible();
    } else {
      await expect(page.getByText("iPhone or iPad detected over USB.", { exact: false })).toBeVisible();
    }
    const observed = () => page.evaluate(() => (window as any).checkCalls);
    const initialCalls = phone === "ios" ? [] : [["fixture", true, false]];
    expect(await observed()).toEqual(initialCalls);
    await expect(page.getByText(en.quickFullRequired)).toBeVisible();
    await page.getByRole("button", { name: en.quickContinue }).click();
    const expected = phone === "other" ? initialCalls : [...initialCalls, [phone, true]];
    await expect.poll(observed).toEqual(expected);
    await expect(page.getByRole("button", { name: "Choose backup folder", exact: true })).toBeEnabled();
    if (phone === "ios") {
      await expect(page.getByRole("link", { name: "iPhone backup on Linux (MVT)" })).toBeVisible();
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    }
    await page.getByRole("button", { name: "Choose backup folder", exact: true }).click();
    await expect.poll(observed).toEqual([...expected, phone === "samsung" ? ["en", true] : ["en", true, false]]);
  });
}

test("the phone workflow ignores the saved MVT export option in the evidence vault", async ({ page }) => {
  await page.addInitScript(() => {
    const imports: string[] = [];
    (window as any).imports = imports;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE" }),
      Devices: async () => [],
      ApplePhonePresent: async () => true,
      StartPhoneBackup: async () => "OPENED",
      ImportIOSBackup: async () => { imports.push("apple"); return ""; },
      ImportIOSDecryptedBackup: async () => { imports.push("mvt"); return ""; },
    } } };
  });
  await page.goto("/");
  const evidence = page.getByRole("navigation").getByRole("button", { name: en.evidence });
  await evidence.click();
  await page.getByLabel(en.importIOSDecryptedCopy).check();
  await page.getByRole("navigation").getByRole("button", { name: en.dashboard }).click();
  await page.getByRole("button", { name: en.quickCheck, exact: true }).click();
  await page.getByRole("button", { name: en.quickContinue }).click();
  await page.getByRole("button", { name: en.quickOpenBackup }).click();
  const imports = () => page.evaluate(() => (window as any).imports);
  await expect.poll(imports).toEqual(["apple"]);
  await evidence.click();
  await page.getByLabel(en.analysisConsent).check();
  await page.getByRole("button", { name: en.iosAnalyzeFolder }).click();
  await expect.poll(imports).toEqual(["apple", "mvt"]);
});

for (const [language, locale] of Object.entries({ en, ru, zh, fa })) {
  test(`check options fit the minimum window and can be dismissed with the keyboard in ${language}`, async ({ page }) => {
    await page.setViewportSize({ width: 960, height: 680 });
    await page.addInitScript((lang) => {
      localStorage.setItem("language", lang);
      (window as any).go = { main: { Desktop: {
        Status: async () => ({ running: false, progress: "IDLE" }),
        Devices: async () => [{ serial: "A123", description: "Fixture", state: "device" }],
        Start: async () => { throw new Error("Unexpected check"); },
        StartExtended: async () => { throw new Error("Unexpected extended check"); },
        StartDeep: async () => { throw new Error("Unexpected APK check"); },
      } } };
    }, language);
    await page.goto("/");
    const check = page.getByRole("button", { name: locale.quickCheck, exact: true });
    await check.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: locale.confirmTitle });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("button", { name: locale.back })).toBeFocused();
    await expect(dialog.getByRole("button", { name: locale.quickStart })).toBeDisabled();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(960);
    expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze()).violations).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(check).toBeFocused();
  });
}

test("multiple phones require an explicit choice, and reopening resets Android consent", async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE" }),
      Devices: async () => [
        { serial: "FIRST", description: "Same model", state: "device" },
        { serial: "SECOND", description: "Same model", state: "device" },
        { serial: "LOCKED", state: "unauthorized" },
      ],
      ApplePhonePresent: async () => true,
      Start: async () => { throw new Error("Unexpected check"); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.quickCheck, exact: true }).click();
  const select = page.getByLabel(en.selectDevice, { exact: true });
  const review = page.getByRole("button", { name: en.reviewPhoneCheck, exact: true });
  await expect(review).toBeDisabled();
  await expect(select.getByRole("option", { name: /LOCKED/ })).toHaveCount(0);
  await select.selectOption("SECOND");
  await review.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("SECOND");
  await dialog.getByLabel(en.consent).check();
  await dialog.getByRole("button", { name: en.back }).click();
  await expect(review).toBeFocused();
  await select.selectOption("FIRST");
  await review.click();
  await expect(dialog).toContainText("FIRST");
  await expect(dialog.getByLabel(en.consent)).not.toBeChecked();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: en.checkAppleBackup }).click();
  await expect(page.getByText(en.quickAppleDetected, { exact: false })).toBeVisible();
});

test("a discovery failure is visible and a fresh search can find the phone", async ({ page }) => {
  await page.addInitScript(() => {
    let attempts = 0;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE" }),
      Devices: async () => {
        if (attempts++ === 0) throw new Error("Test transport unavailable");
        return [{ serial: "A123", state: "device" }];
      },
    } } };
  });
  await page.goto("/");
  const check = page.getByRole("button", { name: en.quickCheck, exact: true });
  await check.click();
  await expect(page.getByRole("alert")).toContainText("Test transport unavailable");
  await check.click();
  await expect(page.getByRole("dialog")).toContainText("A123");
});
