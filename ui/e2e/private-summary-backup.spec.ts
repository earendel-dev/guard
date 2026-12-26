import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("exports a selected case summary and requires consent for Samsung backup analysis", async ({
  page,
}) => {
  await page.setViewportSize({ width: 720, height: 640 });
  await page.addInitScript(() => {
    const calls: unknown[][] = [];
    let summaryAttempts = 0;
    (window as any).backupCalls = calls;
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running: false,
            progress: "FINISHED",
            case_path: "fixture",
            report: {
              case_id: "fixture-case",
              conclusion: "INCONCLUSIVE",
              high_risk: false,
              device: {},
              host: {},
              findings: [],
              limitations: [],
              checks: [],
            },
          }),
          Export: async () => {
            throw Error("Wrong exporter");
          },
          ExportAISummary: async (...args: unknown[]) => {
            calls.push(args);
            return ++summaryAttempts === 1 ? "" : "local.txt";
          },
          OpenOfficialBackupGuide: async (provider: string) => {
            calls.push([provider]);
          },
          StartPhoneBackup: async (provider: string, consent: boolean) => {
            calls.push(["create", provider, consent]);
            return provider === "ios" ? "OPENED" : "UNAVAILABLE";
          },
          InstallPhoneBackup: async (provider: string) => {
            calls.push(["install", provider]);
            return "UNAVAILABLE";
          },
          ImportSamsungBackup: async (...args: unknown[]) => {
            calls.push(args);
            return "fixture-case";
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  const save = page.getByRole("button", { name: "Save private-data-free TXT" });
  await save.focus();
  await page.keyboard.press("Enter");
  await expect(save).toBeEnabled();
  await expect(page.getByText("Analysis summary saved")).toHaveCount(0);
  await page.keyboard.press("Enter");
  await expect(page.getByText("Analysis summary saved")).toBeVisible();
  await page
    .getByRole("button", { name: "Evidence vault", exact: false })
    .click();
  await page
    .getByRole("button", { name: "Samsung backup instructions" })
    .click();
  await page.getByRole("button", { name: "iPhone backup on Linux (MVT)" }).click();
  await expect(page.getByText(/A Samsung import can contain up to 4,096 files/)).toBeVisible();
  const start = page.getByRole("button", {
    name: "Import Samsung backup folder",
  });
  await expect(start).toBeDisabled();
  const createSamsung = page.getByRole("button", { name: "Create Samsung backup" });
  const createIOS = page.getByRole("button", { name: "Create iPhone backup" });
  await expect(createSamsung).toBeDisabled();
  await expect(createIOS).toBeDisabled();
  await page
    .getByLabel("I have authorization from the original device owner")
    .check();
  await createSamsung.click();
  await expect(page.getByText(/vendor tool is unavailable/)).toBeVisible();
  await page.getByRole("button", { name: "Install or update Smart Switch" }).click();
  await expect(page.getByText(/Complete installation or update/)).toBeVisible();
  await createIOS.click();
  await expect(page.getByText(/vendor tool was opened/)).toBeVisible();
  await start.click();
  await expect(
    page.getByText("Samsung backup case saved. Check the report for coverage."),
  ).toBeVisible();
  expect(await page.evaluate(() => (window as any).backupCalls)).toEqual([
    ["en", "fixture-case"],
    ["en", "fixture-case"],
    ["samsung"],
    ["ios-linux"],
    ["create", "samsung", true],
    ["install", "samsung"],
    ["samsung-install"],
    ["create", "ios", true],
    ["en", true],
  ]);
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test("deletes only the selected imported phone backup after native confirmation", async ({ page }) => {
  await page.addInitScript(() => {
    let attempts = 0;
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running: false,
            progress: "FINISHED",
            has_report: attempts < 2,
            report: attempts < 2 ? {
              case_id: "backup-case",
              conclusion: "INCONCLUSIVE",
              high_risk: false,
              device: {},
              host: {},
              findings: [],
              limitations: [],
              checks: [],
              acquisition: {
                method: "SAVED_CAPTURE_IMPORT",
                saved: { format: "SAMSUNG_BACKUP", owner_consent: true, preserved_bytes: 1, preserved_files: 1, complete: true },
              },
            } : null,
          }),
          Export: async () => "",
          DeletePhoneBackup: async (language: string, id: string) => {
            if (language !== "en" || id !== "backup-case") throw Error("Wrong backup case");
            return ++attempts === 2;
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  const remove = page.getByRole("button", { name: "Delete Guard backup copy" });
  await remove.click();
  await expect(remove).toBeEnabled();
  await remove.click();
  await expect(page.getByText("The encrypted Guard copy and its local key were deleted.")).toBeVisible();
  await expect(remove).toHaveCount(0);
});
