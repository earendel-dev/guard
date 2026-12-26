import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`readiness ${language} checks explicitly, preserves errors and keeps file evidence passive`, async ({
    page,
  }) => {
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      localStorage.setItem(
        "theme",
        language === "en" ? "white" : language === "ru" ? "black" : "gray",
      );
      (window as any).readyCalls = [];
      (window as any).readyFailure = false;
      (window as any).maintenanceUnavailable = false;
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({ running: false, progress: "IDLE" }),
            Readiness: async (...args: any[]) => {
              (window as any).readyCalls.push(args);
              if ((window as any).readyFailure)
                throw Error("synthetic unreadable configuration");
              return {
                checked_at: "2026-11-27T12:00:00Z",
                platform: "linux/amd64",
                integrity_blocked: false,
                executed: false,
                maintenance: (window as any).maintenanceUnavailable
                  ? { status: "UNAVAILABLE" }
                  : {
                      status: "REPORTED",
                      checked_at: "2026-11-27T11:30:00Z",
                      results: [
                        {
                          id: "adb_engine",
                          status: "UP_TO_DATE",
                          release_state: "REVIEW_REQUIRED",
                          latest: "v37.0.99",
                        },
                        { id: "clamav_data", status: "UPDATE_FAILED" },
                        { id: "ioc_data", status: "NO_APPROVED_REMOTE" },
                        { id: "yara_family_rules", status: "NOT_ENROLLED" },
                        { id: "androidqf_engine", status: "UP_TO_DATE" },
                      ],
                    },
                engines: [
                  {
                    id: "adb",
                    state: "FILES_VERIFIED",
                    reason: "FILES_ONLY",
                    files: [
                      {
                        role: "RUNTIME",
                        name: "AdbWinApi.dll",
                        status: "VERIFIED",
                        size: 10,
                      },
                    ],
                  },
                  {
                    id: "yara",
                    state: "BLOCKED",
                    reason: "REVIEW_FILES",
                    version: "<img src=x onerror=alert(1)>",
                    files: [
                      {
                        role: "DATABASE",
                        name: "inert.yar",
                        status: "INTEGRITY_FAILED",
                        size: 10,
                        expected_sha256: "0".repeat(64),
                        observed_sha256: "1".repeat(64),
                      },
                    ],
                  },
                  {
                    id: "disk-image-files",
                    state: "UNSUPPORTED",
                    reason: "LINUX_REQUIRED",
                    files: [],
                  },
                  {
                    id: "ioc",
                    state: "BLOCKED",
                    reason: "DATABASE_EXPIRED",
                    database_health: "EXPIRED",
                    files: [],
                  },
                  {
                    id: "androidqf-live",
                    state: "FILES_VERIFIED",
                    reason: "ANDROIDQF_READ_ONLY_METADATA",
                    metadata_modules: 12,
                    files: [],
                  },
                  {
                    id: "mvt",
                    state: "PARTIAL",
                    reason: "DATABASE_AGED",
                    database_health: "STALE",
                    catalog: {
                      indicator_date: "2022-06-23",
                      latest_indicator_date: "2026-12-03",
                      catalog_review_date: "2026-12-13",
                      catalog_collections: 20,
                      catalog_matched_at: "2026-12-18T01:47:39Z",
                    },
                    files: [],
                  },
                  {
                    id: "yara-x",
                    state: "NOT_IMPLEMENTED",
                    reason: "NOT_IMPLEMENTED",
                    files: [],
                  },
                  {
                    id: "apk-signatures",
                    state: "FILES_VERIFIED",
                    reason: "FILES_ONLY",
                    version: "v2 / v3.0 / v3.1",
                    files: [],
                  },
                ],
              };
            },
          },
        },
      };
    }, language);
    await page.setViewportSize({ width: 960, height: 680 });
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.readiness, exact: true })
      .click();
    expect(await page.evaluate(() => (window as any).readyCalls)).toEqual([]);
    const checkReadiness = page.getByRole("button", {
      name: labels.readyCheck,
      exact: true,
    });
    await checkReadiness.focus();
    await expect(checkReadiness).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(
      page.getByText(labels.readySnapshot, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText(labels.readyDisclaimer, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText(labels.readyDatabaseExpired, { exact: true }),
    ).toBeVisible();
    await expect(page.getByText(labels.readyMetadataModules)).toContainText("12");
    await expect(page.getByText(labels.readyMatchAge)).toContainText("2026-12-18 01:47");
    await expect(page.getByText(labels.readyAged)).toBeVisible();
    const maintenance = page.getByRole("region", {
      name: labels.maintenanceHeading,
    });
    await expect(maintenance.locator("time")).toHaveAttribute(
      "datetime",
      "2026-11-27T11:30:00Z",
    );
    await expect(maintenance.getByRole("listitem")).toHaveCount(5);
    await expect(maintenance.getByRole("listitem").filter({ hasText: labels.readyQF }))
      .toContainText(labels.maintenanceCurrent);
    await expect(
      maintenance.getByText(labels.maintenanceReleaseReview, { exact: false }),
    ).toContainText("v37.0.99");
    await expect(
      maintenance.getByText(labels.maintenanceFailed, { exact: true }),
    ).toBeVisible();
    await expect(
      maintenance.getByText(labels.maintenanceOffline, { exact: true }),
    ).toBeVisible();
    await expect(
      maintenance.getByText(labels.maintenanceUnenrolled, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", {
        name: labels.readyApkSignatures,
        exact: true,
      }),
    ).toBeVisible();
    await expect(
      page.getByText("v2 / v3.0 / v3.1", { exact: true }),
    ).toBeVisible();
    const adb = page.locator("section.panel").filter({
      has: page.getByRole("heading", { name: labels.readyAdb, exact: true }),
    });
    await adb.locator("summary").click();
    const runtime = adb.locator(".readiness-file").filter({ hasText: "AdbWinApi.dll" });
    await expect(runtime.locator("strong")).toHaveText(labels.readyRuntime);
    await expect(runtime).toContainText(labels.readyVerified);
    const yara = page.locator("section.panel").filter({
      has: page.getByRole("heading", { name: labels.readyYara, exact: true }),
    });
    await yara.locator("summary").click();
    await expect(
      yara.getByText(labels.readyMismatch, { exact: false }),
    ).toBeVisible();
    await expect(yara.getByText("0".repeat(64), { exact: true })).toBeVisible();
    await expect(
      yara.getByText("<img src=x onerror=alert(1)>", { exact: true }),
    ).toBeVisible();
    await expect(page.locator("img")).toHaveCount(0);
    expect(await page.evaluate(() => (window as any).readyCalls)).toEqual([[]]);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (language === "fa") {
      await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
      await page.screenshot({
        path: "../work/readiness-fa.png",
        fullPage: true,
      });
    }
    await page.evaluate(() => {
      (window as any).readyFailure = true;
    });
    await page
      .getByRole("button", { name: labels.readyCheck, exact: true })
      .click();
    await expect(page.getByRole("alert")).toHaveText(labels.readyError);
    await expect(page.getByText("inert.yar", { exact: true })).toBeVisible();
    await expect(maintenance.getByRole("listitem")).toHaveCount(5);
    await page.evaluate(() => {
      (window as any).readyFailure = false;
      (window as any).maintenanceUnavailable = true;
    });
    await page
      .getByRole("button", { name: labels.readyCheck, exact: true })
      .click();
    await expect(
      maintenance.getByText(labels.maintenanceUnreadable, { exact: true }),
    ).toBeVisible();
    await expect(maintenance.getByRole("listitem")).toHaveCount(0);
  });
}

test("readiness without backend stays unavailable", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: en.readiness, exact: true }).click();
  await expect(
    page.getByRole("button", { name: en.readyCheck, exact: true }),
  ).toBeDisabled();
  await expect(page.getByText(en.configuration, { exact: true })).toBeVisible();
});
