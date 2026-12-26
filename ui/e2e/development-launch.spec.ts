import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`storage-only launch ${language} explains scope without device access`, async ({
    page,
  }) => {
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      (window as any).deviceCalls = 0;
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: "IDLE",
              workspace_mode: "STORAGE_ONLY",
            }),
            Devices: async () => {
              (window as any).deviceCalls++;
              throw Error("Unexpected device access");
            },
          },
        },
      };
    }, language);
    await page.goto("/");
    const scope = page.getByRole("region", {
      name: labels.storageWorkspaceTitle,
    });
    await expect(scope.getByText(labels.storageWorkspaceHelp)).toBeVisible();
    await scope
      .getByRole("button", { name: labels.evidence, exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: labels.backupPreserve, exact: true }),
    ).toBeDisabled();
    expect(await page.evaluate(() => (window as any).deviceCalls)).toBe(0);
    if (language === "fa")
      await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  });

  test(`configuration failure ${language} stays visible and passive`, async ({
    page,
  }) => {
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: "CONFIGURATION_REQUIRED",
              error: "<img src=x onerror=alert(1)> invalid operator JSON",
            }),
          },
        },
      };
    }, language);
    await page.goto("/");
    await expect(
      page.getByRole("alert").getByText(labels.launchConfigurationHelp),
    ).toBeVisible();
    await expect(
      page.getByText("<img src=x onerror=alert(1)> invalid operator JSON"),
    ).toBeVisible();
    await expect(page.locator("img[src=x]")).toHaveCount(0);
    await expect(
      page.getByText(labels.storageWorkspaceTitle, { exact: true }),
    ).toHaveCount(0);
  });
}
