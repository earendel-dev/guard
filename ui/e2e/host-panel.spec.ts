import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`host overview ${language} separates history, preserves refresh failures and keeps metadata passive`, async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript(
      ({ language }) => {
        localStorage.setItem("language", language);
        (window as any).hostCalls = 0;
        (window as any).hostFail = false;
        (window as any).go = {
          main: {
            Desktop: {
              Status: async () => ({
                running: false,
                progress: "FINISHED",
                report: {
                  case_id: "historical",
                  device: {},
                  host: {
                    trust: "UNKNOWN",
                    mode: "WSL2",
                    observed_at: "2026-01-01T00:00:00Z",
                    checks: [
                      {
                        id: "unavailable",
                        status: "NOT_AVAILABLE",
                        source: "/fixed/old",
                      },
                    ],
                  },
                  checks: [],
                  findings: [],
                  conclusion: "INCONCLUSIVE",
                  high_risk: false,
                  limitations: [],
                },
              }),
              Host: async () => {
                (window as any).hostCalls++;
                if ((window as any).hostFail)
                  throw Error("fixture refresh failure");
                return {
                  trust: "UNKNOWN",
                  mode: "WSL2",
                  observed_at: "2026-11-28T00:00:00Z",
                  checks: [
                    {
                      id: "kernel",
                      status: "OBSERVED",
                      source: "/fixed/kernel",
                      value: "<img src=x onerror=alert(1)>",
                    },
                    {
                      id: "secure_boot",
                      status: "UNKNOWN",
                      source: "NOT_IMPLEMENTED",
                    },
                  ],
                };
              },
            },
          },
        };
      },
      { language },
    );
    await page.goto("/");
    await page.getByRole("button", { name: labels.host, exact: true }).click();
    await expect(
      page.getByRole("heading", { name: labels.hostHistorical, exact: true }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).hostCalls)).toBe(0);
    await page
      .getByRole("button", { name: labels.assessHost, exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: labels.hostCurrent, exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText(labels.hostWSLWarning, { exact: true }),
    ).toBeVisible();
    await page.getByText(labels.hostValues, { exact: true }).click();
    await expect(
      page.getByText("<img src=x onerror=alert(1)>", { exact: true }),
    ).toBeVisible();
    await expect(page.locator("img")).toHaveCount(0);
    for (const theme of ["white", "black", "gray"]) {
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
      }, theme);
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    }
    await page
      .getByLabel(labels.hostFilter, { exact: true })
      .selectOption("UNKNOWN");
    await expect(
      page.getByRole("heading", { name: "kernel", exact: true }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("heading", { name: "secure_boot", exact: true }),
    ).toBeVisible();
    await page.getByLabel(labels.hostFilter, { exact: true }).selectOption("");
    await page
      .getByRole("searchbox", { name: labels.hostSearch })
      .fill("kernel");
    await expect(
      page.getByRole("heading", { name: "secure_boot", exact: true }),
    ).toHaveCount(0);
    await page.evaluate(() => {
      (window as any).hostFail = true;
    });
    await page
      .getByRole("button", { name: labels.assessHost, exact: true })
      .click();
    await expect(page.getByRole("alert")).toContainText(
      labels.hostRefreshFailed,
    );
    await expect(
      page.getByRole("heading", { name: "kernel", exact: true }),
    ).toBeVisible();
    if (language === "fa")
      await page.screenshot({
        path: "../work/host-overview-fa.png",
        fullPage: true,
      });
  });
}
