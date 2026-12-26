import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`open historical report ${language} preserves block and handles cancelled selection`, async ({
    page,
  }) => {
    await page.addInitScript(
      ({ language }) => {
        localStorage.setItem("language", language);
        let opened = false;
        (window as any).openCalls = [];
        (window as any).outcome = "success";
        (window as any).go = {
          main: {
            Desktop: {
              Status: async () => ({
                running: false,
                progress: "RUNTIME_REVIEW_REQUIRED",
                integrity_blocked: true,
                report: opened
                  ? {
                      case_id: "historical",
                      device: {},
                      host: { trust: "UNKNOWN" },
                      checks: [],
                      findings: [],
                      conclusion: "INCONCLUSIVE",
                      high_risk: false,
                      limitations: ["Historical assessment only"],
                    }
                  : null,
              }),
              OpenSavedCase: async (...args: any[]) => {
                (window as any).openCalls.push(args);
                if ((window as any).outcome === "error")
                  throw Error("wrong owner key");
                if ((window as any).outcome === "cancel") return "";
                opened = true;
                return "historical";
              },
              Devices: async () => {
                throw Error("No device access");
              },
              Export: async () => "complete.zip",
            },
          },
        };
      },
      { language },
    );
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.evidence, exact: true })
      .click();
    const open = page.getByRole("button", {
      name: labels.savedCaseOpen,
      exact: true,
    });
    await expect(open).toBeEnabled();
    await open.click();
    await expect(
      page.getByText(labels.savedCaseOpened, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: labels.export, exact: false }),
    ).toBeEnabled();
    expect(await page.evaluate(() => (window as any).openCalls)).toEqual([
      [language],
    ]);
    await page.evaluate(() => {
      (window as any).outcome = "cancel";
    });
    await open.click();
    await expect(
      page.getByText(labels.savedCaseOpened, { exact: true }),
    ).toHaveCount(0);
    await page.evaluate(() => {
      (window as any).outcome = "error";
    });
    await open.click();
    await expect(
      page.getByText("Error: wrong owner key", { exact: true }),
    ).toBeVisible();
    await page
      .getByRole("button", { name: labels.fullReport, exact: true })
      .click();
    await expect(
      page.getByText("Historical assessment only", { exact: true }),
    ).toBeVisible();
  });
}
