import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`stored integrity stop ${language} survives reload and permits existing-case export`, async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript(
      ({ language }) => {
        localStorage.setItem("language", language);
        (window as any).persistence = "RECORDED_BLOCK";
        (window as any).latchCalls = [];
        (window as any).go = {
          main: {
            Desktop: {
              Status: async () => ({
                running: false,
                progress: "RUNTIME_REVIEW_REQUIRED",
                integrity_blocked: true,
                integrity_persistence: (window as any).persistence,
                has_report: false,
              }),
              Devices: async () => {
                (window as any).latchCalls.push([
                  "forbidden-device-enumeration",
                ]);
                return [];
              },
              Start: async () => {
                (window as any).latchCalls.push(["forbidden-analysis"]);
              },
              OpenLogs: async (...args: any[]) => {
                (window as any).latchCalls.push(["open", ...args]);
                return {
                  case_id: "retained-signed-case",
                  verified_at: new Date().toISOString(),
                  expires: new Date(Date.now() + 600000).toISOString(),
                  stream: "audit.jsonl",
                  kinds: ["runtime-integrity"],
                  statuses: ["FAILED"],
                  page: {
                    events: [
                      {
                        sequence: 1,
                        at: new Date().toISOString(),
                        kind: "runtime-integrity",
                        subject: "retained-signed-case",
                        status: "FAILED",
                        previous: "",
                        hash: "a".repeat(64),
                      },
                    ],
                    total: 1,
                    matched: 1,
                    offset: 0,
                    has_more: false,
                  },
                };
              },
              ClearLogs: async () => {},
              ExportLogCase: async (...args: any[]) => {
                (window as any).latchCalls.push(["export-complete", ...args]);
                return "retained-complete-case.zip";
              },
            },
          },
        };
      },
      { language },
    );
    await page.goto("/");
    await expect(page.getByRole("alert")).toContainText(
      labels.integrityStoredBlock,
    );
    await page.reload();
    await expect(page.getByRole("alert")).toContainText(
      labels.integrityStoredBlock,
    );
    await expect(
      page.getByRole("button", { name: labels.quickCheck, exact: true }),
    ).toBeDisabled();
    await page.getByRole("button", { name: labels.logs, exact: true }).click();
    await page
      .getByRole("button", { name: labels.openLogs, exact: true })
      .click();
    await expect(
      page.getByRole("cell", { name: "retained-signed-case", exact: true }),
    ).toBeVisible();
    const exportButton = page.getByRole("button", {
      name: labels.exportLogCase,
      exact: true,
    });
    await expect(exportButton).toBeEnabled();
    await exportButton.click();
    expect(await page.evaluate(() => (window as any).latchCalls)).toEqual([
      ["open", language],
      ["export-complete", language],
    ]);
    for (const theme of ["white", "black", "gray"]) {
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
      }, theme);
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    }
    if (language === "fa") {
      await page.screenshot({
        path: "../work/integrity-restart-fa.png",
        fullPage: true,
      });
    }
    for (const status of ["WRITE_FAILED", "CHECK_FAILED", "MEMORY_ONLY"]) {
      await page.evaluate((status) => {
        (window as any).persistence = status;
      }, status);
      await expect(page.getByRole("alert")).toContainText(
        status === "MEMORY_ONLY"
          ? labels.integrityMemoryOnly
          : labels.integrityStorageFailed,
      );
      await expect(page.getByRole("alert")).not.toContainText(
        labels.integrityStoredBlock,
      );
    }
  });
}
