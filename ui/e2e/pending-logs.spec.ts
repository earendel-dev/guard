import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`interrupted journal ${language} stays incomplete across filtering and failed selections`, async ({
    page,
  }) => {
    await page.addInitScript(
      ({ language }) => {
        localStorage.setItem("language", language);
        localStorage.setItem(
          "theme",
          language === "ru" ? "black" : language === "fa" ? "gray" : "white",
        );
        (window as any).pendingCalls = [];
        (window as any).pendingOutcome = "success";
        const snapshot = () => ({
          case_id: "interrupted-fixture",
          pending: true,
          tail_status: "TRUNCATED_OR_INVALID_TAIL",
          ciphertext_sha256: "a".repeat(64),
          verified_at: new Date().toISOString(),
          expires: new Date(Date.now() + 600000).toISOString(),
          stream: "audit.pending",
          kinds: ["analysis"],
          statuses: ["STARTED"],
          page: {
            events: [
              {
                sequence: 1,
                at: new Date().toISOString(),
                kind: "analysis",
                subject: "<img src=x onerror=alert(1)>",
                status: "STARTED",
                hash: "b".repeat(64),
                previous: "",
              },
            ],
            total: 1,
            matched: 1,
            offset: 0,
            has_more: false,
          },
        });
        (window as any).go = {
          main: {
            Desktop: {
              Status: async () => ({ running: false, progress: "IDLE" }),
              OpenLogs: async () => null,
              OpenPendingLogs: async (...args: any[]) => {
                (window as any).pendingCalls.push(args);
                if ((window as any).pendingOutcome === "cancel") return null;
                if ((window as any).pendingOutcome === "error")
                  throw Error("synthetic owner key failure");
                return snapshot();
              },
              QueryLogs: async () => snapshot(),
              ClearLogs: async () => {},
              ExportLogCase: async () => {
                throw Error("must not export unsigned case");
              },
            },
          },
        };
      },
      { language },
    );
    await page.goto("/");
    await page.getByRole("button", { name: labels.logs, exact: true }).click();
    const open = page.getByRole("button", {
      name: labels.openPendingLogs,
      exact: true,
    });
    await open.click();
    await expect(page.getByRole("alert")).toContainText(labels.pendingLogTitle);
    await expect(
      page.getByText(labels.pendingLogTailBad, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: labels.exportLogCase, exact: true }),
    ).toBeDisabled();
    await expect(
      page.getByText("<img src=x onerror=alert(1)>", { exact: true }),
    ).toBeVisible();
    await expect(page.locator("img")).toHaveCount(0);
    await page.getByRole("searchbox", { name: labels.logSearch }).fill("img");
    await page
      .getByRole("button", { name: labels.logApply, exact: true })
      .click();
    await expect(page.getByRole("alert")).toContainText(labels.pendingLogTitle);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (language === "fa")
      await page.screenshot({
        path: "../work/pending-logs-fa.png",
        fullPage: true,
      });
    expect(await page.evaluate(() => (window as any).pendingCalls)).toEqual([
      [language],
    ]);
    await page.evaluate(() => {
      (window as any).pendingOutcome = "cancel";
    });
    await open.click();
    await expect(
      page.getByText("interrupted-fixture", { exact: true }),
    ).toHaveCount(0);
    await page.evaluate(() => {
      (window as any).pendingOutcome = "error";
    });
    await open.click();
    await expect(page.getByRole("alert")).toContainText(
      "synthetic owner key failure",
    );
    await expect(
      page.getByRole("button", { name: labels.exportLogCase, exact: true }),
    ).toHaveCount(0);
  });
}
