import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

test.use({ viewport: { width: 960, height: 680 } });
for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test("optional saved case follow-up " + language, async ({ page }) => {
    const mode =
      language === "ru" ? "FILES" : language === "en" ? "SUPPLEMENT" : "COPY";
    await page.addInitScript(
      ({ language, mode }) => {
        localStorage.setItem("language", language);
        const w = window as any;
        const report = {
          case_id: "source",
          device: {},
          host: {},
          checks: [],
          findings: [],
          limitations: [],
          conclusion: "INCONCLUSIVE",
        };
        w.calls = [];
        w.fixture = {
          running: true,
          progress: "ANALYSIS_NATIVE_SCHEDULED",
          case_id: "source",
          has_report: true,
          report,
          clamav_followup: { mode, limited: 17 },
        };
        w.go = {
          main: {
            Desktop: {
              Status: async () => ({ ...w.fixture }),
              ExtendedClamAV: async (...args: unknown[]) => {
                w.calls.push(args);
                if (w.outcome === "cancel") return "";
                if (w.outcome === "error") throw Error("Owner key mismatch");
                w.fixture = {
                  running: false,
                  progress: "FINISHED",
                  case_id: "new",
                  has_report: true,
                  report: { ...report, case_id: "new" },
                };
                return "SAVED";
              },
            },
          },
        };
      },
      { language, mode },
    );
    await page.goto("/");
    const start = page.getByRole("button", {
      name: labels.followupStart,
      exact: true,
    });
    await expect(
      page.getByRole("button", { name: labels.cancel, exact: true }).first(),
    ).toBeVisible();
    await expect(start).toHaveCount(0);
    await page.evaluate(() =>
      Object.assign((window as any).fixture, {
        running: false,
        progress: "FINISHED",
      }),
    );
    await expect(start).toBeVisible();
    const panel = page.getByRole("region", { name: labels.followupTitle });
    await expect(panel).toContainText(
      mode === "COPY" ? labels.followupCopy : labels.followupFiles,
    );
    if (mode === "SUPPLEMENT")
      await expect(panel).toContainText(labels.followupOriginal);
    for (const theme of ["white", "black", "gray"]) {
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
      }, theme);
      expect(
        await panel.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
      ).toBe(true);
      const axe = await new AxeBuilder({ page })
        .include('section[aria-labelledby="clam-followup-title"]')
        .analyze();
      expect(axe.violations).toEqual([]);
    }
    const later = page.getByRole("button", {
      name: labels.followupLater,
      exact: true,
    });
    await start.focus();
    await page.keyboard.press("Tab");
    await expect(later).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(start).toHaveCount(0);
    await expect(
      page.getByText(
        labels.followupDeferred.replace("{page}", labels.evidence),
      ),
    ).toBeVisible();
    await page
      .getByRole("button", { name: labels.evidence, exact: true })
      .click();
    await expect(start).toBeVisible();
    expect(await page.evaluate(() => (window as any).calls)).toEqual([]);
    if (mode === "SUPPLEMENT") {
      await page.evaluate(() => {
        (window as any).outcome = "cancel";
      });
      await start.click();
      await expect(start).toBeVisible();
      await page.evaluate(() => {
        (window as any).outcome = "error";
      });
      await start.click();
      await expect(page.getByText("Owner key mismatch")).toBeVisible();
      await page.evaluate(() => {
        (window as any).outcome = "ok";
      });
    }
    await start.focus();
    await page.keyboard.press("Enter");
    await expect(
      page.getByText(
        mode === "COPY" ? labels.reanalyzed : labels.supplementSaved,
      ),
    ).toBeVisible();
    await expect(start).toHaveCount(0);
    const calls = await page.evaluate(() => (window as any).calls);
    expect(calls).toHaveLength(mode === "SUPPLEMENT" ? 3 : 1);
    expect(calls.at(-1)).toEqual([language, "source", mode, true]);
  });
}
