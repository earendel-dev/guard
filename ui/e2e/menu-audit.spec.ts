import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

const sections = [
  "findings",
  "coverage",
  "fullReport",
  "readiness",
  "host",
  "evidence",
  "databases",
  "logs",
  "settings",
  "docs",
  "dashboard",
] as const;

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  for (const theme of ["white", "black", "gray"]) {
    test(`all menu sections ${language} ${theme} stay accessible and passive`, async ({
      page,
    }) => {
      test.setTimeout(120000);
      page.setDefaultTimeout(8000);
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(error.message));
      await page.addInitScript(
        ({ language, theme }) => {
          localStorage.setItem("language", language);
          localStorage.setItem("theme", theme);
          (window as any).calls = [];
          (window as any).go = {
            main: {
              Desktop: {
                Status: async () => ({
                  running: false,
                  progress: "FINISHED",
                  report: {
                    case_id: "menu-audit",
                    device: { model: "Synthetic" },
                    host: { trust: "UNKNOWN" },
                    checks: [
                      {
                        id: "mvt",
                        status: "PARTIAL",
                        tool: "mvt",
                        reason: "Unsupported data remains unassessed",
                      },
                    ],
                    findings: [
                      {
                        id: "literal",
                        severity: "MEDIUM",
                        title: "<img src=x onerror=alert(1)>",
                        detail: "Inert test observation",
                        artifact: "original.txt",
                      },
                    ],
                    conclusion: "INCONCLUSIVE",
                    high_risk: false,
                    limitations: ["Synthetic menu audit"],
                  },
                }),
                Sources: async () => [],
                Devices: async () => {
                  (window as any).calls.push("Devices");
                  return [];
                },
                LocalAIReview: async () => {
                  (window as any).calls.push("AI");
                  return "";
                },
                Export: async () => {
                  (window as any).calls.push("Export");
                  return "";
                },
              },
            },
          };
        },
        { language, theme },
      );
      await page.goto("/");
      const skipLink = page.getByRole("link", { name: labels.skipToContent });
      const main = page.getByRole("main");
      await expect(skipLink).toBeAttached();
      await page.keyboard.press("Tab");
      await expect(skipLink).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(main).toBeFocused();
      for (const section of sections) {
        const destination = page
          .getByRole("navigation")
          .getByRole("button", {
            name: new RegExp(
              "^" +
                labels[section].replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
                "(?:\\s+\\d+)?$",
            ),
          });
        await destination.focus();
        await destination.press("Enter");
        await expect(main).toBeFocused();
        await expect(main).toHaveAccessibleName(labels[section]);
        await expect(page.locator("main h1").first()).toBeVisible();
        const audit = await new AxeBuilder({ page })
          .withTags(["wcag2a", "wcag2aa"])
          .analyze();
        expect(audit.violations, section).toEqual([]);
        expect(
          await page.evaluate(
            () => document.documentElement.scrollWidth <= window.innerWidth,
          ),
          section,
        ).toBe(true);
      }
      await page.getByRole("link", { name: /guard/ }).click();
      await expect(
        page.getByRole("heading", { name: labels.title, exact: true }),
      ).toBeVisible();
      expect(await page.evaluate(() => (window as any).calls)).toEqual([]);
      expect(errors).toEqual([]);
      await expect(page.locator("html")).toHaveAttribute(
        "dir",
        language === "fa" ? "rtl" : "ltr",
      );
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    });
  }
}

test("investigation stop failure is visible without an unhandled rejection", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.addInitScript(() => {
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({ running: true, progress: "ACQUIRING" }),
          Cancel: async () => {
            throw Error("Synthetic cancellation transport failure");
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.cancel, exact: true }).click();
  await expect(page.getByRole("alert")).toContainText(
    "Synthetic cancellation transport failure",
  );
  expect(errors).toEqual([]);
});

test("stop request stays disabled until the backend replies and a failed attempt can be retried", async ({
  page,
}) => {
  await page.addInitScript(() => {
    let stop: (() => void) | undefined;
    (window as any).stops = 0;
    (window as any).replyToStop = () => stop?.();
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({ running: true, progress: "ACQUIRING" }),
          Cancel: async () => {
            (window as any).stops++;
            await new Promise<void>((resolve) => {
              stop = resolve;
            });
            throw Error("Synthetic stop failure");
          },
        },
      },
    };
  });
  await page.goto("/");
  const button = page.getByRole("button", { name: en.cancel, exact: true });
  await button.click();
  await expect(button).toBeDisabled();
  await page.evaluate(() => (window as any).replyToStop());
  await expect(page.getByRole("alert")).toContainText("Synthetic stop failure");
  await expect(button).toBeEnabled();
  await button.click();
  await expect(button).toBeDisabled();
  expect(await page.evaluate(() => (window as any).stops)).toBe(2);
  await page.evaluate(() => (window as any).replyToStop());
  await expect(button).toBeEnabled();
});
