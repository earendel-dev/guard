import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  for (const volatile of [true, false]) {
    test(`Live RAM disclosure ${language} ${volatile} preserves startup failure`, async ({
      page,
    }) => {
      await page.addInitScript(
        ({ language, volatile }) => {
          localStorage.setItem("language", language);
          (window as any).go = {
            main: {
              Desktop: {
                Status: async () => ({
                  running: false,
                  progress: "CONFIGURATION_REQUIRED",
                  volatile_session: volatile,
                  error: "Synthetic configuration failure",
                }),
                Devices: async () => {
                  throw Error("No phone access authorized");
                },
              },
            },
          };
        },
        { language, volatile },
      );
      await page.goto("/");
      const banner = page.getByRole("status", {
        name: labels.volatileSessionTitle,
        exact: true,
      });
      if (volatile) {
        await expect(banner).toBeVisible();
        await expect(banner).toContainText(labels.volatileSessionHelp);
      } else await expect(banner).toHaveCount(0);
      await expect(
        page.getByText("Synthetic configuration failure", { exact: true }),
      ).toBeVisible();
      if (language === "fa")
        await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    });
  }
}
