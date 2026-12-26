import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`native capacity ${language} follows each scan phase`, async ({
    page,
  }) => {
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      const windowAPI = window as any;
      windowAPI.fixture = {
        running: true,
        progress: "RESOURCE_BACKPRESSURE_NATIVE",
        native_active: 0,
        native_available_mib: 640,
        report: null,
      };
      windowAPI.go = {
        main: { Desktop: { Status: async () => ({ ...windowAPI.fixture }) } },
      };
    }, language);
    await page.goto("/");
    const format = new Intl.NumberFormat(language);
    const expected = (ram: number, active: number) =>
      labels.nativeCapacity
        .replace("{ram}", format.format(ram))
        .replace("{active}", format.format(active));
    const label = page.locator(".native-capacity");
    await expect(label).toHaveText(expected(640, 0));
    await page.evaluate(() =>
      Object.assign((window as any).fixture, {
        progress: "ANALYSIS_NATIVE_SCHEDULED",
        native_active: 2,
        native_available_mib: 6528,
      }),
    );
    await expect(label).toHaveText(expected(6528, 2));
    await page.evaluate(() =>
      Object.assign((window as any).fixture, {
        running: false,
        progress: "FINISHED",
      }),
    );
    await expect(label).toHaveCount(0);
  });
}
