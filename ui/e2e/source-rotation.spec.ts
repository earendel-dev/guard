import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`source signing lineage ${language} distinguishes anchor and active/current keys`, async ({
    page,
  }) => {
    await page.addInitScript(
      ({ language }) => {
        localStorage.setItem("language", language);
        (window as any).go = {
          main: {
            Desktop: {
              Status: async () => ({ running: false, progress: "IDLE" }),
              Sources: async () => [
                {
                  component: "fixture-iocs",
                  publisher: "Synthetic publisher",
                  fingerprint: "a".repeat(64),
                  current_signing_fingerprint: "b".repeat(64),
                  active_signer_fingerprint: "a".repeat(64),
                  key_generation: 1,
                  data_health: "CURRENT",
                  version: "synthetic",
                  sequence: 1,
                  remote_available: false,
                  last_update: { status: "UPDATED" },
                },
              ],
            },
          },
        };
      },
      { language },
    );
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.databases, exact: true })
      .click();
    await expect(
      page.getByText(labels.sourceRootKey, { exact: true }),
    ).toBeVisible();
    await expect(
      page.locator("p").filter({ hasText: labels.sourceCurrentKey }),
    ).toBeVisible();
    await expect(page.getByText("b".repeat(64), { exact: true })).toBeVisible();
    await expect(
      page.locator("p").filter({ hasText: labels.sourceActiveKey }),
    ).toBeVisible();
    await expect(page.getByText("a".repeat(64), { exact: true })).toHaveCount(
      2,
    );
    await expect(page.locator("img")).toHaveCount(0);
  });
}
