import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`lowercase name and tool-interface description in ${language}`, async ({ page }) => {
    await page.addInitScript((language) => localStorage.setItem("language", language), language);
    await page.goto("/");
    await expect(page).toHaveTitle("guard");
    await expect(page.locator(".brand")).toContainText("guard");
    await expect(page.locator(".brand-mark, .orbit, .brand img")).toHaveCount(0);
    await expect(page.getByRole("heading", { name: labels.title, exact: true })).toBeVisible();
    await expect(page.locator(".brand small")).toHaveText(labels.tagline);
    await page.getByRole("button", { name: labels.docs, exact: true }).click();
    await expect(page.getByText(labels.docsText, { exact: true })).toBeVisible();
  });
}
