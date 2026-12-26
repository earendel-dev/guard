import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`public standards registry ${language} retains missing text and never certifies a case`, async ({
    page,
  }) => {
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
    }, language);
    await page.goto("/");
    await page.getByRole("button", { name: labels.docs, exact: true }).click();
    const panel = page.locator("section").filter({
      has: page.getByRole("heading", {
        name: labels.standardsRegistry,
        exact: true,
      }),
    });
    await expect(panel.getByText(labels.standardsDisclaimer)).toBeVisible();
    await expect(panel.locator("summary")).toHaveCount(26);
    await expect(panel.getByRole("status")).toHaveText("26 / 26");
    const search = page.getByRole("searchbox", {
      name: labels.standardsSearch,
    });
    await search.fill("27042");
    await expect(panel.locator("summary")).toHaveCount(1);
    await panel.locator("summary").click();
    await expect(
      panel.getByText(labels.standardsCatalogOnly, { exact: false }),
    ).toBeVisible();
    await expect(
      panel.getByText("https://www.iso.org/standard/44406.html", {
        exact: true,
      }),
    ).toBeVisible();
    await expect(panel.getByText("2015-06", { exact: true })).toBeVisible();
    await search.fill("Apple platform");
    await panel.locator("summary").click();
    await expect(
      panel.getByText(labels.standardsUnavailable, { exact: false }),
    ).toBeVisible();
    await expect(
      panel.getByText(labels.unknown, { exact: true }),
    ).toBeVisible();
    await search.fill("<img src=x onerror=alert(1)>");
    await expect(panel.locator("summary")).toHaveCount(0);
    await expect(panel.getByRole("status")).toHaveText("0 / 26");
    await expect(panel.getByRole("img")).toHaveCount(0);
    await search.fill("");
    await expect(panel.locator("summary")).toHaveCount(26);
    await expect(page.locator("html")).toHaveAttribute(
      "dir",
      language === "fa" ? "rtl" : "ltr",
    );
    if (language === "fa") {
      await panel
        .locator("summary")
        .filter({ hasText: "TUF specification" })
        .click();
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
      await page.screenshot({
        path: "../work/standards-fa.png",
        fullPage: true,
      });
    }
  });
}
