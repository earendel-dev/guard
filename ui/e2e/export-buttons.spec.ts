import { test, expect, type Page } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

async function setup(page: Page, language: string, missing = false) {
  await page.addInitScript(
    ({ language, missing }) => {
      localStorage.setItem("language", language);
      const w = window as any;
      w.exportCalls = [];
      w.exportMode = "success";
      const api: any = {
        Status: async () => ({
          running: false,
          progress: "FINISHED",
          integrity_blocked: true,
          report: {
            case_id: "synthetic-export",
            device: {},
            host: {},
            checks: [],
            findings: [],
            conclusion: "INCONCLUSIVE",
            high_risk: false,
            limitations: [],
          },
        }),
        Export: async (language: string) => {
          w.exportCalls.push(language);
          if (w.exportMode === "error") throw Error("synthetic export failure");
          if (w.exportMode === "cancel") return "";
          if (w.exportMode === "pending")
            return new Promise<string>((resolve) => {
              w.releaseExport = resolve;
            });
          return "synthetic-complete-case.zip";
        },
        RecoverCase: async () => {
          throw Error("synthetic partial plaintext output");
        },
      };
      if (missing) delete api.Export;
      w.go = { main: { Desktop: api } };
    },
    { language, missing },
  );
  await page.goto("/");
}

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`recovery ${language} warns about possible partial plaintext`, async ({
    page,
  }) => {
    await setup(page, language);
    await page
      .getByRole("button", { name: labels.evidence, exact: true })
      .click();
    await page.getByLabel(labels.recoveryConsent, { exact: true }).check();
    await page
      .getByRole("button", { name: labels.recoveryTitle, exact: true })
      .click();
    const alert = page
      .getByRole("alert")
      .filter({ hasText: labels.actionRecoveryFailed });
    await expect(alert).toBeVisible();
    await expect(
      alert.getByText("Error: synthetic partial plaintext output"),
    ).toBeVisible();
    await expect(
      page.getByText(labels.recoveryFinished, { exact: true }),
    ).toHaveCount(0);
  });

  for (const outcome of ["error", "cancel"]) {
    test(`export ${language} clears previous success after ${outcome} and permits retry`, async ({
      page,
    }) => {
      await setup(page, language);
      await page
        .getByRole("button", { name: labels.fullReport, exact: true })
        .click();
      const button = page.getByRole("button", {
        name: labels.export,
        exact: true,
      });
      await button.click();
      await expect(
        page.getByText(labels.exported, { exact: true }),
      ).toBeVisible();
      await page.evaluate((outcome) => {
        (window as any).exportMode = outcome;
      }, outcome);
      await button.click();
      await expect(
        page.getByText(labels.exported, { exact: true }),
      ).toHaveCount(0);
      if (outcome === "error") {
        const alert = page
          .getByRole("alert")
          .filter({ hasText: labels.actionExportFailed });
        await expect(alert).toBeVisible();
        await expect(
          alert.getByText("Error: synthetic export failure", { exact: true }),
        ).toBeVisible();
        if (language === "fa") {
          await page
            .getByRole("combobox", { name: labels.language })
            .selectOption("en");
          await expect(
            page.getByText(en.actionExportFailed, { exact: true }),
          ).toBeVisible();
          await page
            .getByRole("combobox", { name: en.language })
            .selectOption("fa");
        }
        await alert.getByRole("button", { name: labels.dismissError }).click();
        await expect(alert).toHaveCount(0);
      }
      await expect(button).toBeEnabled();
      await page.evaluate(() => {
        (window as any).exportMode = "success";
      });
      await button.click();
      await expect(
        page.getByText(labels.exported, { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByText("Error: synthetic export failure", { exact: true }),
      ).toHaveCount(0);
      expect(await page.evaluate(() => (window as any).exportCalls)).toEqual([
        language,
        language,
        language,
      ]);
    });
  }
  for (const startPage of ["fullReport", "evidence"] as const) {
    test(`export ${language} pending from ${startPage} blocks duplicate dialogs across navigation`, async ({
      page,
    }) => {
      await setup(page, language);
      await page.setViewportSize({ width: 960, height: 680 });
      await page.evaluate(() => {
        (window as any).exportMode = "pending";
      });
      await page
        .getByRole("button", { name: labels[startPage], exact: true })
        .click();
      const button = page.getByRole("button", {
        name: labels.export,
        exact: false,
      });
      await button.click();
      await expect(button).toBeDisabled();
      await expect(
        page.getByText(labels.exporting, { exact: true }),
      ).toBeVisible();
      const other = startPage === "fullReport" ? "evidence" : "fullReport";
      await page
        .getByRole("button", { name: labels[other], exact: true })
        .click();
      await expect(
        page.getByRole("button", { name: labels.export, exact: false }),
      ).toBeDisabled();
      expect(await page.evaluate(() => (window as any).exportCalls)).toEqual([
        language,
      ]);
      await page.evaluate(() => (window as any).releaseExport(""));
      await expect(
        page.getByRole("button", { name: labels.export, exact: false }),
      ).toBeEnabled();
      await expect(
        page.getByText(labels.exported, { exact: true }),
      ).toHaveCount(0);
    });
  }
  test(`export ${language} missing native method disables both entry points`, async ({
    page,
  }) => {
    await setup(page, language, true);
    for (const section of ["fullReport", "evidence"] as const) {
      await page
        .getByRole("button", { name: labels[section], exact: true })
        .click();
      await expect(
        page.getByRole("button", { name: labels.export, exact: false }),
      ).toBeDisabled();
    }
    expect(await page.evaluate(() => (window as any).exportCalls)).toEqual([]);
  });
}
