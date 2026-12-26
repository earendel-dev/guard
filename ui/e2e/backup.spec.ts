import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`opaque backup ${language} requires separate preservation and recovery consent`, async ({
    page,
  }) => {
    await page.addInitScript(
      ({ language }) => {
        localStorage.setItem("language", language);
        (window as any).calls = [];
        (window as any).go = {
          main: {
            Desktop: {
              Status: async () => ({ running: false, progress: "IDLE" }),
              PreserveBackup: async (...args: any[]) => {
                (window as any).calls.push(args);
                return "private-preserved-case";
              },
              RestoreBackup: async (...args: any[]) => {
                (window as any).calls.push(args);
                return "private-original-backup";
              },
            },
          },
        };
      },
      { language },
    );
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.evidence, exact: true })
      .click();
    const preserve = page.getByRole("button", {
      name: labels.backupPreserve,
      exact: true,
    });
    const restore = page.getByRole("button", {
      name: labels.backupRestore,
      exact: true,
    });
    await expect(preserve).toBeDisabled();
    await expect(restore).toBeDisabled();
    await page.getByText(labels.backupRestoreGuide, { exact: true }).click();
    for (const instruction of [
      labels.backupRestoreStep1,
      labels.backupRestoreStep2,
      labels.backupRestoreStep3,
    ]) {
      await expect(page.getByText(instruction, { exact: true })).toBeVisible();
    }
    const kind = language === "en" ? "IOS_SYSDIAGNOSE" : "IOS_BACKUP";
    await page.getByLabel(labels.backupKind).selectOption(kind);
    await page.getByLabel(labels.backupOwnerConsent).check();
    await preserve.click();
    await expect(
      page.getByText("private-preserved-case", { exact: true }),
    ).toBeVisible();
    await expect(restore).toBeDisabled();
    await page.getByLabel(labels.backupPlaintextConsent).check();
    await restore.click();
    await expect(
      page.getByText("private-original-backup", { exact: true }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).calls)).toEqual([
      [language, kind, true],
      [language, true],
    ]);
  });
}

test("opaque backup trust block preserves recovery while failed restoration shows no success", async ({
  page,
}) => {
  await page.addInitScript(() => {
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running: false,
            progress: "RUNTIME_REVIEW_REQUIRED",
            integrity_blocked: true,
          }),
          PreserveBackup: async () => {
            throw Error("must not run");
          },
          RestoreBackup: async () => {
            throw Error("Partial output retained without completion receipt");
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.evidence, exact: true }).click();
  await page.getByLabel(en.backupOwnerConsent).check();
  await expect(
    page.getByRole("button", { name: en.backupPreserve, exact: true }),
  ).toBeDisabled();
  await page.getByLabel(en.backupPlaintextConsent).check();
  await page
    .getByRole("button", { name: en.backupRestore, exact: true })
    .click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Partial output retained" }),
  ).toBeVisible();
  await expect(page.getByText(en.backupFinished)).toHaveCount(0);
});

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  for (const operation of ["preserve", "restore"]) {
    test(`backup ${operation} ${language} explains interrupted output and keeps passive diagnostics`, async ({
      page,
    }) => {
      await page.addInitScript(
        ({ language }) => {
          localStorage.setItem("language", language);
          const pending = () =>
            new Promise<string>((_, reject) => {
              (window as any).failBackup = () =>
                reject(
                  Error(
                    '<img src=x onerror="window.injected=true"> Original interrupted diagnostic',
                  ),
                );
            });
          (window as any).go = {
            main: {
              Desktop: {
                Status: async () => ({ running: false, progress: "IDLE" }),
                PreserveBackup: pending,
                RestoreBackup: pending,
              },
            },
          };
        },
        { language },
      );
      await page.goto("/");
      await page
        .getByRole("button", { name: labels.evidence, exact: true })
        .click();
      await page
        .getByLabel(
          operation === "restore"
            ? labels.backupPlaintextConsent
            : labels.backupOwnerConsent,
        )
        .check();
      await page
        .getByRole("button", {
          name:
            operation === "restore"
              ? labels.backupRestore
              : labels.backupPreserve,
          exact: true,
        })
        .click();
      await expect(
        page.getByText(
          operation === "restore"
            ? labels.backupRestoring
            : labels.backupPreserving,
          { exact: true },
        ),
      ).toBeVisible();
      await page.evaluate(() => (window as any).failBackup());
      const hint =
        operation === "restore"
          ? labels.backupRestoreInterrupted
          : labels.backupPreserveInterrupted;
      await expect(page.getByText(hint, { exact: true })).toBeVisible();
      await expect(
        page.getByText(labels.backupFinished, { exact: true }),
      ).toHaveCount(0);
      await page.getByText(labels.backupErrorDetails, { exact: true }).click();
      await expect(
        page
          .locator("pre")
          .filter({ hasText: "Original interrupted diagnostic" }),
      ).toBeVisible();
      await expect(page.locator("img")).toHaveCount(0);
      expect(
        await page.evaluate(() => (window as any).injected),
      ).toBeUndefined();
      if (language === "fa" && operation === "restore") {
        await page
          .getByText(labels.backupRestoreGuide, { exact: true })
          .click();
        expect(
          await page.evaluate(
            () => document.documentElement.scrollWidth <= window.innerWidth,
          ),
        ).toBe(true);
        await page.screenshot({
          path: "../work/backup-guidance-fa.png",
          fullPage: true,
        });
      }
    });
  }
}
