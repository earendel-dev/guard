import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import ru from "../src/locales/ru.json" with { type: "json" };
for (const outcome of ["success", "cancel", "error"]) {
  test(`complete recovery ${outcome} requires separate plaintext consent`, async ({
    page,
  }) => {
    await page.addInitScript((outcome) => {
      (window as any).calls = [];
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: "RUNTIME_REVIEW_REQUIRED",
              integrity_blocked: true,
            }),
            RecoverCase: async (...args: any[]) => {
              (window as any).calls.push(args);
              if (outcome === "error")
                throw Error(
                  "Incomplete recovery; partial private files retained",
                );
              return outcome === "cancel" ? "" : "private-recovery";
            },
          },
        },
      };
    }, outcome);
    await page.goto("/");
    await page
      .getByRole("button", { name: "Evidence vault", exact: true })
      .click();
    const recover = page.getByRole("button", {
      name: "Recover all original files",
      exact: true,
    });
    await expect(recover).toBeDisabled();
    await page
      .getByLabel("I authorize complete local plaintext recovery of this case")
      .check();
    await recover.click();
    expect(await page.evaluate(() => (window as any).calls)).toEqual([
      ["en", true],
    ]);
    if (outcome === "success")
      await expect(
        page.getByText("private-recovery", { exact: true }),
      ).toBeVisible();
    else {
      await expect(
        page.getByText("private-recovery", { exact: true }),
      ).toHaveCount(0);
      if (outcome === "error")
        await expect(
          page.getByText(
            "Error: Incomplete recovery; partial private files retained",
            { exact: true },
          ),
        ).toBeVisible();
    }
  });
}

test("interrupted-case recovery has its own consent and reports recovered and unreadable files", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("language", "ru");
    const calls: string[] = [];
    (window as any).recoveryCalls = calls;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "RUNTIME_REVIEW_REQUIRED", integrity_blocked: true }),
      RecoverCase: async () => { throw new Error("Unexpected complete recovery"); },
      RecoverPendingCase: async (language: string, consent: boolean) => {
        calls.push(`plaintext:${language}:${consent}`);
        return { path: "fixture-private-recovery", recovered: 2, skipped: 1 };
      },
      PreserveInterruptedCase: async (language: string, consent: boolean) => {
        calls.push(`encrypted:${language}:${consent}`);
        return "fixture-encrypted-case";
      },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: ru.openEvidence }).click();
  await page.getByLabel(ru.recoveryConsent, { exact: true }).check();
  await page.getByText(ru.pendingRecoveryTitle, { exact: true }).click();
  const button = page.getByRole("button", { name: ru.pendingRecoveryAction, exact: true });
  const encrypt = page.getByRole("button", { name: ru.encryptedRecoveryAction, exact: true });
  await expect(button).toBeDisabled();
  await expect(encrypt).toBeDisabled();
  await page.getByLabel(ru.encryptedRecoveryConsent, { exact: true }).check();
  await expect(button).toBeDisabled();
  await encrypt.click();
  await expect(page.getByRole("status").filter({ hasText: ru.encryptedRecoveryFinished })).toContainText("fixture-encrypted-case");
  await page.getByLabel(ru.pendingRecoveryConsent, { exact: true }).check();
  await button.click();
  const result = page.getByRole("status").filter({ hasText: ru.pendingRecoveryFinished });
  await expect(result).toContainText("fixture-private-recovery");
  await expect(result.getByText("2", { exact: true })).toBeVisible();
  await expect(result.getByText("1", { exact: true })).toBeVisible();
  await expect(page.getByText(ru.recoveryFinished, { exact: false })).toHaveCount(0);
  expect(await page.evaluate(() => (window as any).recoveryCalls)).toEqual(["encrypted:ru:true", "plaintext:ru:true"]);
  expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze()).violations).toEqual([]);
});
