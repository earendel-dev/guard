import { test, expect } from "@playwright/test";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  for (const archive of [false, true]) {
    for (const outcome of ["saved", "cancel", "failure"]) {
      test(`intrusion ${language} ${archive ? "zip" : "directory"} ${outcome} requires authorization and preserves incomplete scope`, async ({
        page,
      }) => {
        await page.addInitScript(
          ({ language, outcome, archive }) => {
            localStorage.setItem("language", language);
            let done = false;
            (window as any).intrusionCalls = [];
            (window as any).go = {
              main: {
                Desktop: {
                  Status: async () => ({
                    running: false,
                    progress: done ? "FINISHED" : "IDLE",
                    report: done
                      ? {
                          case_id: "synthetic-intrusion",
                          device: {},
                          host: { trust: "UNKNOWN" },
                          checks: [
                            {
                              id: "mvt",
                              status:
                                outcome === "failure" ? "FAILED" : "PARTIAL",
                              reason: "Missing sections remain unassessed",
                              tool: "mvt",
                            },
                          ],
                          findings: [],
                          conclusion: "INCONCLUSIVE",
                          high_risk: false,
                          limitations: [],
                        }
                      : null,
                  }),
                  ImportIntrusionLogs: async (...args: any[]) => {
                    (window as any).intrusionCalls.push(args);
                    if (!args[1]) throw Error("Authorization missing");
                    await new Promise((resolve) => setTimeout(resolve, 200));
                    if (outcome === "cancel") return "";
                    done = true;
                    if (outcome === "failure")
                      throw Error(
                        "Synthetic saved input failure; original retained",
                      );
                    return "synthetic-intrusion";
                  },
                  Devices: async () => {
                    throw Error("Phone access forbidden");
                  },
                },
              },
            };
          },
          { language, outcome, archive },
        );
        await page.goto("/");
        await page
          .getByRole("button", { name: labels.evidence, exact: true })
          .first()
          .click();
        const button = page.getByRole("button", {
          name: archive
            ? labels.importIntrusionArchive
            : labels.importIntrusionDirectory,
          exact: true,
        });
        await expect(button).toBeDisabled();
        await page.getByLabel(labels.analysisConsent, { exact: true }).check();
        await button.click();
        await expect(button).toBeDisabled();
        await expect(button).toBeEnabled();
        expect(
          await page.evaluate(() => (window as any).intrusionCalls),
        ).toEqual([[language, true, archive]]);
        if (outcome === "saved")
          await expect(
            page.getByText(labels.intrusionImported, { exact: true }),
          ).toBeVisible();
        else
          await expect(
            page.getByText(labels.intrusionImported, { exact: true }),
          ).toHaveCount(0);
        if (outcome === "failure")
          await expect(
            page.getByText(
              "Error: Synthetic saved input failure; original retained",
            ),
          ).toBeVisible();
        if (outcome !== "cancel") {
          await page
            .getByRole("button", { name: labels.coverage, exact: true })
            .click();
          await expect(
            page.getByRole("cell", {
              name: outcome === "failure" ? labels.reportStatusFailed : labels.reportStatusPartial,
              exact: true,
            }),
          ).toBeVisible();
        }
        if (language === "fa")
          await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
      });
    }
  }
}

test("intrusion integrity block prevents import but keeps saved-case access", async ({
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
          ImportIntrusionLogs: async () => {
            throw Error("Blocked operation must not run");
          },
          OpenSavedCase: async () => "",
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.evidence, exact: true }).click();
  await page.getByLabel(en.analysisConsent, { exact: true }).check();
  await expect(
    page.getByRole("button", { name: en.importIntrusionArchive, exact: true }),
  ).toBeDisabled();
});
