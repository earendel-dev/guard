import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { readFileSync } from "node:fs";

for (const language of ["en", "ru", "zh", "fa"]) {
  const labels = JSON.parse(
    readFileSync(`src/locales/${language}.json`, "utf8"),
  );
  for (const included of [0, 1]) {
    test(`limited finding summary ${language}, ${included} retained, keeps full export`, async ({
      page,
    }) => {
      await page.addInitScript(
        ({ language, included }) => {
          localStorage.setItem("language", language);
          (window as any).summaryExports = [];
          (window as any).injected = false;
          const report = {
            case_id: "synthetic-limited-summary",
            conclusion: "INCONCLUSIVE",
            device: {},
            host: {},
            checks: included
              ? [
                  { id: "mvt", status: "FAILED", reason: "fixture" },
                  { id: "ioc-zimperium-hashes", status: "COMPLETED",
                    hash_coverage: {files: 305, indicators: 12000, matches: 0, revision: "b".repeat(40), checked: "2026-12-17"} },
                  { id: "ioc-talos-hashes", status: "COMPLETED",
                    hash_coverage: {files: 305, indicators: 900, matches: 0, revision: "a".repeat(40), checked: "2026-12-16"} },
                  {
                    id: "android-ioc-references",
                    status: "PARTIAL",
                    reference_coverage: {paths: 368, logs: 1, patterns: 131, matches: 0, skipped: 0, rejected: 0},
                  },
                  {
                    id: "package-signatures",
                    jar_rejected_api24_and_25: 2,
                    status: "PARTIAL",
                    reason: "fixture",
                    reason_code: "APK_V2_DECLARATION_MISMATCH",
                  },
                  {
                    id: "spyware-ioc",
                    status: "PARTIAL",
                    reason: "fixture",
                    ioc_coverage: {
                      supported: 14,
                      incomplete: 5,
                      api23_only: { apks: 2, patterns: 12, matches: 0 },
                      unsupported: 1,
                      inactive: 0,
                      types: {
                        "app:cert.sha256": { supported: 12, incomplete: 3 },
                        "file:path": { supported: 2, incomplete: 2 },
                      },
                    },
                  },
                  {
                    id: "database-health",
                    reason_code: "STALE",
                    indicator_date: "2022-06-13",
                    latest_indicator_date: "2026-12-03",
                    catalog_review_date: "2026-12-13",
                    catalog_collections: 20,
                    catalog_matched_at: "2026-12-15T10:11:00Z",
                    status: "PARTIAL",
                    reason: "fixture",
                  },
                  {
                    id: "yara",
                    status: "COMPLETED",
                    scanner_coverage: {
                      eligible: 2,
                      completed: 1,
                      limited: 0,
                      unprocessed: 1,
                    },
                  },
                  { id: "clamav", status: "PARTIAL", scanner_coverage: {
                    eligible: 8, completed: 6, limited: 2, unprocessed: 0,
                    archives_checked: 2, archives_consistent: 1, verified_members: 50,
                    member_inputs: 48, member_completed: 48,
                  } },
                  { id: "import-large-clamav", status: "FAILED" },
                ]
              : [],
            high_risk: false,
            limitations: [],
            findings: included
              ? [
                  {
                    id: "retained",
                    title: "Retained synthetic observation",
                    detail: "Inert fixture",
                    severity: "REVIEW",
                    artifact: "processes.txt",
                  },
                ]
              : [],
            finding_coverage: {
              observed: 3,
              included,
              omitted: 3 - included,
              source_integrity: "COMPLETED",
              sources: {
                '<img src=x onerror="window.injected=true">': {
                  observed: 3,
                  included,
                  omitted: 3 - included,
                  sha256: "a".repeat(64),
                },
              },
            },
          };
          (window as any).go = {
            main: {
              Desktop: {
                Status: async () => ({
                  running: false,
                  progress: "FINISHED",
                  report,
                  case_path: "synthetic-case",
                }),
                Export: async (language: string) => {
                  (window as any).summaryExports.push(language);
                  return "complete-encrypted-case.zip";
                },
              },
            },
          };
        },
        { language, included },
      );
      await page.goto("/");
      await page.getByText(labels.helpSafely, { exact: true }).click();
      await expect(
        page.getByText(labels.safeContact, { exact: true }),
      ).toBeVisible();
      await expect(page.getByText(/securitylab\.amnesty\.org/)).toBeVisible();
      await expect(page.locator(".safety a")).toHaveCount(0);
      await page
        .getByRole("button", { name: `${labels.findings} 3`, exact: true })
        .click();
      const note = page.getByRole("note", {
        name: labels.findingSummaryLimited,
      });
      await expect(note).toBeVisible();
      await expect(page.getByText(labels.processSnapshotCaution)).toHaveCount(
        included,
      );
      await expect(note.getByText(labels.findingSummaryHelp)).toBeVisible();
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
      if (included === 0) {
        await expect(page.getByText(labels.findingSummaryNoRows)).toBeVisible();
        await expect(page.getByText(labels.noFindings)).toHaveCount(0);
      }
      await page
        .getByRole("button", { name: labels.fullReport, exact: true })
        .click();
      await expect(
        page.getByText(labels.safetyBeforeUse, { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByText(
          included ? labels.checkGapCount + " 8" : labels.noChecksRecorded,
          { exact: true },
        ),
      ).toBeVisible();
      if (included)
        await expect(
          page
            .locator(".safety")
            .getByText(labels.mvtIOCStale, { exact: true }),
        ).toBeVisible();
      await expect(page.getByText(labels.processSnapshotCaution)).toHaveCount(included);
      const scope = page.locator(".evidence-scope");
      await expect(scope.getByText(labels.scopeTitle)).toBeVisible();
      if (included) {
        await expect(
          page.getByText(labels.scopeMismatch, { exact: true }),
        ).toBeVisible();
        const row = scope
          .getByRole("row")
          .filter({ hasText: labels.scopeSigners });
        await expect(row.getByRole("cell")).toHaveText(
          [9, 3].map((n) => new Intl.NumberFormat(language).format(n)),
        );
        await scope.getByText(labels.scopeEngine, { exact: true }).click();
        await expect(scope.getByText(labels.scopeV1)).toBeVisible();
        await expect(scope.getByText(labels.scopeFilePaths)).toBeVisible();
        await expect(page.locator(".safety").getByText("2026-12-15 10:11")).toBeVisible();
        await expect(scope.getByText(labels.scopeHistoricalLimit, {exact:false})).toBeVisible();
        await expect(scope.getByText(labels.scopeMembers, {exact:false})).toBeVisible();
        await expect(scope.getByText(labels.scopeMemberScans, {exact:false})).toBeVisible();
        await expect(scope.getByText(labels.scopeNougat, {exact:false})).toBeVisible();
        await expect(scope.locator("details[open] > ul").filter({hasText: labels.maintenanceTalos})).toHaveAttribute("tabindex", "0");
        const refs = scope.getByRole("listitem").filter({ hasText: labels.scopeReferences });
        const numbers = new Intl.NumberFormat(language);
        for (const [name, total] of [[labels.maintenanceZimperium,12000],[labels.maintenanceTalos,900]] as const) {
          const source = scope.getByRole("listitem").filter({hasText: name});
          await expect(source).toContainText(labels.scopeHashFiles + " " + numbers.format(305));
          await expect(source).toContainText("SHA-256 " + numbers.format(total));
        }
        await expect(refs).toContainText(labels.scopeRefPatterns + " " + numbers.format(131));
        await expect(refs).toContainText(labels.scopeRefPaths + " " + numbers.format(368));
        await expect(refs).toContainText(labels.scopeRefMatches + " " + numbers.format(0));
        await expect(
          scope.getByText(`ClamAV · ${labels.largeSavedFiles}`),
        ).toBeVisible();
        await scope.getByText(labels.scopeDates, { exact: true }).click();
        await expect(scope.getByText(/STALE/)).toBeVisible();
        await expect(scope.getByText("2022-06-13")).toBeVisible();
        await expect(scope.getByText("2026-12-03")).toBeVisible();
        await expect(scope.getByText("2026-12-13")).toBeVisible();
        await expect(scope.getByText("2026-12-15 10:11")).toBeVisible();
        await expect(scope.getByText(labels.scopeOldest, {exact:false})).toBeVisible();
      } else {
        await expect(scope.getByText(labels.scopeMissing)).toBeVisible();
      }
      const indicator = page.getByRole("button", {
        name: `${labels.reportFindingsPresent} 3`,
        exact: true,
      });
      await expect(indicator).toBeVisible();
      await indicator.focus();
      await page.keyboard.press("Enter");
      await expect(
        page.getByRole("heading", { name: labels.findingsTitle }),
      ).toBeFocused();
      await expect(note).toBeVisible();
      await expect(page.getByText(labels.processSnapshotCaution)).toHaveCount(
        included,
      );
      await note.locator("summary").click();
      await expect(
        note.getByText('<img src=x onerror="window.injected=true">', {
          exact: true,
        }),
      ).toBeVisible();
      await expect(note.getByText(`SHA-256: ${"a".repeat(64)}`)).toBeVisible();
      expect(await page.evaluate(() => (window as any).injected)).toBe(false);
      const accessibility = await new AxeBuilder({ page }).analyze();
      expect(accessibility.violations).toEqual([]);
      await page
        .getByRole("button", { name: labels.export, exact: true })
        .click();
      await expect(
        page.getByText(labels.exported, { exact: true }),
      ).toBeVisible();
      expect(await page.evaluate(() => (window as any).summaryExports)).toEqual(
        [language],
      );
    });
  }
}

for (const count of [0, 1]) {
  test(`full report indicator with ${count} observation`, async ({ page }) => {
    const labels = JSON.parse(readFileSync("src/locales/ru.json", "utf8"));
    await page.addInitScript((count) => {
      localStorage.setItem("language", "ru");
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: "FINISHED",
              report: {
                case_id: "indicator-fixture",
                conclusion: "INCONCLUSIVE",
                device: {},
                host: {},
                checks: [],
                limitations: [],
                findings: count
                  ? [
                      {
                        id: "one",
                        severity: "REVIEW",
                        title: "Single observation",
                        detail: "Inert fixture",
                        artifact: "original.txt",
                      },
                    ]
                  : [],
              },
            }),
          },
        },
      };
    }, count);
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.fullReport, exact: true })
      .click();
    const indicator = page.getByRole("button", {
      name: new RegExp(labels.reportFindingsPresent),
    });
    if (count) {
      await expect(indicator).toHaveText(`${labels.reportFindingsPresent} 1`);
      await indicator.click();
      await expect(
        page.getByRole("heading", { name: labels.findingsTitle }),
      ).toBeFocused();
    } else {
      await expect(indicator).toHaveCount(0);
    }
  });
}
