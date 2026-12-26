import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { readFileSync } from "node:fs";
import { mkdirSync } from "node:fs";

for (const language of ["en", "zh", "ru", "fa"]) {
  const labels = JSON.parse(
    readFileSync(`src/locales/${language}.json`, "utf8"),
  );
  test(`full report ${language} preserves all evidence rows and localized export`, async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      (window as any).reportActions = [];
      (window as any).injected = false;
      const report = {
        schema: 1,
        case_id: "complete-fixture-report",
        version: "0.1.0-alpha.2",
        started: "2026-11-27T00:00:00Z",
        finished: "2026-11-27T00:01:00Z",
        device: {
          model: "<script>window.injected=true</script>",
          serial: "synthetic-only",
        },
        host: { trust: "UNKNOWN", system: "Synthetic host" },
        acquisition: {
          method: "ADB_READ_ONLY",
          read_only_consent: true,
          side_effects: "Fixture side effect",
        },
        checks: [...Array.from({ length: 28 }, (_, index) => ({
          id: `check-${index}`,
          status:
            index === 27
              ? "INCOMPLETE"
              : index % 2
                ? "PARTIAL"
                : "NOT_AVAILABLE",
          reason: `Original diagnostic ${index}`,
          tool: `fixture-engine/${index}`,
          artifact: `artifact-${index}.bin`,
          ...(index === 0 && {
            artifact_sha256: "a".repeat(64),
            started: "2026-11-27T00:00:10Z",
            finished: "2026-11-27T00:00:11Z",
          }),
        })), {
          id: "mvt-ioc-freshness",
          status: "PARTIAL",
          reason: "Original freshness diagnostic",
          reason_code: "STALE",
          tool: "guard-ioc",
          artifact: "mvt.provenance.json",
        }, {
          id: "mvt-dns-domain-review",
          status: "PARTIAL",
          reason: "Preserved original DNS review",
          tool: "guard-mvt-dns/1",
        }, {
          id: "mvt-intrusion-source-references",
          status: "PARTIAL",
          reason: "Preserved original Android log references",
          tool: "guard-intrusion-references/1",
        }, {
          id: "mvt-intrusion-event-coverage",
          status: "INCONCLUSIVE",
          reason: "Preserved original coverage discrepancy",
          tool: "guard-intrusion-coverage/1",
          artifact: "mvt.intrusion.coverage.json",
          record_comparison: {
            original_candidates: 12,
            engine_rows: 12,
            verified_rows: 11,
            unverifiable_source_lines: 0,
          },
        }, {
          id: "apk-manifest-attribution",
          status: "INCONCLUSIVE",
          reason: "Preserved original APK attribution",
          tool: "guard-apk-manifest-attribution/1",
        }, {
          id: "apk-0001",
          status: "NOT_RUN",
          reason: "Insufficient free space for the next APK and safe case finalization",
          reason_code: "APK_STORAGE_LOW",
          tool: "guard-apk/1",
        }, {
          id: "apk-0002",
          status: "PARTIAL",
          reason: "APK read or its diagnostics exceeded transport bounds; available bytes retained",
          reason_code: "APK_READ_TRUNCATED",
          tool: "guard-apk/1",
          artifact: "apk.0002.apk",
        }, {
          id: "ios-mvt-domain-review",
          status: "PARTIAL",
          reason: "Preserved original browser domain review",
          tool: "guard-ios-mvt-domain/1",
        }, {
          id: "ios-mvt-manifest-coverage",
          status: "INCONCLUSIVE",
          reason: "Preserved original backup file list difference",
          tool: "guard-ios-mvt-manifest/1",
        }, {
          id: "ios-mvt-browser-coverage",
          status: "INCONCLUSIVE",
          reason: "Preserved browser records differ from MVT output",
          tool: "guard-ios-mvt-coverage/2",
          record_comparison: {
            original_candidates: 5,
            engine_rows: 5,
            verified_rows: 4,
            unverifiable_source_lines: 0,
          },
        }, {
          id: "ios-safari-original-coverage",
          status: "INCONCLUSIVE",
          reason: "Safari comparison differed",
          tool: "guard-safari-originals/1",
          record_comparison: {
            original_candidates: 3,
            engine_rows: 3,
            verified_rows: 2,
            unverifiable_source_lines: 0,
          },
        }],
        findings: [
          {
            id: "one",
            severity: "REVIEW",
            title: "First original observation",
            detail: "Original observation detail",
            artifact: "artifact-1.bin",
            assessment: {
              classification: "CONFIRMED_INDICATOR_MATCH",
              match: "EXACT",
              tool: "fixture matcher/1",
              source: "Fixture publisher",
              source_version: "2026.1",
              analysis_artifact: "ioc.analysis.json",
              provenance_artifact: "ioc.provenance.json",
              artifact_sha256: "b".repeat(64),
              analyzed_at: "2026-11-27T00:00:15Z",
              confidence_rationale: "Compared a documented indicator",
              false_positive: "Benign context remains possible",
              next_step: "Review the cited record",
              corroboration: {
                relation: "ANDROID_ACCESSIBILITY_PACKAGE_REFERENCE",
                artifact: "accessibility.txt",
                artifact_sha256: "c".repeat(64),
                analysis_artifact: "posture.json",
                acquired_at: "2026-11-27T00:00:14Z",
              },
            },
          },
          {
            id: "two",
            severity: "REVIEW",
            title: '<img src=x onerror="window.injected=true">',
            detail: "Evidence instructions remain data",
            artifact: "artifact-27.bin",
            assessment: {
              classification: "UNCORROBORATED_ANOMALY",
              match: "UNKNOWN",
              tool: "mvt-ios",
              analysis_artifact: "mvt.analysis.json",
              analyzed_at: "2026-11-27T00:00:18Z",
              output_reference: {
                source_path: "Library/Databases/DataUsage.sqlite",
                result_file: "datausage.json",
                result_row: 7,
                alert_row: 3,
                reported_at: "2021-03-09T00:00:00.5Z",
              },
            },
          },
          {
            id: "three",
            severity: "REVIEW",
            title: "Connection observation",
            detail: "Original connection log event",
            artifact: "artifact-2.bin",
            assessment: {
              classification: "UNCORROBORATED_ANOMALY",
              match: "CONTEXTUAL",
              tool: "MVT",
              analysis_artifact: "mvt.analysis.json",
              analyzed_at: "2026-11-27T00:00:19Z",
              output_reference: {
                source_path: "logs/events.txt",
                source_line: 41,
                result_file: "connect_event.json",
                result_row: 5,
                alert_row: 4,
              },
            },
          },
        ],
        conclusion: "INCONCLUSIVE",
        high_risk: true,
        limitations: ["First original limitation", "Final original limitation"],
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
            Devices: async () => {
              throw Error("Report viewing must not contact a phone");
            },
            Export: async (...args: any[]) => {
              (window as any).reportActions.push(["full-export", ...args]);
              return "complete-encrypted-case.zip";
            },
          },
        },
      };
    }, language);
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.fullReport, exact: true })
      .click();
    await expect(
      page.getByRole("heading", {
        level: 1,
        name: labels.fullReport,
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByRole("row")).toHaveCount(40);
    const storage = page.getByRole("row").filter({ hasText: "apk-0001" });
    await expect(storage.getByText(labels.apkReadStorageLow, { exact: true })).toBeVisible();
    const truncated = page.getByRole("row").filter({ hasText: "apk-0002" });
    await expect(truncated.getByText(labels.apkReadTruncated, { exact: true })).toBeVisible();
    await expect(truncated.getByText("apk.0002.apk", { exact: true })).toBeVisible();
    const freshness = page.getByRole("row").filter({ hasText: labels.mvtIOCFreshness });
    await expect(freshness.getByText(labels.mvtIOCStale, { exact: true })).toBeVisible();
    await expect(freshness.getByText("mvt.provenance.json", { exact: true })).toBeVisible();
    await expect(page.getByText(labels.mvtDNSReview, { exact: true })).toBeVisible();
    await expect(page.getByText(labels.mvtIntrusionSourceReferences, { exact: true })).toBeVisible();
    const comparison = page.getByRole("row").filter({ hasText: labels.mvtIntrusionEventCoverage });
    const number = new Intl.NumberFormat(language);
    const expectedCoverage = labels.mvtIntrusionComparisonCounts
      .replace("{verified}", number.format(11))
      .replace("{originals}", number.format(12))
      .replace("{rows}", number.format(12))
      .replace("{unverifiedLines}", number.format(0));
    await expect(comparison.getByRole("cell").nth(1)).toContainText(labels.inconclusive);
    await expect(comparison.getByText(expectedCoverage, { exact: true })).toBeVisible();
    const browser = page.getByRole("row").filter({ hasText: labels.iosMVTBrowserCoverage });
    await expect(browser.getByRole("cell").nth(1)).toContainText(labels.inconclusive);
    await expect(browser.getByText(labels.iosMVTBrowserComparisonCounts
      .replace("{verified}", number.format(4))
      .replace("{originals}", number.format(5))
      .replace("{rows}", number.format(5)), { exact: true })).toBeVisible();
    const safari = page.getByRole("row").filter({ hasText: labels.iosSafariOriginalCoverage });
    await expect(safari.getByRole("cell").nth(1)).toContainText(labels.inconclusive);
    await expect(safari.getByText(labels.iosSafariComparisonCounts
      .replace("{verified}", number.format(2))
      .replace("{originals}", number.format(3))
      .replace("{rows}", number.format(3)), { exact: true })).toBeVisible();
    await expect(page.getByText(labels.apkManifestAttribution, { exact: true })).toBeVisible();
    await expect(page.getByText(labels.iosMVTDomainReview, { exact: true })).toBeVisible();
    const manifest = page.getByRole("row").filter({ hasText: labels.iosMVTManifestCoverage });
    await expect(manifest.getByRole("cell").nth(1)).toContainText(labels.inconclusive);
    await expect(manifest.getByText("INCONCLUSIVE", { exact: true })).toBeVisible();
    const manifestDiagnostic = manifest.getByText("Preserved original backup file list difference", { exact: true });
    await expect(manifestDiagnostic).toBeHidden();
    await manifest.locator("summary").click();
    await expect(manifestDiagnostic).toBeVisible();
    await expect(
      page.getByText(labels.findingConfirmedIndicator, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("Fixture publisher · 2026.1", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("ioc.provenance.json", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("b".repeat(64), { exact: true })).toBeVisible();
    await expect(
      page.getByRole("heading", { name: labels.findingCorroboration }),
    ).toBeVisible();
    await expect(
      page.getByText(labels.findingAccessibilityPackage, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("accessibility.txt", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("c".repeat(64), { exact: true })).toBeVisible();
    const mvtFinding = page.getByRole("article").filter({
      has: page.getByText("Evidence instructions remain data", { exact: true }),
    });
    for (const [label, value] of [
      [labels.findingBackupPath, "Library/Databases/DataUsage.sqlite"],
      [labels.findingMVTResult, "datausage.json · 7"],
      [labels.findingMVTAlertRow, "3"],
      [labels.findingReportedAt, "2021-03-09T00:00:00.5Z"],
    ]) {
      await expect(mvtFinding.getByText(label, { exact: true })).toBeVisible();
      await expect(mvtFinding.getByText(value, { exact: true })).toBeVisible();
    }
    const connectionFinding = page.getByRole("article").filter({
      has: page.getByText("Original connection log event", { exact: true }),
    });
    for (const [label, value] of [
      [labels.findingLogPath, "logs/events.txt"],
      [labels.findingLogLine, "41"],
      [labels.findingMVTResult, "connect_event.json · 5"],
    ]) {
      await expect(connectionFinding.getByText(label, { exact: true })).toBeVisible();
      await expect(connectionFinding.getByText(value, { exact: true })).toBeVisible();
    }
    await expect(
      page.getByRole("heading", { name: labels.reportAcquisition }),
    ).toBeVisible();
    await expect(
      page.getByText(labels.reportReadOnlyConsent, { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("Fixture side effect", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("a".repeat(64), { exact: true })).toBeVisible();
    await expect(
      page.getByText("2026-11-27T00:00:11Z", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("cell", {
        name: labels.reportStatusIncomplete + " INCOMPLETE",
        exact: true,
      }),
    ).toBeVisible();
    const original = page.getByText("Original diagnostic 27", { exact: true });
    await expect(original).toBeHidden();
    await original.locator("..").locator("summary").click();
    await expect(original).toBeVisible();
    await expect(
      page.getByText("Final original limitation", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", {
        name: '<img src=x onerror="window.injected=true">',
        exact: true,
      }),
    ).toBeVisible();
    await expect(
      page.getByText("<script>window.injected=true</script>", { exact: true }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).injected)).toBe(false);
    const host = page.getByRole("heading", { name: labels.host, exact: true }).locator("..");
    await expect(host.getByText(labels.reportHostUnverified, { exact: true })).toBeVisible();
    await expect(host.locator("pre")).toBeHidden();
    await host.getByText(labels.hostRaw, { exact: true }).click();
    await expect(host.locator("pre")).toContainText("Synthetic host");
    await host.getByText(labels.hostRaw, { exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute(
      "dir",
      language === "fa" ? "rtl" : "ltr",
    );
    mkdirSync("../work/report-visuals", { recursive: true });
    for (const theme of language === "fa"
      ? ["white", "black", "gray"]
      : ["white"]) {
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
      }, theme);
      const accessibility = await new AxeBuilder({ page }).analyze();
      expect(accessibility.violations).toEqual([]);
      await page.screenshot({
        path: `../work/report-visuals/${language}-${theme}.png`,
        fullPage: false,
      });
      if (language === "fa" && theme === "black")
        await page
          .getByRole("heading", { name: labels.host, exact: true })
          .locator("..")
          .screenshot({ path: "../work/report-visuals/fa-host-black.png" });
    }
    await page
      .getByRole("button", { name: labels.export, exact: true })
      .click();
    await expect(
      page.getByText(labels.exported, { exact: true }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).reportActions)).toEqual([
      ["full-export", language],
    ]);
  });
}

test("saved capture reports incomplete preservation without live-device consent", async ({
  page,
}) => {
  await page.addInitScript(() => {
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running: false,
            progress: "FINISHED",
            report: {
              case_id: "partial-import",
              conclusion: "INCONCLUSIVE",
              device: {},
              host: {},
              checks: [],
              findings: [],
              limitations: [],
              acquisition: {
                method: "SAVED_CAPTURE_IMPORT",
                side_effects: "No device commands issued.",
                saved: {
                  format: "ANDROIDQF",
                  owner_consent: true,
                  complete: false,
                  inventory: "androidqf.import.json",
                  preserved_files: 1,
                  preserved_bytes: 1063,
                  archive_bytes: 2048,
                  original_sha256: "d".repeat(64),
                },
              },
            },
          }),
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  const section = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Acquisition", exact: true }),
  });
  for (const text of [
    "Saved capture import",
    "Permission to use the saved input was confirmed.",
    "Incomplete",
    "1063",
    "2048",
    "androidqf.import.json",
    "d".repeat(64),
  ]) {
    await expect(section.getByText(text, { exact: true })).toBeVisible();
  }
  await expect(
    section.getByText("Read-only acquisition authorized", { exact: true }),
  ).toHaveCount(0);
});

test("no report cannot be exported as a finalized report", async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running: false,
            progress: "IDLE",
            report: null,
          }),
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  await expect(
    page.getByText("A finalized investigation report is not available yet.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Export complete encrypted case",
      exact: true,
    }),
  ).toHaveCount(0);
});
