import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { readFileSync } from "node:fs";

for (const language of ["en", "ru", "zh", "fa"]) {
  test(`Safari timeline from the signed iOS report (${language})`, async ({
    page,
  }) => {
    const labels = JSON.parse(
      readFileSync(`src/locales/${language}.json`, "utf8"),
    );
    await page.setViewportSize({ width: 960, height: 680 });
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      localStorage.setItem(
        "theme",
        language === "fa" ? "gray" : language === "ru" ? "black" : "white",
      );
      const fixture = window as any;
      fixture.caseID = "safari-fixture";
      fixture.calls = [];
      const digest = "a".repeat(64);
      fixture.go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: "FINISHED",
              report: {
                case_id: fixture.caseID,
                conclusion: "INCONCLUSIVE",
                device: {},
                host: {},
                findings: [],
                limitations: [],
                checks:
                  fixture.caseID === "safari-fixture"
                    ? [
                        {
                          id: "ios-safari-timeline",
                          status: "PARTIAL",
                          reason: "Synthetic coverage",
                          tool: "fixture",
                          artifact: "ios.safari.timeline.json",
                          artifact_sha256: digest,
                        },
                      ]
                    : [],
              },
            }),
            IOSSafariTimeline: async (caseID: string) => {
              fixture.calls.push(caseID);
              return {
                case_id: caseID,
                sha256: fixture.calls.length === 1 ? "0".repeat(64) : digest,
                timeline: {
                  schema: language === "en" ? 1 : 2,
                  verified_profiles: 1,
                  history: { status: "READ", rows: 4, unusable: 1 },
                  browser_state: { status: "READ", rows: 4, unusable: 0 },
                  matched: 1,
                  unmatched_state_records: 1,
                  unassessed_state_records: 0,
                  ambiguous_state_records: 2,
                  links_omitted: 0,
                  sources: {
                    history: {
                      path: "aa/blob",
                      sha256: "b".repeat(64),
                      domain: "HomeDomain",
                      manifest_path: "Library/Safari/History.db",
                    },
                    tabs: {
                      path: "bb/blob",
                      sha256: "c".repeat(64),
                      domain: "HomeDomain",
                      manifest_path: "Library/Safari/BrowserState.db",
                    },
                  },
                  links: [
                    {
                      hostname: "safari.invalid",
                      url_sha256: "d".repeat(64),
                      history: {
                        artifact: "history",
                        mvt_output_row: 2,
                        reported_time_utc: "2025-11-03T04:45:00.0012Z",
                        visit_id: "9223372036854775807",
                      },
                      browser_state: {
                        artifact: "tabs",
                        mvt_output_row: 3,
                        reported_time_utc: "2025-11-03T04:46:00.0012Z",
                      },
                    },
                  ],
                },
              };
            },
          },
        },
      };
    }, language);
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.fullReport, exact: true })
      .click();
    const panel = page.getByRole("region", {
      name: labels.safariTimelineTitle,
    });
    const open = panel.getByRole("button", { name: labels.timelineOpen });
    await open.click();
    await expect(panel.getByRole("alert")).toHaveText(labels.timelineError);
    await expect(panel.getByRole("table")).toHaveCount(0);
    await open.focus();
    await page.keyboard.press("Enter");
    await expect(panel.getByRole("status")).toHaveText(labels.timelineVerified);
    await expect(panel.getByText(labels.safariTimelineRowsRead, { exact: false })).toHaveCount(2);
    if (language === "en") {
      await expect(panel.getByText(labels.safariTimelineHistorical)).toBeVisible();
    } else {
      await expect(panel.getByText(labels.safariTimelineVerifiedProfiles)).toBeVisible();
    }
    await expect(
      panel.getByRole("button", { name: labels.timelineClose }),
    ).toBeFocused();
    const row = panel.getByRole("row", { name: /safari\.invalid/ });
    await expect(
      row.getByText("9223372036854775807", { exact: true }),
    ).toBeVisible();
    await expect(row.locator("time").first()).toHaveAttribute(
      "datetime",
      "2025-11-03T04:45:00.0012Z",
    );
    await row.getByText(labels.timelineSourceDetails).last().click();
    await expect(row.getByText("c".repeat(64), { exact: true })).toBeVisible();
    await row.getByText(labels.safariTimelineURLHash).click();
    await expect(row.getByText("d".repeat(64), { exact: true })).toBeVisible();
    expect(
      await page
        .locator("main")
        .evaluate((body) => body.scrollWidth <= body.clientWidth + 1),
    ).toBe(true);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await page.evaluate(() => {
      (window as any).caseID = "older-backup";
    });
    await expect(panel).toHaveCount(0);
    expect(await page.evaluate(() => (window as any).calls)).toEqual([
      "safari-fixture",
      "safari-fixture",
    ]);
  });
}
