import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { readFileSync } from "node:fs";

for (const language of ["en", "ru", "zh", "fa"]) {
  test(`verified timeline in the selected report (${language})`, async ({
    page,
  }) => {
    const labels = JSON.parse(
      readFileSync(`src/locales/${language}.json`, "utf8"),
    );
    const path = '<img src=x onerror="window.injected=true">';
    await page.setViewportSize({ width: 960, height: 680 });
    await page.addInitScript(
      ({ language, path }) => {
        localStorage.setItem("language", language);
        localStorage.setItem(
          "theme",
          language === "fa" ? "gray" : language === "ru" ? "black" : "white",
        );
        const fixture = window as any;
        fixture.timelineCalls = [];
        fixture.viewCase = "initial-case";
        fixture.injected = false;
        const sha256 = "a".repeat(64);
        fixture.go = {
          main: {
            Desktop: {
              Status: async () => ({
                running: false,
                progress: "FINISHED",
                report: {
                  case_id: fixture.viewCase,
                  conclusion: "INCONCLUSIVE",
                  device: {},
                  host: {},
                  findings: [],
                  limitations: [],
                  checks: [
                    {
                      id: "intrusion-network-timeline",
                      status:
                        fixture.viewCase === "conflicting-case"
                          ? "INCONCLUSIVE"
                          : "PARTIAL",
                      reason: "Synthetic coverage",
                      reason_code:
                        fixture.viewCase === "conflicting-case"
                          ? "ORIGINAL_LINE_MISMATCH"
                          : undefined,
                      tool: "fixture",
                      artifact:
                        fixture.viewCase === "conflicting-case"
                          ? "mvt.analysis.json"
                          : "intrusion.timeline.json",
                      artifact_sha256: sha256,
                    },
                  ],
                },
              }),
              IntrusionTimeline: async (caseID: string) => {
                fixture.timelineCalls.push(caseID);
                if (fixture.timelineCalls.length === 2)
                  await new Promise<void>((resolve) => {
                    fixture.finishTimeline = resolve;
                  });
                const empty = caseID !== "initial-case";
                return {
                  case_id:
                    fixture.timelineCalls.length === 1 ? "wrong-case" : caseID,
                  sha256,
                  sources: {
                    dns: { path, sha256: "b".repeat(64) },
                    connection: {
                      path: "logs/connection.txt",
                      sha256: "c".repeat(64),
                    },
                  },
                  timeline: {
                    matched: empty ? 0 : 21,
                    connection_ambiguous: 2,
                    connection_unmatched: 3,
                    dns_unusable: 1,
                    connection_unusable: 0,
                    links_omitted: 0,
                    links: empty
                      ? []
                      : Array.from({ length: 21 }, (_, index) => ({
                          package: `org.fixture${index}`,
                          hostname: "dns.invalid",
                          ip: "192.0.2.34",
                          dns: {
                            artifact: "dns",
                            line: 12,
                            time_ms: 1746979200000,
                          },
                          connection: {
                            artifact: "connection",
                            line: index + 10,
                            time_ms: 1746979201000 + index,
                          },
                        })),
                  },
                };
              },
            },
          },
        };
      },
      { language, path },
    );
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.fullReport, exact: true })
      .click();
    const panel = page.getByRole("region", {
      name: labels.timelineTitle,
      exact: true,
    });
    const open = panel.getByRole("button", { name: labels.timelineOpen });
    await expect(open).toBeEnabled();
    await open.click();
    await expect(panel.getByRole("alert")).toHaveText(labels.timelineError);
    await expect(panel.getByRole("table")).toHaveCount(0);
    await open.focus();
    await page.keyboard.press("Enter");
    await expect(open).toBeDisabled();
    await expect(panel.getByRole("status")).toHaveText(labels.timelineLoading);
    await page.evaluate(() => (window as any).finishTimeline());
    const hide = panel.getByRole("button", { name: labels.timelineClose });
    await expect(hide).toBeFocused();
    await expect(hide).toHaveAttribute("aria-expanded", "true");
    const table = panel.getByRole("table");
    await expect(table.getByRole("row")).toHaveCount(21);
    const first = table.getByRole("row", { name: /org\.fixture0\b/ });
    await expect(first.getByText(path, { exact: true })).toBeVisible();
    await expect(first.locator("time").first()).toHaveAttribute(
      "datetime",
      "2025-05-11T16:00:00.000Z",
    );
    await first.getByText(labels.timelineSourceDetails).first().click();
    await expect(
      first.getByText("b".repeat(64), { exact: true }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).injected)).toBe(false);
    expect(
      await page
        .locator("main")
        .evaluate((body) => body.scrollWidth <= body.clientWidth + 1),
    ).toBe(true);
    if (language === "fa") {
      await first.screenshot({
        path: "../work/intrusion-timeline-view/timeline-fa.png",
      });
    }
    await panel.getByRole("button", { name: labels.apkCompareNext }).click();
    await expect(table.getByRole("row")).toHaveCount(2);
    await expect(
      table.getByText("org.fixture20", { exact: true }),
    ).toBeVisible();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await page.evaluate(() => {
      (window as any).viewCase = "next-case";
    });
    await expect(open).toBeVisible();
    await expect(table).toHaveCount(0);
    await open.click();
    await expect(panel.getByText(labels.timelineEmpty)).toBeVisible();
    await hide.click();
    await expect(panel.getByText(labels.timelineEmpty)).toHaveCount(0);
    await page.evaluate(() => {
      (window as any).viewCase = "conflicting-case";
    });
    await expect(panel).toHaveCount(0);
    await expect(
      page.getByText(labels.timelineOriginalLineMismatch),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).timelineCalls)).toEqual([
      "initial-case",
      "initial-case",
      "next-case",
    ]);
  });
}
