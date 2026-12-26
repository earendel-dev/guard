import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { readFileSync } from "node:fs";

for (const language of ["en", "ru", "zh", "fa"]) {
  const labels = JSON.parse(
    readFileSync(`src/locales/${language}.json`, "utf8"),
  );
  test(`iOS crash context verifies saved evidence and renders passive data in ${language}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 720, height: 640 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript((language) => {
      const caseID = "fixture-crash-case";
      const digest = "a".repeat(64);
      const report = {
        case_id: caseID,
        conclusion: "INCONCLUSIVE",
        high_risk: false,
        device: {},
        host: {},
        checks: [
          {
            id: "ios-diagnostic-crash-body",
            status: "PARTIAL",
            reason: "Verified crash fixture",
            tool: "guard-ios-ips/0.3.0",
            artifact: "ios.diagnostic.inventory.json",
            artifact_sha256: digest,
          },
        ],
        findings: [],
        limitations: [],
      };
      let attempts = 0;
      localStorage.setItem("language", language);
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: "FINISHED",
              report,
              case_path: "fixture-case",
            }),
            IOSCrashContext: async (id: string) => {
              if (id !== caseID) throw Error("Wrong selected case");
              attempts++;
              return {
                case_id: caseID,
                sha256: attempts === 1 ? "b".repeat(64) : digest,
                source_sha256: "c".repeat(64),
                coverage: {
                  files: 1,
                  body: {
                    parsed: 1,
                    missing: 0,
                    invalid: 0,
                    unbound: 0,
                    limited: 0,
                  },
                },
                records: [
                  {
                    member: `logs/<img src=x onerror="window.injected=true">.ips`,
                    ips: {
                      state: "PARSED",
                      header_sha256: "d".repeat(64),
                      incident_id: "fixture-incident",
                      body: {
                        state: "PARSED",
                        sha256: "e".repeat(64),
                        process: "FixtureApp",
                        pid: 4,
                        parent_pid: 0,
                        reported_capture_at: "2026-12-04T15:01:02.123456Z",
                        exception_type: "EXC_CRASH",
                        signal: "SIGABRT",
                        termination_namespace: "SIGNAL",
                        termination_code: "18446744073709551615",
                        faulting_stack: {
                          state: "PARTIAL",
                          thread_index: 0,
                          frame_count: 2,
                          unresolved_frames: 1,
                          omitted_frames: 0,
                          frames: [
                            {
                              index: 0,
                              image_index: 0,
                              image_name:
                                '<img src=x onerror="window.injected=true">',
                              image_uuid:
                                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                              image_offset: "18446744073709551614",
                            },
                          ],
                        },
                      },
                    },
                  },
                ],
                records_omitted: 0,
              };
            },
            Devices: async () => {
              throw Error("Saved report must not contact a device");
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
      name: labels.crashTitle,
      exact: true,
    });
    const open = panel.getByRole("button", {
      name: labels.crashOpen,
      exact: true,
    });
    await open.focus();
    await page.keyboard.press("Enter");
    await expect(panel.getByRole("alert")).toHaveText(labels.crashError);
    await expect(open).toBeFocused();
    await expect(panel.getByRole("table")).toHaveCount(0);
    await page.keyboard.press("Enter");
    await expect(panel.getByRole("status")).toHaveText(labels.crashVerified);
    const table = panel.getByRole("table", { name: labels.crashRecords });
    await expect(table.getByText("FixtureApp (4)")).toBeVisible();
    await expect(table.getByText("2026-12-04T15:01:02.123456Z")).toBeVisible();
    await expect(
      table.getByText("SIGNAL · 18446744073709551615"),
    ).toBeVisible();
    await expect(
      table.getByText(`logs/<img src=x onerror="window.injected=true">.ips`, {
        exact: true,
      }),
    ).toBeVisible();
    await table
      .getByText(labels.timelineSourceDetails, { exact: true })
      .click();
    await expect(table.getByText("d".repeat(64))).toBeVisible();
    await expect(table.getByText("e".repeat(64))).toBeVisible();
    await expect(panel.getByText("c".repeat(64))).toBeVisible();
    await table.getByText(labels.crashStackTitle, { exact: true }).click();
    await expect(table.getByText(labels.crashStackPartial)).toBeVisible();
    await expect(
      table.getByText(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee + 18446744073709551614",
      ),
    ).toBeVisible();
    await expect(
      table.getByText('<img src=x onerror="window.injected=true">', {
        exact: true,
      }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).injected)).toBeUndefined();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await panel
      .getByRole("button", { name: labels.crashClose, exact: true })
      .click();
    await expect(open).toBeFocused();
  });
}
