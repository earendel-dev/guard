import { test, expect } from "@playwright/test";

test("unchanged report polling preserves complete data and new cases clear prior conclusions", async ({
  page,
}) => {
  await page.clock.install({ time: new Date("2026-11-27T00:00:00Z") });
  await page.addInitScript(() => {
    (window as any).knownCases = [];
    (window as any).phase = "first";
    const report = (id: string) => ({
      case_id: id,
      device: {},
      host: { trust: "UNKNOWN" },
      checks: [
        {
          id: "complete-record",
          status: "NOT_AVAILABLE",
          reason: "Original complete diagnostic",
          tool: "fixture",
        },
      ],
      findings: [],
      conclusion: "INCONCLUSIVE",
      high_risk: false,
      limitations: ["Original complete limitation"],
    });
    (window as any).go = {
      main: {
        Desktop: {
          Status: async (known: string) => {
            (window as any).knownCases.push(known);
            if ((window as any).phase === "starting")
              return {
                running: true,
                progress: "STARTING",
                has_report: false,
                case_id: "",
                report: null,
              };
            const id =
              (window as any).phase === "first"
                ? "first-complete-case"
                : "second-complete-case";
            return {
              running: false,
              progress: "FINISHED",
              has_report: true,
              case_id: id,
              ...(known === id ? {} : { report: report(id) }),
            };
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  await expect(
    page.getByText("first-complete-case", { exact: true }),
  ).toBeVisible();
  await page.clock.fastForward(1001);
  const diagnostic = page.getByText("Original complete diagnostic", { exact: true });
  await expect(diagnostic).toBeHidden();
  await diagnostic.locator("..").locator("summary").click();
  await expect(diagnostic).toBeVisible();
  expect(await page.evaluate(() => (window as any).knownCases)).toContain(
    "first-complete-case",
  );
  await page.evaluate(() => {
    (window as any).phase = "starting";
  });
  await page.clock.fastForward(1001);
  await expect(
    page.getByText("A finalized investigation report is not available yet.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByText("first-complete-case", { exact: true }),
  ).toHaveCount(0);
  await page.evaluate(() => {
    (window as any).phase = "second";
  });
  await page.clock.fastForward(1001);
  await expect(
    page.getByText("second-complete-case", { exact: true }),
  ).toBeVisible();
  expect((await page.evaluate(() => (window as any).knownCases)).at(-1)).toBe(
    "",
  );
  await expect(
    page.getByText("Original complete limitation", { exact: true }),
  ).toBeVisible();
});
