import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("opens signed APK coverage, filters packages and shows missing splits", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const caseID = "fixture-apk";
    const sha256 = "a".repeat(64);
    let attempts = 0;
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({
            running: false,
            progress: "FINISHED",
            case_path: "fixture",
            report: {
              case_id: caseID,
              conclusion: "INCONCLUSIVE",
              high_risk: false,
              device: {},
              host: {},
              checks: [
                {
                  id: "apk-package-coverage",
                  status: "PARTIAL",
                  reason: "Fixture coverage",
                  tool: "guard-apk/1",
                  artifact: "apk.package-coverage.json",
                  artifact_sha256: sha256,
                },
              ],
              findings: [],
              limitations: [],
            },
          }),
          APKPackageCoverage: async (id: string) => ({
            case_id: id,
            sha256: ++attempts === 1 ? "b".repeat(64) : sha256,
            inventory: {
              package_inventory_complete: true,
              packages_omitted: 0,
              packages: [
                {
                  package: "com.fixture.complete",
                  path_check: "apk-paths-0000",
                  path_status: "COMPLETED",
                  reported_paths: 1,
                  reads: { "apk-0001": "COMPLETED" },
                  status: "COMPLETE",
                },
                {
                  package: "com.fixture.partial",
                  path_check: "apk-paths-0001",
                  path_status: "COMPLETED",
                  reported_paths: 2,
                  reads: { "apk-0002": "COMPLETED" },
                  reads_omitted_by_count_limit: 1,
                  status: "PARTIAL",
                },
              ],
            },
          }),
          Devices: async () => {
            throw Error("Saved coverage must not contact an Android device");
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  const open = page.getByRole("button", { name: "Open package coverage" });
  await open.click();
  await expect(page.getByRole("alert")).toHaveText(
    "Package coverage could not be verified for this case.",
  );
  await open.click();
  const table = page.getByRole("table", { name: "Android APK coverage" });
  await expect(table.getByRole("row")).toHaveCount(3);
  await expect(page.getByText("Guard saved every reported APK for 1 of 2 listed packages.")).toBeVisible();
  const search = page.getByRole("searchbox", { name: "Find a package" });
  await search.fill("partial");
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByText("1 / 2")).toBeVisible();
  await table.locator("summary").click();
  await expect(
    table.getByText(/APK parts omitted by the count limit/),
  ).toBeVisible();
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await search.fill("missing");
  await expect(page.getByText("No packages match this view.")).toBeVisible();
});
