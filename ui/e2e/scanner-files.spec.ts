import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("shows verified statuses and original paths for the selected engine", async ({ page }) => {
  await page.addInitScript(() => {
    const caseID = "signed-scanner-fixture";
    let attempts = 0;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({
        running: false, progress: "FINISHED", case_path: "fixture",
        report: {
          case_id: caseID, conclusion: "INCONCLUSIVE", high_risk: false,
          device: {}, host: {}, findings: [], limitations: [],
          checks: ["clamav", "yara"].map((id, i) => ({
            id, tool: id, status: "PARTIAL", reason: "Fixture results",
            artifact: `androidqf.${id}.json`, artifact_sha256: (i ? "b" : "a").repeat(64),
            scanner_coverage: { eligible: i ? 2 : 3, completed: 1, limited: i ? 0 : 1, unprocessed: 1 },
          })),
        },
      }),
      ScannerFiles: async (selected: string, check: string, artifact: string) => {
        if (selected !== caseID || artifact !== `androidqf.${check}.json`) throw new Error("wrong scanner inventory");
        return {
          case_id: selected,
          sha256: (++attempts === 1 ? "c" : check === "yara" ? "b" : "a").repeat(64),
          files: [
            { artifact: "apk.0000.apk", path: "apps/base.apk", status: "COMPLETED", sha256: "1".repeat(64) },
            { artifact: "apk.0001.apk", path: "apps/split.apk", status: "NOT_RUN", sha256: "2".repeat(64) },
            ...(check === "clamav" ? [{ artifact: "apk.0002.apk", path: "apps/slow.apk", status: "PARTIAL",
              sha256: "3".repeat(64), reason: "batch", reason_code: "CLAMAV_SCAN_TIMEOUT" }] : []),
          ],
        };
      },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  await expect(page.getByText("ClamAV timing was not recorded", { exact: true })).toBeVisible();
  const panel = page.getByRole("region", { name: "File results", exact: true }).first();
  const open = panel.getByRole("button", { name: "Show files" });
  await open.click();
  await expect(panel.getByRole("alert")).toHaveText("Could not verify the file results for this case.");
  await open.click();
  const table = panel.getByRole("table", { name: "File results" });
  await expect(table.getByRole("row")).toHaveCount(4);
  const search = panel.getByRole("searchbox", { name: "Find a file or status" });
  await search.fill("time limit");
  await expect(table.getByRole("row")).toHaveCount(2);
  await table.locator("summary").click();
  await expect(table.getByText("ClamAV reached the time limit for this file. Coverage is incomplete.")).toBeVisible();
  await search.fill("CLAMAV_SCAN_TIMEOUT");
  await expect(table.getByText("apps/slow.apk")).toBeVisible();
  await search.fill("split");
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByText("apps/split.apk")).toBeVisible();
  await expect(table.getByText("NOT RUN", { exact: true })).toBeVisible();
  await panel.getByRole("combobox").selectOption("yara");
  await expect(table).toHaveCount(0);
  await open.click();
  await expect(table.getByRole("row")).toHaveCount(3);
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test("long ClamAV timing follows Core and locks while scanning", async ({ page }) => {
  await page.addInitScript(() => {
    let enabled = true;
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: !!(window as any).busy, progress: "IDLE", long_clamav: enabled }),
      SetLongClamAV: async (value: boolean) => { enabled = value; },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  const toggle = page.getByRole("checkbox", { name: "Allow longer ClamAV scans" });
  await expect(toggle).toBeChecked();
  await toggle.uncheck();
  await expect(toggle).not.toBeChecked();
  await toggle.check();
  await expect(toggle).toBeChecked();
  await page.evaluate(() => { (window as any).busy = true; });
  await expect(toggle).toBeDisabled();
  await expect(toggle).toBeChecked();
  await page.evaluate(() => { (window as any).busy = false; });
  await expect(toggle).toBeEnabled();
  await toggle.uncheck();
  await expect(toggle).not.toBeChecked();
});

test("a saved report shows the recorded timing separately from coverage", async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).go = { main: { Desktop: { Status: async () => ({
      running: false, progress: "FINISHED", long_clamav: false, case_path: "fixture",
      report: { case_id: "timing", conclusion: "INCONCLUSIVE", high_risk: false,
        device: {}, host: {}, findings: [], limitations: [], checks: [
          { id: "clamav", tool: "clamav", status: "PARTIAL", reason: "fixture", clamav_timing: "EXTENDED" },
          { id: "apk-large-clamav", tool: "clamav", status: "COMPLETED", reason: "fixture", clamav_timing: "STANDARD" },
          { id: "import-large-clamav", tool: "clamav", status: "NOT_RUN", reason: "fixture" },
        ] },
    }) } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Full report", exact: true }).click();
  await expect(page.getByRole("row").filter({ hasText: "Extended ClamAV scan" })).toContainText("PARTIAL");
  await expect(page.getByRole("row").filter({ hasText: "ClamAV scan with standard time limits" })).toContainText("COMPLETED");
  await expect(page.getByText("ClamAV timing was not recorded")).toHaveCount(0);
});
