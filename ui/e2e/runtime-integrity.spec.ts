import { test, expect } from "@playwright/test";

test("an observed integrity failure blocks new work while preserving full encrypted export", async ({
  page,
}) => {
  await page.addInitScript(() => {
    (window as any).simulateTamper = false;
    (window as any).openedHistoricalReport = false;
    (window as any).exportCalls = [];
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => {
            const blocked = (window as any).simulateTamper;
            const historical = (window as any).openedHistoricalReport;
            return {
              running: false,
              integrity_blocked: blocked,
              integrity_failure_reason:
                blocked && !historical
                  ? "Initial pinned-file verification failed (DIGEST_CHANGED)."
                  : undefined,
              progress: blocked ? "RUNTIME_REVIEW_REQUIRED" : "FINISHED",
              case_path: blocked ? "tampered-case" : "prior-case",
              report: {
                case_id: blocked ? "tampered-case" : "prior-case",
                device: { model: "Synthetic" },
                host: { trust: blocked ? "TAMPERING_SUSPECTED" : "UNKNOWN" },
                checks: [
                  {
                    id: "runtime-file-integrity",
                    status: blocked ? "FAILED" : "COMPLETED",
                    reason: "Observed component identity",
                    tool: "guard-guard",
                    artifact: "runtime.integrity.json",
                  },
                ],
                findings: [],
                conclusion: "INCONCLUSIVE",
                limitations: ["No independent host attestation"],
                high_risk: false,
              },
            };
          },
          Devices: async () => [
            {
              serial: "FIXTURE",
              state: "device",
              description: "Synthetic test device",
            },
          ],
          Start: async () => {
            throw Error("No new acquisition permitted after integrity failure");
          },
          Export: async (...args: any[]) => {
            (window as any).exportCalls.push(args);
            return "complete-private-case.zip";
          },
        },
      },
    };
  });
  await page.goto("/");
  const check = page.getByRole("button", { name: "Check phone", exact: true });
  await check.click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("I authorize read-only ADB acquisition").check();
  const start = dialog.getByRole("button", { name: "Start check", exact: true });
  await expect(start).toBeEnabled();
  await page.evaluate(() => {
    (window as any).simulateTamper = true;
  });
  await expect(page.getByRole("alert")).toContainText(
    "Component integrity needs review",
  );
  await expect(page.getByRole("alert")).toContainText(
    "Initial pinned-file verification failed (DIGEST_CHANGED).",
  );
  await expect(dialog).toBeHidden();
  await expect(check).toBeDisabled();
  await page
    .getByRole("button", { name: "Evidence vault", exact: false })
    .click();
  await page
    .getByLabel("I have authorization from the original device owner")
    .check();
  await expect(
    page.getByRole("button", {
      name: "Import saved AndroidQF capture",
      exact: true,
    }),
  ).toBeDisabled();
  await expect(
    page.getByRole("button", {
      name: "Check a backup folder",
      exact: true,
    }),
  ).toBeDisabled();
  const exportButton = page.getByRole("button", {
    name: "Export complete encrypted case",
  });
  await expect(exportButton).toBeEnabled();
  await exportButton.click();
  expect(await page.evaluate(() => (window as any).exportCalls)).toEqual([
    ["en"],
  ]);
  await page.evaluate(() => {
    (window as any).openedHistoricalReport = true;
  });
  await expect(page.getByRole("alert")).not.toContainText("DIGEST_CHANGED");
  await expect(page.getByRole("alert")).toContainText(
    "Component integrity needs review",
  );
});
