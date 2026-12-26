import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

for (const outcome of ["success", "cancel", "error"]) {
  test(`verified log view ${outcome} keeps evidence passive and export complete`, async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript((outcome) => {
      (window as any).logCalls = [];
      (window as any).injected = false;
      const events = Array.from({ length: 205 }, (_, i) => ({
        sequence: i + 1,
        at: "2026-11-27T00:00:00Z",
        kind: "analysis",
        subject:
          i === 0
            ? '<img src=x onerror="window.injected=true">'
            : "fixture-subject",
        status: i % 2 ? "COMPLETED" : "BLOCKED",
        previous: "fixture",
        hash: "a".repeat(64),
      }));
      const snapshot = (filter: any = { offset: 0, limit: 100 }) => {
        const matching = events.filter(
          (e) =>
            (!filter.kind || filter.kind === e.kind) &&
            (!filter.status || filter.status === e.status) &&
            (!filter.text || e.subject.includes(filter.text)),
        );
        return {
          case_id: "selected-signed-case",
          verified_at: new Date().toISOString(),
          expires: new Date(Date.now() + 600000).toISOString(),
          stream: "audit.jsonl",
          kinds: ["analysis"],
          statuses: ["COMPLETED", "BLOCKED"],
          page: {
            events: matching.slice(filter.offset, filter.offset + filter.limit),
            total: 205,
            matched: matching.length,
            offset: filter.offset,
            has_more: filter.offset + filter.limit < matching.length,
          },
        };
      };
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({ running: false, progress: "FINISHED" }),
            OpenLogs: async (...args: any[]) => {
              (window as any).logCalls.push(["open", ...args]);
              await new Promise((resolve) => setTimeout(resolve, 150));
              if (outcome === "cancel") return null;
              if (outcome === "error")
                throw Error("Fixture owner key does not match");
              return snapshot();
            },
            QueryLogs: async (filter: any) => {
              (window as any).logCalls.push(["query", filter]);
              return snapshot(filter);
            },
            ClearLogs: async () => {
              (window as any).logCalls.push(["clear"]);
            },
            ExportLogCase: async (...args: any[]) => {
              (window as any).logCalls.push(["export-full-case", ...args]);
              return "complete-encrypted-case.zip";
            },
            Devices: async () => {
              throw Error("No phone operations are permitted for logs");
            },
            Cancel: async () => {},
          },
        },
      };
    }, outcome);
    await page.goto("/");
    await page
      .getByRole("button", { name: "Case audit logs", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "Close log view" }),
    ).toBeDisabled();
    await page.getByRole("button", { name: "Open verified case logs" }).click();
    if (outcome !== "success") {
      if (outcome === "error")
        await expect(page.getByRole("alert")).toContainText(
          "owner key does not match",
        );
      await expect(
        page.getByText("No verified log selected.", { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Export complete selected case" }),
      ).toHaveCount(0);
      return;
    }
    await expect(
      page.getByRole("heading", {
        name: "Selected case: selected-signed-case",
      }),
    ).toBeVisible();
    await expect(
      page.getByText('<img src=x onerror="window.injected=true">', {
        exact: true,
      }),
    ).toBeVisible();
    expect(await page.evaluate(() => (window as any).injected)).toBe(false);
    for (const theme of ["white", "black", "gray"]) {
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
      }, theme);
      const accessibility = await new AxeBuilder({ page }).analyze();
      expect(accessibility.violations).toEqual([]);
    }
    await page.getByRole("button", { name: "Next page" }).click();
    await expect(
      page.getByRole("cell", { name: "101", exact: false }).first(),
    ).toBeVisible();
    await page
      .getByLabel("Event status", { exact: true })
      .selectOption("COMPLETED");
    await page
      .getByLabel("Search event metadata (literal text)")
      .fill("fixture-subject");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await expect(
      page.getByText("Matching / total events: 102 / 205"),
    ).toBeVisible();
    await page
      .getByRole("button", { name: "Export complete selected case" })
      .click();
    await expect(
      page.getByText("Encrypted case exported", { exact: true }),
    ).toBeVisible();
    const calls = await page.evaluate(() => (window as any).logCalls);
    expect(calls).toContainEqual(["open", "en"]);
    expect(calls).toContainEqual(["export-full-case", "en"]);
    expect(calls).toContainEqual([
      "query",
      {
        text: "fixture-subject",
        kind: "",
        status: "COMPLETED",
        offset: 0,
        limit: 100,
      },
    ]);
    await page.getByRole("button", { name: "Close log view" }).click();
    await expect(
      page.getByText("No verified log selected.", { exact: true }),
    ).toBeVisible();
  });
}

test("leaving the log page clears the private view", async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).cleared = 0;
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({ running: false, progress: "IDLE" }),
          ClearLogs: async () => {
            (window as any).cleared++;
          },
        },
      },
    };
  });
  await page.goto("/");
  await page
    .getByRole("button", { name: "Case audit logs", exact: true })
    .click();
  await page.getByRole("button", { name: "Overview", exact: false }).click();
  expect(await page.evaluate(() => (window as any).cleared)).toBeGreaterThan(0);
});
