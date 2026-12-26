import { test, expect } from "@playwright/test";

test("all navigation remains reachable at the minimum desktop size", async ({
  page,
}) => {
  await page.setViewportSize({ width: 960, height: 680 });
  await page.goto("/");
  await page
    .getByRole("button", { name: "Documentation", exact: false })
    .click();
  await expect(
    page.getByRole("heading", { name: "Operating boundaries", exact: true }),
  ).toBeVisible();
  const navigation = await page
    .locator("aside")
    .evaluate((element) => ({
      height: element.clientHeight,
      total: element.scrollHeight,
      scroll: element.scrollTop,
    }));
  expect(navigation.total).toBeGreaterThan(navigation.height);
  expect(navigation.scroll).toBeGreaterThan(0);
});

test("verified audit view expires in memory and clears visible rows", async ({
  page,
}) => {
  await page.clock.install({ time: new Date("2026-11-27T00:00:00Z") });
  await page.addInitScript(() => {
    (window as any).clearCount = 0;
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({ running: false, progress: "IDLE" }),
          OpenLogs: async () => ({
            case_id: "expiring-case",
            verified_at: new Date().toISOString(),
            expires: new Date(Date.now() + 600000).toISOString(),
            stream: "audit.jsonl",
            kinds: ["session"],
            statuses: ["STARTED"],
            page: {
              events: [
                {
                  sequence: 1,
                  at: new Date().toISOString(),
                  kind: "session",
                  subject: "private-local-event",
                  status: "STARTED",
                  previous: "",
                  hash: "a".repeat(64),
                },
              ],
              total: 1,
              matched: 1,
              offset: 0,
              has_more: false,
            },
          }),
          ClearLogs: async () => {
            (window as any).clearCount++;
          },
        },
      },
    };
  });
  await page.goto("/");
  await page
    .getByRole("button", { name: "Case audit logs", exact: true })
    .click();
  await page.getByRole("button", { name: "Open verified case logs" }).click();
  await expect(
    page.getByRole("cell", { name: "private-local-event", exact: true }),
  ).toBeVisible();
  await page.clock.fastForward(600001);
  await expect(
    page.getByRole("cell", { name: "private-local-event", exact: true }),
  ).toHaveCount(0);
  await expect(page.getByRole("alert")).toContainText(
    "The private log view expired",
  );
  expect(await page.evaluate(() => (window as any).clearCount)).toBeGreaterThan(
    0,
  );
});
