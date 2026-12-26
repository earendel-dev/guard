import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };

test("one source refresh supersedes a delayed initial result", async ({ page }) => {
  await page.addInitScript(() => {
    let release: () => void;
    const initial = new Promise<void>((resolve) => { release = resolve; });
    const fixture = {
      pending: true,
      calls: 0,
      release: () => release(),
      go: { main: { Desktop: {
        Status: async () => ({ running: false, progress: "IDLE" }),
        Sources: async () => {
          fixture.calls++;
          if (fixture.pending) {
            await initial;
            return [];
          }
          return [{
            component: "fixture",
            publisher: "Current source",
            fingerprint: "a".repeat(64),
            data_health: "STALE",
            last_update: { status: "UP_TO_DATE" },
          }];
        },
      } } },
    };
    Object.assign(window, { go: fixture.go, fixture });
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.databases }).click();
  await page.waitForFunction(() => (window as any).fixture.calls > 0);
  const before = await page.evaluate(() => {
    const fixture = (window as any).fixture;
    fixture.pending = false;
    return fixture.calls;
  });
  await expect(page.getByText(en.noSources)).toHaveCount(0);
  const refresh = page.getByRole("button", { name: "Refresh source list", exact: true });
  await refresh.click();
  const current = page.getByRole("heading", { name: "Current source" });
  await expect(current).toBeVisible();
  await expect(refresh).toBeEnabled();
  expect.soft(await page.evaluate(() => (window as any).fixture.calls)).toBe(before + 1);
  await page.evaluate(() => {
    (window as any).fixture.release();
    return new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  await expect(current).toBeVisible();
  await expect(page.getByText(en.noSources)).toHaveCount(0);
});

test("source controls without a backend do not report an empty registry", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: en.databases }).click();
  await expect(page.getByRole("button", { name: en.refresh })).toBeDisabled();
  await expect(page.getByRole("button", { name: en.reviewSource })).toBeDisabled();
  await expect(page.getByText(en.configuration, { exact: true })).toBeVisible();
  await expect(page.getByText(en.noSources)).toHaveCount(0);
});

for (const failure of [false, true]) {
  test(`source enrollment ${failure ? "failure" : "success"} requires explicit fingerprint and license approval`, async ({
    page,
  }) => {
    await page.addInitScript((failure) => {
      const fingerprint = "a".repeat(64);
      let enrolled = false;
      (window as any).sourceCalls = [];
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({ running: false, progress: "IDLE" }),
            Sources: async () =>
              enrolled
                ? [
                    {
                      component: "fixture-iocs",
                      publisher: "Synthetic publisher",
                      fingerprint,
                      data_health: "NOT_AVAILABLE",
                      version: "",
                      sequence: 0,
                      remote_available: false,
                      active: true,
                      last_update: {},
                    },
                  ]
                : [],
            ReviewSource: async (...args: any[]) => {
              (window as any).sourceCalls.push(["review", ...args]);
              return {
                nonce: "server-bound-review",
                expires: "2099-01-01",
                proposal: {
                  fingerprint,
                  descriptor_sha256: "fixture-descriptor",
                  descriptor: {
                    component: "fixture-iocs",
                    publisher: "Synthetic publisher",
                    licenses: ["CC0-1.0"],
                    aging_hours: 12,
                    stale_hours: 24,
                    expiry_hours: 48,
                  },
                },
              };
            },
            ConfirmSource: async (...args: any[]) => {
              (window as any).sourceCalls.push(["confirm", ...args]);
              await new Promise((resolve) => setTimeout(resolve, 200));
              if (failure)
                throw Error("Fixture signature key approval rejected");
              enrolled = true;
            },
            Devices: async () => {
              throw Error("Device access forbidden from source management");
            },
          },
        },
      };
    }, failure);
    await page.goto("/");
    await page.getByRole("button", { name: "Intelligence databases" }).click();
    await page
      .getByRole("button", { name: "Review a source descriptor", exact: true })
      .click();
    const enroll = page.getByRole("button", {
      name: "Trust and enroll source",
    });
    await expect(enroll).toBeDisabled();
    await page
      .getByLabel("Enter the independently verified fingerprint")
      .fill("a".repeat(64));
    await expect(enroll).toBeDisabled();
    await page.getByLabel("I verified the publisher key independently").check();
    await expect(enroll).toBeEnabled();
    const accessibility = await new AxeBuilder({ page }).analyze();
    expect(accessibility.violations).toEqual([]);
    await enroll.click();
    await expect(enroll).toBeDisabled();
    if (failure) {
      await expect(page.getByRole("alert")).toContainText(
        "Fixture signature key approval rejected",
      );
      await expect(enroll).toBeEnabled();
    } else {
      await expect(
        page.getByText(
          "Source approval saved. An empty source does not provide detection coverage.",
        ),
      ).toBeVisible();
      await expect(
        page.getByText("NOT_AVAILABLE", { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Check for signed update" }),
      ).toHaveCount(0);
      await expect(
        page.getByRole("button", { name: "Install signed offline package" }),
      ).toBeEnabled();
      await page.getByText("Source verification and history").click();
      const details = page.locator("details");
      await expect(
        details.locator("div").filter({ hasText: "Package signature" }),
      ).toContainText("UNKNOWN");
    }
    expect(await page.evaluate(() => (window as any).sourceCalls)).toEqual([
      ["review", "en"],
      ["confirm", "server-bound-review", "a".repeat(64)],
    ]);
  });
}

test("source updates preserve data health after failure and use only registered identifiers", async ({
  page,
}) => {
  await page.addInitScript(() => {
    (window as any).sourceCalls = [];
    let status = "";
    (window as any).go = {
      main: {
        Desktop: {
          Status: async () => ({ running: false, progress: "IDLE" }),
          Sources: async () => [
            {
              component: "fixture-iocs",
              publisher: "Synthetic publisher",
              fingerprint: "b".repeat(64),
              data_health: "CURRENT",
              version: "fixture-1",
              sequence: 7,
              remote_available: true,
              active: true,
              approved_licenses: ["CC0-1.0"],
              license: "CC0-1.0",
              aging_hours: 12,
              stale_hours: 24,
              expiry_hours: 48,
              payload_sha256: "f".repeat(64),
              signature_status: "VERIFIED",
              bundle_objects: 0,
              source_updated: "2026-10-03T08:00:00Z",
              last_integrity_verification: "2026-10-04T08:00:00Z",
              last_update: {
                status,
                last_successful_install: "2026-10-03T09:00:00Z",
                last_successful_download: "0001-01-01T00:00:00Z",
                last_failed_update: status ? "2026-10-04T09:00:00Z" : undefined,
              },
            },
          ],
          UpdateSource: async (...args: any[]) => {
            (window as any).sourceCalls.push(["update", ...args]);
            status = "UPDATE_FAILED";
            throw Error("Synthetic network failure; previous data retained");
          },
          InstallSource: async (...args: any[]) => {
            (window as any).sourceCalls.push(["offline", ...args]);
            return null;
          },
        },
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Intelligence databases" }).click();
  await expect(page.getByText("CURRENT", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).sourceCalls)).toEqual([]);
  await page.getByRole("button", { name: "Check for signed update" }).click();
  await expect(page.getByRole("alert")).toContainText("previous data retained");
  await expect(page.getByText("CURRENT", { exact: true })).toBeVisible();
  await expect(page.getByText("UPDATE_FAILED", { exact: true })).toBeVisible();
  await page.getByText("Source verification and history").click();
  const details = page.locator("details");
  await expect(
    details.getByText("12 / 24 / 48", { exact: true }),
  ).toBeVisible();
  await expect(
    details.getByText("f".repeat(64), { exact: true }),
  ).toBeVisible();
  await expect(details.getByText("Verified", { exact: true })).toBeVisible();
  await expect(
    details
      .locator("div")
      .filter({ hasText: "Objects in the verified STIX bundle" })
      .locator("dd"),
  ).toHaveText("0");
  await expect(
    details.locator("div").filter({ hasText: "Last successful download" }),
  ).toContainText("UNKNOWN");
  await expect(
    details.locator("div").filter({ hasText: "Last update failure" }),
  ).toContainText("2026");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await page
    .getByRole("button", { name: "Install signed offline package" })
    .click();
  await expect(
    page.getByRole("button", { name: "Install signed offline package" }),
  ).toBeEnabled();
  expect(await page.evaluate(() => (window as any).sourceCalls)).toEqual([
    ["update", "fixture-iocs"],
    ["offline", "en", "fixture-iocs"],
  ]);
});

test("invalid stored settings recover to the default locale and theme", async ({
  page,
}) => {
  await page.addInitScript(() => {
    localStorage.setItem("language", "../../invalid");
    localStorage.setItem("theme", "invalid");
  });
  await page.goto("/");
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "white");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
});
