import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };

for (const [language, labels] of Object.entries({ en, ru, zh, fa })) {
  test(`compare APK evidence with consent and preserved version precision (${language})`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 960, height: 680 });
    await page.addInitScript((language) => {
      localStorage.setItem("language", language);
      localStorage.setItem(
        "theme",
        language === "ru" ? "black" : language === "fa" ? "gray" : "white",
      );
      const inventory = {
        check_status: "PARTIAL",
        inventory_status: "AVAILABLE",
        inventory_sha256: "a".repeat(64),
        authenticated: 1,
        preserved: 2,
      };
      const left = {
        artifact: "original.apk",
        sha256: "b".repeat(64),
        manifest_sha256: "c".repeat(64),
        long_version_code: "2147483647",
      };
      const right = {
        artifact: "source.0001",
        sha256: "d".repeat(64),
        manifest_sha256: "e".repeat(64),
        long_version_code: "9223372032559808513",
        manifest_sdk: {
          status: "PARTIAL",
          min_sdk: 24,
          unresolved_fields: ["target_sdk"],
        },
      };
      localStorage.removeItem("apk-comparison-calls");
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              integrity_blocked: true,
              progress: "RUNTIME_REVIEW_REQUIRED",
            }),
            Devices: async () => [],
            CompareAPKVersions: async (...args: unknown[]) => {
              const calls = JSON.parse(
                localStorage.getItem("apk-comparison-calls") ?? "[]",
              );
              calls.push(args);
              localStorage.setItem(
                "apk-comparison-calls",
                JSON.stringify(calls),
              );
              if (calls.length === 2) return null;
              if (calls.length === 3) throw Error("wrong owner key");
              return {
                baseline: { case_id: "baseline", ...inventory },
                comparison: { case_id: "comparison", ...inventory },
                rows: [
                  {
                    package: "org.example",
                    split: "config.fa",
                    status: "VERSION_INCREASED",
                    baseline: [left],
                    comparison: [right],
                    signing: [
                      {
                        min_sdk: 24,
                        max_sdk: 27,
                        status: "UNVERIFIED",
                        comparison: {
                          scheme: "v2",
                          certificates_sha256: ["1".repeat(64)],
                        },
                      },
                      {
                        min_sdk: 28,
                        max_sdk: 33,
                        status: "SAME_SIGNERS",
                        baseline: {
                          scheme: "v3",
                          certificates_sha256: ["1".repeat(64)],
                        },
                        comparison: {
                          scheme: "v3",
                          certificates_sha256: ["1".repeat(64)],
                        },
                      },
                      {
                        min_sdk: 34,
                        max_sdk: 2147483647,
                        status: "BASELINE_TO_COMPARISON",
                        baseline: {
                          scheme: "v3",
                          certificates_sha256: ["1".repeat(64)],
                        },
                        comparison: {
                          scheme: "v3.1",
                          certificates_sha256: ["2".repeat(64)],
                          lineage_sha256: ["1".repeat(64), "2".repeat(64)],
                        },
                      },
                      {
                        min_sdk: 33,
                        max_sdk: 33,
                        preview: true,
                        status: "BASELINE_TO_COMPARISON",
                        baseline: {
                          scheme: "v3",
                          certificates_sha256: ["1".repeat(64)],
                        },
                        comparison: {
                          scheme: "v3.1",
                          certificates_sha256: ["2".repeat(64)],
                          lineage_sha256: ["1".repeat(64), "2".repeat(64)],
                        },
                      },
                    ],
                    source_stamp: {
                      status: "BASELINE_TO_COMPARISON",
                      shared_schemes: [2],
                      baseline: {
                        status: "VERIFIED",
                        certificate_sha256: "3".repeat(64),
                        verified_schemes: [2],
                      },
                      comparison: {
                        status: "PARTIAL",
                        certificate_sha256: "4".repeat(64),
                        verified_schemes: [2, 3],
                        lineage: [
                          { certificate_sha256: "3".repeat(64) },
                          { certificate_sha256: "4".repeat(64) },
                        ],
                      },
                    },
                  },
                  ...Array.from({ length: 50 }, (_, index) => ({
                    package: `org.fixture${index.toString().padStart(2, "0")}`,
                    status: "BASELINE_ONLY",
                    baseline: [left],
                    comparison: null,
                  })),
                ],
              };
            },
          },
        },
      };
    }, language);
    await page.goto("/");
    await page
      .getByRole("button", { name: labels.evidence, exact: true })
      .click();
    const panel = page.getByRole("region", { name: labels.apkCompareTitle });
    const start = panel.getByRole("button", { name: labels.apkCompareStart });
    await expect(start).toBeDisabled();
    await page
      .getByRole("checkbox", { name: labels.analysisConsent, exact: true })
      .check();
    await start.click();
    const first = panel.getByRole("row", { name: /org.example/ });
    await expect(
      first.getByText("9223372032559808513", { exact: true }),
    ).toBeVisible();
    await expect(first.getByText(labels.apkCompareHigher)).toBeVisible();
    const preview = first
      .getByRole("listitem")
      .filter({ hasText: labels.apkSigningPreview });
    await expect(preview).toContainText("Android SDK 33");
    await expect(
      first.getByText(labels.apkSigningUnverified, { exact: false }),
    ).toBeVisible();
    await expect(
      first.getByText(labels.apkSigningSame, { exact: false }),
    ).toBeVisible();
    const rotation = first
      .getByRole("listitem")
      .filter({ hasText: "Android SDK 34+" });
    await expect(rotation).toContainText(labels.apkSigningForward);
    const signerDetails = rotation.getByText(labels.apkSigningEvidence, {
      exact: true,
    });
    await signerDetails.focus();
    await expect(signerDetails).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(rotation.locator("ol li")).toHaveText([
      "1".repeat(64),
      "2".repeat(64),
    ]);
    await expect(rotation.getByText("v3.1", { exact: true })).toBeVisible();
    const stamp = first.locator("details.apk-stamp");
    const stampToggle = stamp.locator("summary");
    await expect(stampToggle).toContainText(labels.apkStampTitle);
    await expect(stampToggle).toContainText(labels.apkSigningForward);
    await stampToggle.focus();
    await expect(stampToggle).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(
      stamp.getByText(labels.apkStampSharedSchemes, { exact: false }),
    ).toContainText("v2");
    await expect(stamp.locator("ol li")).toHaveText([
      "3".repeat(64),
      "4".repeat(64),
    ]);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (language === "fa") {
      await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
      await rotation.screenshot({ path: "../work/apk-signing-fa.png" });
      await stamp.screenshot({ path: "../work/apk-stamp-fa.png" });
    }
    await first
      .getByText(labels.apkCompareEvidence, { exact: true })
      .last()
      .click();
    await expect(first.getByText("source.0001", { exact: true })).toBeVisible();
    await expect(
      first.getByText("d".repeat(64), { exact: true }),
    ).toBeVisible();
    const sdk = first.locator("td details[open] .apk-manifest-sdk");
    await expect(sdk).toContainText(labels.apkSDKPartial);
    await expect(
      sdk.getByText(labels.apkSDKMinimum, { exact: false }),
    ).toContainText("24");
    await expect(
      sdk.getByText(labels.apkSDKTarget, { exact: false }),
    ).toContainText(labels.apkSDKUnresolved);
    await expect(
      sdk.getByText(labels.apkSDKMaximum, { exact: false }),
    ).toContainText(labels.apkSDKUndeclared);
    await first
      .getByText(labels.apkCompareEvidence, { exact: true })
      .first()
      .click();
    await expect(
      first.getByText(labels.apkSDKUnassessed, { exact: false }),
    ).toBeVisible();
    if (language === "fa") {
      await sdk.last().screenshot({ path: "../work/apk-manifest-sdk-fa.png" });
    }
    await panel.getByRole("button", { name: labels.apkCompareNext }).click();
    await expect(
      panel.getByRole("row", { name: /org.fixture49/ }),
    ).toBeVisible();
    await expect(first).toHaveCount(0);
    await expect(
      panel.getByRole("button", { name: labels.apkCompareNext }),
    ).toBeDisabled();
    await start.click();
    await expect(panel.getByText(labels.apkCompareCancelled)).toBeVisible();
    await expect(panel.getByRole("table")).toHaveCount(0);
    await start.click();
    await expect(panel.getByRole("alert")).toHaveText(labels.apkCompareError);
    await expect(panel.getByRole("table")).toHaveCount(0);
    const calls = await page.evaluate(() =>
      JSON.parse(localStorage.getItem("apk-comparison-calls")!),
    );
    expect(calls).toEqual([
      [language, true],
      [language, true],
      [language, true],
    ]);
  });
}
