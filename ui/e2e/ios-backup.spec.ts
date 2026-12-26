import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import ru from "../src/locales/ru.json" with { type: "json" };
import en from "../src/locales/en.json" with { type: "json" };
import fa from "../src/locales/fa.json" with { type: "json" };
import zh from "../src/locales/zh.json" with { type: "json" };

test("raw phone image explains and uses the separate header check", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("language", "ru");
    (window as any).imageCalls = [];
    (window as any).go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE" }),
      PreserveBackup: async (...args: any[]) => {
        (window as any).imageCalls.push(args);
        return "synthetic-image";
      },
      ImportIOSFilesystem: async () => { throw Error("Wrong source format"); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: ru.evidence }).click();
  const image = page.getByRole("region", { name: ru.diskImageTitle });
  const choose = image.getByRole("button", { name: ru.diskImageSelect });
  await expect(choose).toHaveAccessibleDescription(ru.diskImageHelp);
  await expect(choose).toBeDisabled();
  await page.getByLabel(ru.analysisConsent).check();
  await choose.click();
  await expect(page.getByText(ru.diskImagePreserved, { exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).imageCalls)).toEqual([["ru", "DISK_IMAGE", true]]);
});

test("encrypted iOS import sends the password only with the authorized backup request", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("language", "en");
    (window as any).calls = [];
    window.go = { main: { Desktop: {
      Status: async () => ({ running: false, progress: "IDLE" }),
      ImportIOSBackup: async () => { throw new Error("Wrong import path"); },
      ImportIOSBackupWithPassword: async (...args: unknown[]) => {
        (window as any).calls.push(args);
        return "";
      },
    } as any } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: en.evidence }).click();
  const backup = page.getByRole("region", { name: en.iosBackupTitle });
  const password = backup.getByLabel(en.iosPasswordOptional);
  const open = backup.getByRole("button", { name: en.iosAnalyzeFolder });
  await expect(open).toBeDisabled();
  await page.getByLabel(en.analysisConsent).check();
  await expect(password).toHaveAttribute("type", "password");
  await password.fill("synthetic fixture password");
  await open.click();
  await expect(password).toHaveValue("");
  expect(await page.evaluate(() => (window as any).calls)).toEqual([["en", true, false, "synthetic fixture password"]]);
});

test("saved iOS filesystem ZIP uses its own authorized workflow", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("language", "ru");
    (window as any).filesystemCalls = [];
    (window as any).go = { main: { Desktop: {
      Status: async () => ({
        running: false, progress: "IDLE",
        report: (window as any).filesystemCalls.length === 0 ? undefined : {
          case_id: "synthetic-filesystem", device: {}, host: {}, findings: [], conclusion: "INCONCLUSIVE", limitations: [],
          acquisition: {
            method: "SAVED_CAPTURE_IMPORT",
            saved: { format: "IOS_FILESYSTEM", complete: false, inventory: "ios-filesystem.import.json",
              preserved_files: 4, preserved_bytes: 26000, archive_entries: 445,
              archive_bytes: 8800000000, original_sha256: "a".repeat(64),
              archive_scope: { ready: true, files: [
                { path: "/private/var/mobile/Library/Safari/History.db", preserved: true },
                { path: "private/var/mobile/Library/SMS/sms.db", preserved: false, skip_reason: "MEMBER_EXCEEDS_LIMIT" },
                { path: "private/var/mobile/Library/TCC/TCC.db", preserved: false, skip_reason: "ANALYSIS_BUDGET" },
              ] },
            },
          },
          checks: [{ id: "mvt", status: "PARTIAL", reason: "Reviewed files analyzed", tool: "mvt" }],
        },
      }),
      ImportIOSBackup: async () => { throw Error("Wrong source format"); },
      ImportIOSFilesystem: async (...args: any[]) => {
        (window as any).filesystemCalls.push(args);
        return "synthetic-filesystem";
      },
      Devices: async () => { throw Error("Saved filesystem must not access a device"); },
    } } };
  });
  await page.goto("/");
  await page.getByRole("button", { name: ru.evidence }).click();
  const backup = page.getByRole("region", { name: ru.iosBackupTitle });
  await backup.getByText(ru.iosFilesystemImport, { exact: true }).click();
  const read = backup.getByRole("button", { name: ru.iosFilesystemZIP, exact: true });
  await expect(read).toBeDisabled();
  await page.getByLabel(ru.analysisConsent).check();
  await read.click();
  await expect(page.getByText(ru.iosFilesystemImported, { exact: true })).toBeVisible();
  await expect(page.getByText(ru.reportIOSProjectedZIP.replace("{selected}", "4").replace("{total}", "445"))).toBeVisible();
  await expect(page.getByText(ru.reportIOSZipRecovery)).toBeVisible();
  await expect(page.getByText(ru.reportOriginalZipRetained)).toHaveCount(0);
  await page.getByText(ru.reportIOSArchiveDetails, { exact: true }).click();
  const safari = page.getByText("/private/var/mobile/Library/Safari/History.db", { exact: true });
  await expect(safari.locator("..")).toHaveAttribute("dir", "ltr");
  let languageLabel = ru.language;
  for (const [lang, locale] of [["ru", ru], ["en", en], ["zh", zh], ["fa", fa]] as const) {
    await page.getByRole("combobox", { name: languageLabel, exact: true }).selectOption(lang);
    languageLabel = locale.language;
    await expect(page.getByText(locale.reportIOSArchiveReady, { exact: true })).toBeVisible();
    await expect(page.getByText(locale.reportIOSArchiveMemberLimit, { exact: true })).toBeVisible();
    await expect(page.getByText(locale.reportIOSArchiveTotalLimit, { exact: true })).toBeVisible();
  }
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  expect(await page.evaluate(() => (window as any).filesystemCalls)).toEqual([["ru", true, true]]);
});

for (const selection of ["file", "folder", "cancel"]) {
  test(`iOS original-only preservation ${selection}`, async ({ page }) => {
    await page.addInitScript((selection) => {
      localStorage.setItem("language", "ru");
      let completed = false;
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: completed ? "FINISHED" : "IDLE",
              case_id: completed ? "ios-original" : "",
              report: completed ? {
                case_id: "ios-original",
                device: {},
                host: {},
                checks: [{ id: "backup-content-analysis", status: "NOT_RUN", reason: "Opaque bytes", tool: "guard-backup" }],
                findings: [],
                conclusion: "INCONCLUSIVE",
                limitations: [],
              } : undefined,
            }),
            PreserveBackup: async (language: string, kind: string, consent: boolean) => {
              const expected = selection === "folder" ? "IOS_BACKUP_FOLDER" : "IOS_BACKUP";
              if (language !== "ru" || kind !== expected || !consent)
                throw Error("Incorrect preservation request");
              completed = selection !== "cancel";
              return completed ? "ios-original" : "";
            },
            ImportIOSBackup: async () => { throw Error("Unexpected analysis"); },
          },
        },
      };
    }, selection);
    await page.goto("/");
    await page.getByRole("button", { name: ru.evidence }).click();
    const backup = page.getByRole("region", { name: ru.iosBackupTitle });
    const preserve = backup.getByRole("button", {
      name: selection === "folder" ? ru.iosPreserveFolder : ru.iosPreserveAction,
    });
    await expect(preserve).toBeDisabled();
    await expect(backup.getByRole("button", { name: ru.iosAnalyzeFolder })).toBeDisabled();
    await expect(backup.getByRole("button", { name: ru.importIOSArchive })).toBeDisabled();
    await page.getByLabel(ru.analysisConsent).check();
    await preserve.click();
    if (selection === "cancel") {
      await expect(preserve).toBeEnabled();
      await expect(page.getByRole("alert")).toHaveCount(0);
    } else {
      const notice = selection === "folder"
        ? ru.iosFolderPreserved
        : ru.iosPreserved;
      await expect(page.getByText(notice)).toBeVisible();
      await expect(page.getByText("backup-content-analysis")).toBeVisible();
    }
  });
}

for (const outcome of [
  "directory",
  "zip",
  "encrypted",
  "cancel",
  "failure",
  "mvt-decrypted",
]) {
  test(`saved iOS backup ${outcome} retains original-owner authorization and incomplete scope`, async ({
    page,
  }) => {
    await page.addInitScript((outcome) => {
      let completed = false;
      (window as any).iosCalls = [];
      (window as any).go = {
        main: {
          Desktop: {
            Status: async () => ({
              running: false,
              progress: completed ? "FINISHED" : "IDLE",
              case_path: completed ? "synthetic-ios" : "",
              report: completed
                ? {
                    case_id: "synthetic-ios",
                    device: { source: "saved backup" },
                    host: { trust: "UNKNOWN" },
                    acquisition: outcome === "failure" ? {
                      method: "SAVED_CAPTURE_IMPORT",
                      saved: {
                        format: "IOS_BACKUP",
                        owner_consent: true,
                        archive_bytes: 64,
                        original_sha256: "a".repeat(64),
                        complete: false,
                        inventory: "ios.import.json",
                        preserved_files: 0,
                        preserved_bytes: 0,
                      },
                    } : undefined,
                    checks: [
                      {
                        id: "ios-backup-import",
                        status: outcome === "failure" ? "FAILED" : "COMPLETED",
                        reason: "Original bytes retained",
                        tool: "guard-import",
                      },
                      {
                        id: "mvt",
                        status: outcome === "encrypted" ? "NOT_RUN" : "PARTIAL",
                        reason:
                          outcome === "encrypted"
                            ? "Encrypted backup retained without decryption"
                            : "One manifest file missing; no whole-device claim",
                        tool: "mvt",
                      },
                    ],
                    findings: [],
                    conclusion: "INCONCLUSIVE",
                    high_risk: false,
                    limitations: [
                      "No current-device or full-filesystem assurance",
                    ],
                  }
                : null,
            }),
            ImportIOSBackup: async (...args: any[]) => {
              if (outcome === "mvt-decrypted")
                throw Error("Wrong saved backup mode");
              (window as any).iosCalls.push(args);
              if (!args[1]) throw Error("Original-owner authorization missing");
              await new Promise((resolve) => setTimeout(resolve, 200));
              if (outcome === "cancel") return "";
              completed = true;
              if (outcome === "failure")
                throw Error("Invalid backup metadata; original bytes retained");
              return "synthetic-ios";
            },
            ImportIOSDecryptedBackup: async (...args: any[]) => {
              if (outcome !== "mvt-decrypted" || !args[1])
                throw Error("Wrong backup mode or missing authorization");
              (window as any).iosCalls.push(args);
              await new Promise((resolve) => setTimeout(resolve, 200));
              completed = true;
              return "synthetic-ios";
            },
            ImportAndroidQF: async () => {
              throw Error("Wrong input format selected");
            },
            Devices: async () => {
              throw Error("Saved backup must not access any phone");
            },
            Export: async () => "complete-synthetic-ios.zip",
          },
        },
      };
    }, outcome);
    await page.goto("/");
    await page
      .getByRole("button", { name: "Evidence vault", exact: false })
      .click();
    const archive =
      outcome === "zip" ||
      outcome === "encrypted" ||
      outcome === "mvt-decrypted";
    const button = page.getByRole("button", {
      name: archive
        ? "Check a backup ZIP"
        : "Check a backup folder",
      exact: true,
    });
    await expect(button).toBeDisabled();
    if (outcome === "mvt-decrypted") {
      await page
        .getByRole("checkbox", {
          name: "This is a plaintext copy exported by MVT",
        })
        .check();
      await expect(
        page.getByText(/containing its info.json hash receipt/),
      ).toBeVisible();
      await expect(button).toBeDisabled();
    }
    await expect(
      page.getByText(/locked backup must be decrypted before MVT/),
    ).toBeVisible();
    await expect(
      page.getByText(/To verify an Apple threat notification/),
    ).toBeVisible();
    await page
      .getByLabel("I have authorization from the original device owner")
      .check();
    await button.click();
    await expect(button).toBeDisabled();
    await expect(button).toBeEnabled();
    expect(await page.evaluate(() => (window as any).iosCalls)).toEqual([
      ["en", true, archive],
    ]);
    if (outcome === "directory")
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    const exportButton = page.getByRole("button", {
      name: "Export complete encrypted case",
    });
    if (outcome === "cancel") await expect(exportButton).toBeDisabled();
    else {
      await expect(exportButton).toBeEnabled();
      if (outcome === "failure")
        await expect(
          page.getByText(
            "Error: Invalid backup metadata; original bytes retained",
          ),
        ).toBeVisible();
      await page.getByRole("button", { name: "Coverage & engines" }).click();
      await expect(
        page.getByRole("cell", {
          name: outcome === "encrypted" ? en.notRun : en.reportStatusPartial,
          exact: true,
        }),
      ).toBeVisible();
      await page
        .getByRole("button", { name: "Full report", exact: false })
        .click();
      await expect(
        page.getByRole("heading", { name: "INCONCLUSIVE", exact: true }),
      ).toBeVisible();
      if (outcome === "failure") {
        await expect(page.getByText("The full original ZIP was saved. Importing its contents did not complete.")).toBeVisible();
        await expect(page.getByText(/To recover the ZIP/)).toBeVisible();
      }
    }
  });
}
