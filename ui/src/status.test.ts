import { describe, it, expect } from "vitest";
import { catalogDates, checkReason, checkSummary, statusLabel, progressLabel } from "./status";
import { translate, type Language } from "./i18n";
describe("report status localization", () => {
  it("summarizes unknown failures without changing their recorded diagnostic", () => {
    const check = { id: "mvt", status: "FAILED", reason: "unexpected engine diagnostic" };
    for (const language of ["en", "ru", "fa", "zh"] as Language[]) {
      expect(checkSummary(language, check)).toBe(translate(language, "checkFailedExplanation"));
      expect(checkReason(language, check)).toBe(check.reason);
      const known = { ...check, reason_code: "IOS_BACKUP_ENCRYPTED" };
      expect(checkSummary(language, known)).toBe(checkReason(language, known));
    }
  });
  it("shows required and available case storage in Russian", () => {
    const reason = checkReason("ru", {
      id: "androidqf-import",
      reason: "storage",
      reason_code: "IMPORT_STORAGE_SHORTFALL",
      storage_space: { required_bytes: 85 * 2 ** 30 + 1, available_bytes: 79.25 * 2 ** 30 },
    });
    expect(reason).toMatch(/85,1.*79,2/);
  });
  it("localizes essential saved-copy errors without replacing engine diagnostics", () => {
    const codes = ["MVT_IMPORT_NOT_READY", "MVT_IOC_REJECTED", "MVT_SAVED_VIEW_UNAVAILABLE", "MVT_RUN_FAILED",
      "IOS_BACKUP_ENCRYPTED", "IMPORT_CAPTURE_INCOMPLETE", "IMPORT_ARCHIVE_ONLY", "DISK_IMAGE_NO_SCANNER",
      "DISK_IMAGE_BYTES_ONLY"];
    for (const language of ["en", "ru", "fa", "zh"] as Language[]) {
      for (const reason_code of codes) {
        expect(checkReason(language, { id: "mvt", reason: "original diagnostic", reason_code }))
          .not.toBe("original diagnostic");
      }
      expect(checkReason(language, { id: "mvt", reason: "original diagnostic", reason_code: "UNRECOGNIZED" }))
        .toBe("original diagnostic");
    }
  });
  it("shows whole, partial, and skipped scanner coverage", () => {
    const reason = checkReason("en", {
      id: "apk-large-clamav",
      reason: "scanner",
      scanner_coverage: { eligible: 24, completed: 20, limited: 3, unprocessed: 1 },
    });
    expect(reason).toBe("Completed 20 of 24 files. Partially scanned 3. Unprocessed 1.");
  });
  it("shows verified absent AndroidQF folders separately from unavailable folders", () => {
    const reason = checkReason("en", {
      id: "androidqf-live-files",
      reason: "original diagnostic",
      androidqf_path_coverage: { paths: 5602, listed: 2, empty: 1, absent: 4, partial: 0, unavailable: 0 },
    });
    expect(reason).toContain("Found 5,602 file paths");
    expect(reason).toContain("Absent: 4. Partly read: 0. Unavailable: 0.");
  });
  it("shows APK package progress and falls back when counts are absent", () => {
    expect(progressLabel("en", "ACQUISITION_APK", 2, 7)).toBe("Checking app package 2 of 7…");
    expect(progressLabel("en", "ACQUISITION_APK")).toBe("Extended collection");
    expect(progressLabel("en", "ANALYSIS_NATIVE_SCHEDULED", 0, 7)).toBe("Analyzing files. Processed 0 of 7…");
    const saved = progressLabel("ru", "SAVING_ANDROIDQF", 2 ** 30, 5 * 2 ** 30);
    expect(saved).toContain(translate("ru", "androidqfSavingFiles"));
    expect(saved).toMatch(/1\D+5/);
  });
  it("translates supported report states and preserves new source codes", () => {
    for (const language of ["en", "zh", "ru", "fa"] as Language[]) {
      for (const code of [
        "STARTING", "HOST_ASSESSMENT", "ASSESSING_HOST", "ACQUIRING",
        "properties", "packages", "permissions", "accessibility",
        "COLLECTING_ANDROIDQF_DIAGNOSTICS", "COLLECTING_ANDROIDQF_SYSTEM_PATHS", "COLLECTING_ANDROIDQF_PACKAGES",
        "COLLECTING_ANDROIDQF_METADATA", "IMPORTING_ANDROIDQF",
        "ACQUISITION_APK_LARGE", "ANALYSIS_APK_SIGNATURES",
        "administrators", "vpn", "network", "security", "ANALYSIS", "ANALYSIS_MVT",
        "RECOVERING_COMPLETE_CASE", "RECOVERING_PENDING_CASE",
        "IMPORTING_IOS_BACKUP",
        "IMPORTING_INTRUSION_LOGS",
        "PRESERVING_BACKUP",
        "RESTORING_BACKUP",
        "RUNTIME_REVIEW_REQUIRED",
      ])
        expect(progressLabel(language, code)).not.toBe(code);
    }
    for (const language of ["zh", "ru", "fa"] as Language[]) {
      for (const code of [
        "COMPLETED",
        "PARTIAL",
        "INCOMPLETE",
        "NOT_AVAILABLE",
        "BLOCKED",
        "FAILED",
        "CANCELLED",
        "INCONCLUSIVE",
        "REVIEW_REQUIRED",
      ]) {
        expect(statusLabel(language, code)).not.toBe(code);
      }
    }
    expect(statusLabel("fa", "UNRECOGNIZED_TOOL_RESULT")).toBe(
      "UNRECOGNIZED_TOOL_RESULT",
    );
    expect(statusLabel("fa", "constructor")).toBe("constructor");
  });
});

describe("catalog comparison dates", () => {
  it("keeps the original age range and rejects malformed comparison times", () => {
    const data = { indicator_date: "2022-10-16", latest_indicator_date: "2026-12-01",
      catalog_review_date: "2026-12-03", catalog_collections: 3 };
    expect(catalogDates(data).comparison).toBeUndefined();
    expect(catalogDates({ ...data, catalog_matched_at: "2026-12-04T15:16:17Z" }).comparison).toBe("2026-12-04 15:16");
    for (const stamp of ["2026-12-02T23:59:59Z", "2027-02-29T01:03:00Z", "2026-12-04Z", "other"]) {
      expect(catalogDates({ ...data, catalog_matched_at: stamp })).toEqual({ range: true, comparison: undefined });
    }
    expect(catalogDates({ ...data, indicator_date: "2026-12-12", catalog_matched_at: "2026-12-04T15:16:17Z" }).range).toBe(false);
  });
});
