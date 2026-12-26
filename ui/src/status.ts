import { translate, type Language, type TranslationKey } from "./i18n";
const keys: Record<string, TranslationKey> = {
  COMPLETED: "reportStatusCompleted",
  PARTIAL: "reportStatusPartial",
  INCOMPLETE: "reportStatusIncomplete",
  NOT_AVAILABLE: "reportStatusUnavailable",
  NOT_SUPPORTED: "reportStatusUnavailable",
  NOT_RUN: "notRun",
  BLOCKED: "reportStatusBlocked",
  FAILED: "reportStatusFailed",
  CANCELLED: "reportStatusCancelled",
  INCONCLUSIVE: "inconclusive",
  REVIEW_REQUIRED: "reportReviewRequired",
  NO_KNOWN_INDICATORS_WITHIN_SCOPE: "reportNoKnownIndicators",
  UNKNOWN: "unknown",
  CONFIRMED_INDICATOR_MATCH: "findingConfirmedIndicator",
  UNCORROBORATED_ANOMALY: "findingUncorroborated",
  EXACT: "findingExact",
  RULE_BASED: "findingRuleBased",
  CONTEXTUAL: "findingContextual",
  UNVERIFIED: "findingUnverified",
  ADB_READ_ONLY: "readyAdb",
  ADB_READ_ONLY_V2: "extendedCollection",
  ADB_READ_ONLY_V3: "extendedCollection",
  SAVED_DISK_IMAGE_ANALYSIS: "analyzeDiskImage",
  SAVED_CAPTURE_IMPORT: "reportSavedCaptureMethod",
  ANDROIDQF_LIVE_PROPERTIES: "androidqfPropertiesAction",
  ANDROIDQF_LIVE_METADATA: "androidqfMetadataAction",
  SAVED_FILE_PRESERVATION: "reportSavedFileMethod",
  SAVED_FOLDER_PRESERVATION: "reportSavedFolderMethod",
  RECOVERED_ENCRYPTED_CASE: "encryptedRecoveryAction",
};
/** Translate known control codes while retaining original source strings. */
export function statusLabel(language: Language, code: string): string {
  return Object.hasOwn(keys, code) ? translate(language, keys[code]) : code;
}
const checkLabels: Record<string, TranslationKey> = {
  "mvt-ioc-freshness": "mvtIOCFreshness",
  "mvt-dns-domain-review": "mvtDNSReview",
  "mvt-intrusion-source-references": "mvtIntrusionSourceReferences",
  "mvt-intrusion-event-coverage": "mvtIntrusionEventCoverage",
  "androidqf-log-timestamps": "androidqfLogTimestamps",
  "androidqf-live-properties": "androidqfPropertiesAction",
  "androidqf-device-properties": "deviceInfo",
  "androidqf-live-coverage": "androidqfMetadataAction",
  "androidqf-live-getprop": "androidqfPropertiesAction",
  "androidqf-live-settings": "androidqfSettingsLabel",
  "androidqf-live-processes": "androidqfProcessesLabel",
  "androidqf-live-selinux": "androidqfSELinuxLabel",
  "androidqf-selinux-mode": "androidqfSELinuxLabel",
  "androidqf-live-services": "androidqfServicesLabel",
  "androidqf-live-mounts": "androidqfMountsLabel",
  "androidqf-live-root_binaries": "androidqfRootLabel",
  "androidqf-live-logcat": "androidqfLogcatLabel",
  "androidqf-live-packages": "androidqfPackagesLabel",
  "apk-package-fallback": "alternateAPKInventory",
  "apk-large-analysis": "largeAPKAnalysisLabel",
  "apk-dex-coverage": "apkDEXCoverageLabel",
  "apk-large-yara": "largeAPKYaraLabel",
  "apk-large-yara-x": "largeAPKYaraXLabel",
  "apk-large-clamav": "largeAPKClamAVLabel",
  "androidqf-live-dumpsys": "androidqfDumpsysLabel",
  "androidqf-live-environment": "androidqfEnvironmentLabel",
  "androidqf-live-files": "androidqfSystemFilesLabel",
  "androidqf-environment-file": "androidqfEnvironmentSource",
  "androidqf-dumpsys-file": "androidqfDumpsysSource",
  "androidqf-logcat-current": "androidqfLogcatCurrent",
  "androidqf-logcat-previous": "androidqfLogcatPrevious",
  "intrusion-network-timeline": "timelineTitle",
  "ios-mvt-domain-review": "iosMVTDomainReview",
  "ios-filesystem-import": "iosFilesystemImport",
  "ios-backup-decryption": "iosUnlockCheck",
  "disk-image-inventory": "diskImageCheck",
  "disk-image-files": "diskImageFilesCheck",
  "ios-mvt-manifest-coverage": "iosMVTManifestCoverage",
  "ios-mvt-browser-coverage": "iosMVTBrowserCoverage",
  "ios-safari-original-coverage": "iosSafariOriginalCoverage",
  "apk-manifest-attribution": "apkManifestAttribution",
};
const mvtFreshnessReasons: Record<string, TranslationKey> = {
  CURRENT: "mvtIOCCurrent",
  AGING: "mvtIOCAging",
  STALE: "mvtIOCStale",
};
const apkReadReasons: Record<string, TranslationKey> = {
  APK_CAPTURED: "apkReadCaptured",
  APK_PATH_REJECTED: "apkReadPathRejected",
  APK_CANCELLED: "apkReadCancelled",
  APK_STORAGE_UNVERIFIED: "apkReadStorageUnverified",
  APK_STORAGE_LOW: "apkReadStorageLow",
  APK_READ_FAILED: "apkReadFailed",
  APK_FORMAT_UNEXPECTED: "apkReadFormatUnexpected",
  APK_FILE_TOO_LARGE: "apkReadFileTooLarge",
  APK_READ_TRUNCATED: "apkReadTruncated",
};
export function checkLabel(language: Language, id: string): string {
  if (id.endsWith("-mobile-hashes")) return translate(language, "maintenanceRulesEset");
  if (id.endsWith("-zimperium-hashes")) return translate(language, "maintenanceZimperium");
  if (id.endsWith("-talos-hashes")) return translate(language, "maintenanceTalos");
  if (id === "native-retry-source") return translate(language, "supplementSource");
  if (/^retry-(clamav|yara|yara-x)$/.test(id)) {
    return translate(language, "supplementEngine") + " · " + (id === "retry-clamav" ? "ClamAV" : id.slice(6).toUpperCase());
  }
  if (id === "android-ioc-references") return translate(language, "scopeReferences");
  if (id === "spyware-ioc-jar23" || id.endsWith("-apk-dex-ioc-jar23")) return translate(language, "scopeHistorical");
  if (id === "ios-profile-traces") return translate(language,"iosProfileTraces");
  const disk = /^disk-image-(bytes|files|files-large)-(yara|yara-x|clamav)$/.exec(id);
  if (disk) {
    const scope: Record<string, TranslationKey> = {
      bytes: "diskImageRawScannerFiles",
      files: "diskImageScannerFiles",
      "files-large": "diskImageLargeScannerFiles",
    };
    const engine: Record<string, string> = { yara: "YARA", "yara-x": "YARA-X", clamav: "ClamAV" };
    return `${engine[disk[2]]} · ${translate(language, scope[disk[1]])}`;
  }
  const large = /^import-large-(yara|yara-x|clamav)$/.exec(id);
  if (large) {
    const name = large[1] === "clamav" ? "ClamAV" : large[1].toUpperCase();
    return `${name} · ${translate(language, "largeSavedFiles")}`;
  }
  if (/^apk-large-\d{4}$/.test(id)) return translate(language, "largeAPKPreservationLabel");
  return Object.hasOwn(checkLabels, id) ? translate(language, checkLabels[id]) : id;
}
export type RecordComparison = {
  original_candidates: number;
  engine_rows: number;
  verified_rows: number;
  unverifiable_source_lines: number;
};
export type StorageSpace = { required_bytes: number; available_bytes: number };
export type CatalogDates = {
  indicator_date?: string;
  latest_indicator_date?: string;
  catalog_review_date?: string;
  catalog_collections?: number;
  catalog_matched_at?: string;
};

export function catalogDates(c: CatalogDates) {
  const validDate = (date: string | undefined) => !!date &&
    /^\d{4}-\d{2}-\d{2}$/.test(date) && Number.isFinite(Date.parse(date)) &&
    new Date(date).toISOString().slice(0, 10) === date;
  const range = Number.isInteger(c.catalog_collections) &&
    c.catalog_collections! > 0 && c.catalog_collections! <= 32 &&
    [c.indicator_date, c.latest_indicator_date, c.catalog_review_date].every(validDate) &&
    c.indicator_date! <= c.latest_indicator_date! && c.latest_indicator_date! <= c.catalog_review_date!;
  const stamp = c.catalog_matched_at;
  const comparison = range && stamp && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(stamp) &&
    stamp >= c.catalog_review_date! && Number.isFinite(Date.parse(stamp)) &&
    new Date(stamp).toISOString() === stamp.replace("Z", ".000Z")
    ? stamp.slice(0, 16).replace("T", " ") : undefined;
  return { range, comparison };
}

export type ScannerCoverage = {
  eligible: number; completed: number; limited: number; unprocessed: number;
  member_inputs?: number; member_completed?: number;
  archives_checked?: number; archives_consistent?: number; verified_members?: number;
};
export type DiskImageFileCoverage = { files: number; readable_regions: number; regions: number };
export type AndroidQFPathCoverage = { paths: number; listed: number; empty: number; absent: number; partial: number; unavailable: number };
export type AndroidQFPackageCoverage = { owner_only?: boolean; missing_paths: number; missing_classification: number; outside_installed: number; fallback: boolean };
type CheckExplanation = {
  id: string; reason: string; reason_code?: string; record_comparison?: RecordComparison;
  storage_space?: StorageSpace; scanner_coverage?: ScannerCoverage;
  disk_image_file_coverage?: DiskImageFileCoverage;
  androidqf_path_coverage?: AndroidQFPathCoverage; androidqf_package_coverage?: AndroidQFPackageCoverage;
};
const savedReasonKeys: Record<string, TranslationKey> = {
  ANDROIDQF_DUMP_DIAGNOSTICS: "androidqfDumpWarning",
  MVT_IMPORT_NOT_READY: "savedMVTNotReady",
  MVT_IOC_REJECTED: "savedMVTIOCRejected",
  MVT_SAVED_VIEW_UNAVAILABLE: "savedMVTViewUnavailable",
  MVT_RUN_FAILED: "savedMVTRunFailed",
  IOS_BACKUP_ENCRYPTED: "savedIOSBackupEncrypted",
  IOS_UNLOCK_FAILED: "iosUnlockFailed",
  IOS_UNLOCKED: "iosUnlocked",
  IOS_UNLOCK_PARTIAL: "iosUnlockPartial",
  IMPORT_CAPTURE_INCOMPLETE: "savedImportIncomplete",
  IMPORT_ARCHIVE_ONLY: "savedOriginalZIPOnly",
  DISK_IMAGE_NO_SCANNER: "savedDiskImageNoScanner",
  DISK_IMAGE_BYTES_ONLY: "savedDiskImageBytesOnly",
  DISK_FILES_READER_UNAVAILABLE: "diskImageReaderUnavailable",
  DISK_FILES_UNREADABLE: "diskImageFilesUnreadable",
  DISK_FILES_INTERRUPTED: "diskImageFilesInterrupted",
  DISK_FILES_READY: "diskImageFilesReady",
  DISK_MVT_AMBIGUOUS: "diskImageMVTAmbiguous",
};
export function checkReason(
  language: Language,
  check: CheckExplanation,
): string {
  const fileCoverage = check.androidqf_path_coverage;
  if (check.id === "androidqf-live-files" && fileCoverage) {
    const counts = new Intl.NumberFormat(language);
    return translate(language, "androidqfPathCoverage").replace(/\{(\w+)\}/g,
      (_, name: keyof AndroidQFPathCoverage) => counts.format(fileCoverage[name]));
  }
  if (check.id === "androidqf-live-packages" && check.androidqf_package_coverage) {
    const coverage = check.androidqf_package_coverage;
    const counts = new Intl.NumberFormat(language);
    const text = translate(language, "androidqfPackageCoverage")
      .replace("{paths}", counts.format(coverage.missing_paths))
      .replace("{classification}", counts.format(coverage.missing_classification))
      .replace("{outside}", counts.format(coverage.outside_installed));
    if (coverage.owner_only) return text + " " + translate(language, "androidqfOwnerOnly");
    return coverage.fallback ? `${text} ${translate(language, "androidqfPackageFallback")}` : text;
  }
  if (check.reason_code === "IMPORT_STORAGE_SHORTFALL" && check.storage_space) {
    const numbers = new Intl.NumberFormat(language, { maximumFractionDigits: 1 });
    const gib = 2 ** 30;
    return translate(language, "captureStorageShortfall")
      .replace("{required}", numbers.format(Math.ceil(check.storage_space.required_bytes / gib * 10) / 10))
      .replace("{free}", numbers.format(Math.floor(check.storage_space.available_bytes / gib * 10) / 10));
  }
  if (check.id === "disk-image-files" && check.disk_image_file_coverage) {
    const data = check.disk_image_file_coverage;
    const number = new Intl.NumberFormat(language);
    return translate(language, "diskImageFilesCount")
      .replace("{files}", number.format(data.files))
      .replace("{readable}", number.format(data.readable_regions))
      .replace("{total}", number.format(data.regions));
  }
  if (check.reason_code && Object.hasOwn(savedReasonKeys, check.reason_code))
    return translate(language, savedReasonKeys[check.reason_code]);
  if (check.scanner_coverage) {
    const counts = check.scanner_coverage;
    const format = new Intl.NumberFormat(language);
    return translate(language, "scannerFileCoverage")
      .replace("{completed}", format.format(counts.completed))
      .replace("{total}", format.format(counts.eligible))
      .replace("{limited}", format.format(counts.limited))
      .replace("{unprocessed}", format.format(counts.unprocessed));
  }
  if (check.reason_code === "APK_LARGE_PRESERVED") return translate(language, "largeAPKPreserved");
  if (check.reason_code === "APK_LARGE_ANALYSIS_SCOPE") return translate(language, "largeAPKAnalysisScope");
  if (check.id === "androidqf-live-files" && check.reason_code === "ANDROIDQF_SYSTEM_PATHS_ONLY")
    return translate(language, "androidqfSystemFilesScope");
  if (check.id === "androidqf-live-files" && check.reason_code === "ANDROIDQF_SYSTEM_AND_DEBUG_PATHS")
    return translate(language, "androidqfDebugFileScope");
  if (check.id === "androidqf-selinux-mode") {
    if (check.reason_code === "SELINUX_ENFORCING") return translate(language, "androidqfSELinuxEnforcing");
    if (check.reason_code === "SELINUX_PERMISSIVE") return translate(language, "androidqfSELinuxPermissive");
    if (check.reason_code === "SELINUX_DISABLED") return translate(language, "androidqfSELinuxDisabled");
  }
  if (/^apk-\d{4}$/.test(check.id) && check.reason_code && Object.hasOwn(apkReadReasons, check.reason_code))
    return translate(language, apkReadReasons[check.reason_code]);
  if (check.id === "mvt" && check.reason_code === "EXPIRED")
    return translate(language, "readyDatabaseExpired");
  if (check.id === "intrusion-network-timeline" && check.reason_code === "ORIGINAL_LINE_MISMATCH")
    return translate(language, "timelineOriginalLineMismatch");
  if (check.id === "mvt-intrusion-event-coverage" && check.reason_code === "SOURCE_LIMIT")
    return translate(language, "mvtIntrusionComparisonLimit");
  if (check.id === "ios-safari-original-coverage") {
    if (check.reason_code === "SOURCE_LIMIT") return translate(language, "iosSafariComparisonLimit");
    if (check.reason_code === "NO_SOURCES") return translate(language, "iosSafariComparisonUnavailable");
  }
  const comparisonLabels: Record<string, TranslationKey> = {
    "mvt-intrusion-event-coverage": "mvtIntrusionComparisonCounts",
    "androidqf-log-timestamps": "androidqfLogTimeComparison",
    "ios-mvt-browser-coverage": "iosMVTBrowserComparisonCounts",
    "ios-safari-original-coverage": "iosSafariComparisonCounts",
  };
  if (check.record_comparison && Object.hasOwn(comparisonLabels, check.id)) {
    const counts = check.record_comparison;
    const count = new Intl.NumberFormat(language);
    return translate(language, comparisonLabels[check.id])
      .replace("{verified}", count.format(counts.verified_rows))
      .replace("{originals}", count.format(counts.original_candidates))
      .replace("{rows}", count.format(counts.engine_rows))
      .replace("{unverifiedLines}", count.format(counts.unverifiable_source_lines));
  }
  return check.id === "mvt-ioc-freshness" && check.reason_code &&
    Object.hasOwn(mvtFreshnessReasons, check.reason_code)
    ? translate(language, mvtFreshnessReasons[check.reason_code])
    : check.reason;
}

const fallbackCheckReasons: Record<string, TranslationKey> = {
  PARTIAL: "checkPartialExplanation",
  INCOMPLETE: "checkPartialExplanation",
  NOT_AVAILABLE: "checkUnavailableExplanation",
  NOT_SUPPORTED: "checkUnavailableExplanation",
  NOT_RUN: "checkNotRunExplanation",
  BLOCKED: "checkBlockedExplanation",
  FAILED: "checkFailedExplanation",
  CANCELLED: "checkCancelledExplanation",
  INCONCLUSIVE: "checkInconclusiveExplanation",
};

export function checkSummary(language: Language, check: CheckExplanation & { status: string }): string {
  if (check.id === "ios-profile-traces") return translate(language,"iosProfileLimits");
  const reason = checkReason(language, check);
  if (reason !== check.reason || !Object.hasOwn(fallbackCheckReasons, check.status)) return reason;
  return translate(language, fallbackCheckReasons[check.status]);
}

export function progressLabel(language: Language, code: string, number?: number, total?: number): string {
  const savedLabels: Record<string, TranslationKey> = {
    SAVING_ANDROIDQF_ZIP: "androidqfSavingArchive",
    SAVING_ANDROIDQF: "androidqfSavingFiles",
    VERIFYING_ANDROIDQF: "androidqfVerifying",
    ANALYSIS_ANDROIDQF_MVT: "androidqfRunningMVT",
    ANALYSIS_ANDROIDQF_FILES: "androidqfAnalyzingFiles",
  };
  if (Object.hasOwn(savedLabels, code)) {
    const label = translate(language, savedLabels[code]);
    if (number === undefined || !total) return label;
    const useGiB = total >= 2 ** 30;
    const unit = useGiB ? 2 ** 30 : 2 ** 20;
    const format = new Intl.NumberFormat(language, { maximumFractionDigits: 1 });
    const counts = translate(language, useGiB ? "androidqfProgressGiB" : "androidqfProgressMiB")
      .replace("{done}", format.format(number / unit))
      .replace("{total}", format.format(total / unit));
    return `${label} ${counts}`;
  }
  if (code === "ACQUISITION_APK_LARGE") return translate(language, "largeAPKProgress");
  if (code === "PRESERVING_INTERRUPTED_CASE") return translate(language, "encryptedRecoveryPreparing");
  if (code === "COLLECTING_ANDROIDQF_METADATA") return translate(language, "androidqfMetadataProgress");
  if (code === "COLLECTING_ANDROIDQF_PROPERTIES") return translate(language, "androidqfPropertiesAction");
  if (code === "COLLECTING_ANDROIDQF_DIAGNOSTICS") return translate(language, "androidqfDiagnosticsProgress");
  if (code === "COLLECTING_ANDROIDQF_SYSTEM_PATHS") return translate(language, "androidqfSystemFilesProgress");
  if (code === "COLLECTING_ANDROIDQF_PACKAGES") return translate(language, "androidqfPackagesProgress");
  if (code === "IMPORTING_ANDROIDQF") return translate(language, "androidqfAnalysisProgress");
  if (code === "STARTING") return translate(language, "progressStarting");
  if (code === "HOST_ASSESSMENT" || code === "ASSESSING_HOST") return translate(language, "hostChecking");
  if (["ACQUIRING", "properties", "packages", "permissions", "accessibility",
    "administrators", "vpn", "network", "security"].includes(code)) {
    return translate(language, "progressReadingPhone");
  }
  if (code === "ANALYSIS" || code === "ANALYSIS_MVT") return translate(language, "progressAnalyzing");
  if (code === "ANALYSIS_APK_SIGNATURES") return translate(language, "apkSignaturesProgress");
  if (code === "RECOVERING_COMPLETE_CASE") return translate(language, "recoveryPreparing");
  const countLabel = code === "ACQUISITION_APK" ? "apkPackageProgress" :
    code === "ANALYSIS_NATIVE_SCHEDULED" ? "nativeFileProgress" : undefined;
  if (countLabel && number !== undefined && total !== undefined && number >= 0 && total > 0 && number <= total) {
    const format = new Intl.NumberFormat(language);
    return translate(language, countLabel).replace("{number}", format.format(number)).replace("{total}", format.format(total));
  }
  if (code === "ACQUISITION_APK") return translate(language, "extendedCollection");
  if (code === "EXTENDED_METADATA") return translate(language, "extendedCollection");
  if (code === "EXPORTING_CASE") return translate(language, "exporting");
  if (code === "OPENING_INTRUSION_TIMELINE") return translate(language, "timelineLoading");
  if (code === "OPENING_IOS_CRASH_CONTEXT") return translate(language, "crashLoading");
  if (code === "OPENING_APK_PACKAGE_COVERAGE") return translate(language, "apkCoverageLoading");
  if (code === "OPENING_SCANNER_FILES") return translate(language, "scannerFilesLoading");
  if (code === "COMPARING_APK_VERSIONS")
    return translate(language, "apkCompareWorking");
  if (code === "IMPORTING_INTRUSION_LOGS")
    return translate(language, "importIntrusionLogs");
  if (code === "IMPORTING_BUGREPORT")
    return translate(language, "importBugreport");
  if (code === "ANALYZING_DISK_IMAGE") return translate(language, "analyzeDiskImage");
  if (code === "PRESERVING_BACKUP")
    return translate(language, "backupPreserve");
  if (code === "RESTORING_BACKUP") return translate(language, "backupRestore");
  if (code === "RECOVERING_PENDING_CASE") return translate(language, "pendingRecoveryPreparing");
  if (code === "READINESS_CHECK") return translate(language, "readyChecking");
  if (code === "RUNTIME_REVIEW_REQUIRED")
    return translate(language, "runtimeReviewRequired");
  if (code === "IMPORTING_IOS_BACKUP")
    return translate(language, "importIOSBackup");
  if (code === "IMPORTING_IOS_FILESYSTEM") return translate(language, "iosFilesystemImport");
  if (code === "RESOURCE_BACKPRESSURE_NATIVE")
    return translate(language, "resourceWaiting");
  if (code === "ANALYSIS_NATIVE_SCHEDULED")
    return translate(language, "resourceRunning");
  return code;
}
