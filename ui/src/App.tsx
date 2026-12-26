import { SafetyNote } from "./SafetyNote";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApplicationUpdates, type ApplicationUpdateBackend } from "./ApplicationUpdates";
import { SourcesPanel, type SourceBackend } from "./SourcesPanel";
import { LogsPanel, type AuditBackend } from "./LogsPanel";
import { FullReport, type CaseReport } from "./FullReport";
import type { IntrusionTimelineLoader } from "./IntrusionTimelinePanel";
import type { IOSSafariTimelineLoader } from "./IOSSafariTimelinePanel";
import type { IOSCrashContextLoader } from "./IOSCrashContextPanel";
import type { APKPackageCoverageLoader } from "./APKPackageCoveragePanel";
import type { ScannerFilesLoader } from "./ScannerFilesPanel";
import { FindingCoverage } from "./FindingCoverage";
import { checkLabel, checkSummary, progressLabel, statusLabel } from "./status";
import { Standards } from "./Standards";
import { ReadinessPanel, type ReadinessBackend } from "./ReadinessPanel";
import { RecoveryPanel, type PendingRecoveryResult } from "./RecoveryPanel";
import { BackupPanel, type BackupBackend } from "./BackupPanel";
import { APKComparisonPanel, type APKComparisonBackend } from "./APKComparisonPanel";
import { HostPanel } from "./HostPanel";
import {
  translate,
  languageNames,
  type Language,
  type TranslationKey,
} from "./i18n";

type Device = { serial: string; state: string; description: string };
type Report = CaseReport;
type BackupGuide = "ios" | "ios-linux" | "ios-linux-upstream" | "ios-install" | "samsung" | "samsung-official" | "samsung-install";
type State = {
  androidqf_metadata?: boolean;
  volatile_session?: boolean;
  long_clamav?: boolean;
  clamav_followup?: { mode: "FILES" | "SUPPLEMENT" | "COPY"; limited: number };
  workspace_mode?: string;
  integrity_blocked?: boolean;
  integrity_persistence?: string;
  integrity_failure_reason?: string;
  has_report?: boolean;
  case_id?: string;
  running: boolean;
  progress: string;
  apk_package_number?: number;
  apk_package_total?: number;
  native_file_completed?: number;
  native_file_total?: number;
  native_outcomes?: Record<string, {complete: number; limited: number}>;
  native_available_mib?: number;
  native_active?: number;
  saved_bytes_done?: number;
  saved_bytes_total?: number;
  report?: Report;
  case_path?: string;
  error?: string;
};
type Backend = BackupBackend &
  APKComparisonBackend &
  SourceBackend & Partial<ApplicationUpdateBackend> &
  ReadinessBackend &
  AuditBackend & {
    Status: (knownCaseID: string) => Promise<State>;
    Devices: () => Promise<Device[]>;
    Host: () => Promise<Record<string, unknown>>;
    StartDeep?: (serial: string, consent: boolean, extendedConsent: boolean, apkConsent: boolean, risk: boolean) => Promise<void>;
    StartExtended?: (serial: string, consent: boolean, extendedConsent: boolean, risk: boolean) => Promise<void>;
    Start: (serial: string, consent: boolean, risk: boolean) => Promise<void>;
    CollectAndroidQFMetadata?: (serial: string, consent: boolean) => Promise<string>;
    Cancel: () => Promise<void>;
    ExtendedClamAV?: (language: string, caseID: string, mode: string, consent: boolean) => Promise<string>;
    SetLongClamAV?: (enabled: boolean) => Promise<void>;
    Export: (language: string) => Promise<string>;
    ExportAISummary?: (language: string, caseID: string) => Promise<string>;
    OpenOfficialBackupGuide?: (platform: BackupGuide) => Promise<void>;
    StartPhoneBackup?: (provider: "ios" | "samsung", consent: boolean) => Promise<string>;
    ApplePhonePresent?: () => Promise<boolean>;
    InstallPhoneBackup?: (provider: "ios" | "samsung") => Promise<string>;
    AnalyzeDiskImage?: (language: string, consent: boolean) => Promise<string>;
    ImportSamsungZIP?: (language: string, consent: boolean) => Promise<string>;
    ImportSamsungBackup?: (language: string, consent: boolean) => Promise<string>;
    DeletePhoneBackup?: (language: string, caseID: string) => Promise<boolean>;
    OpenSavedCase: (language: string) => Promise<string>;
    IntrusionTimeline?: IntrusionTimelineLoader;
    IOSSafariTimeline?: IOSSafariTimelineLoader;
    IOSCrashContext?: IOSCrashContextLoader;
    APKPackageCoverage?: APKPackageCoverageLoader;
    ScannerFiles?: ScannerFilesLoader;
    RecoverCase: (language: string, consent: boolean) => Promise<string>;
    RecoverPendingCase?: (language: string, consent: boolean) => Promise<PendingRecoveryResult>;
    PreserveInterruptedCase?: (language: string, consent: boolean) => Promise<string>;
    ContinueNative?: (language: string, clamOnly: boolean, previous: boolean) => Promise<string>;
    ReplayCase: (language: string) => Promise<string>;
    ImportAndroidQF: (
      language: string,
      consent: boolean,
      archive: boolean,
    ) => Promise<string>;
    ImportIOSBackup: (
      language: string,
      consent: boolean,
      archive: boolean,
    ) => Promise<string>;
    ImportIOSBackupWithPassword?: (language: string, consent: boolean, archive: boolean, password: string) => Promise<string>;
    ImportIOSFilesystem?: (language: string, consent: boolean, archive: boolean) => Promise<string>;
    ImportIOSDecryptedBackup?: (
      language: string,
      consent: boolean,
      archive: boolean,
    ) => Promise<string>;
    ImportIntrusionLogs: (
      language: string,
      consent: boolean,
      archive: boolean,
    ) => Promise<string>;
    ImportBugreport: (language: string, consent: boolean) => Promise<string>;
  };
declare global {
  interface Window {
    go?: { main: { Desktop: Backend } };
    runtime?: {
      EventsOn: (
        name: string,
        callback: (message: string) => void,
      ) => () => void;
    };
  }
}
const pages: TranslationKey[] = [
  "dashboard",
  "findings",
  "coverage",
  "fullReport",
  "evidence",
  "databases",
];
const supportingPages: TranslationKey[] = [
  "readiness",
  "logs",
  "host",
  "settings",
  "docs",
];

/** Render the local-only forensic workspace; unavailable capabilities remain explicit. */
export function App() {
  const [language, setLanguage] = useState<Language>(
    ["en", "ru", "zh", "fa"].includes(localStorage.getItem("language") || "")
      ? (localStorage.getItem("language") as Language)
      : "en",
  );
  const [theme, setTheme] = useState(
    ["white", "black", "gray"].includes(localStorage.getItem("theme") || "")
      ? localStorage.getItem("theme")!
      : "white",
  );
  const [page, setPage] = useState<TranslationKey>("dashboard");
  const mainContent = useRef<HTMLElement>(null);
  const previousPage = useRef(page);
  useEffect(() => {
    if (previousPage.current !== page) mainContent.current?.focus();
    previousPage.current = page;
  }, [page]);
  const [state, setState] = useState<State>({
    running: false,
    progress: "IDLE",
  });
  const [phoneChoices, setPhoneChoices] = useState<{ android: Device[]; apple: boolean } | null>(null);
  const [selected, setSelected] = useState("");
  const [androidqfConsentFor, setAndroidqfConsentFor] = useState("");
  const [closeBlocked, setCloseBlocked] = useState(false);
  const [consent, setConsent] = useState(false);
  const [extended, setExtended] = useState(false);
  const [apks, setAPKs] = useState(false);
  const [risk, setRisk] = useState(false);
  const [changingClamAV, setChangingClamAV] = useState(false);
  const [showPhoneHelp, setShowPhoneHelp] = useState(false);
  const [checkingPhone, setCheckingPhone] = useState(false);
  const [startingPhone, setStartingPhone] = useState(false);
  const [backupNext, setBackupNext] = useState<"ios" | "samsung" | "other" | null>(null);
  const [awaitingCopy, setAwaitingCopy] = useState(false);
  const phoneSession = useRef<{ serial: string; previousCase: string } | null>(null);
  const [confirmation, setConfirmation] = useState<Device | null>(null);
  const phoneDialog = useRef<HTMLDialogElement>(null);
  const backButton = useRef<HTMLButtonElement>(null);
  const phoneCheckButton = useRef<HTMLButtonElement>(null);
  const reviewPhoneButton = useRef<HTMLButtonElement>(null);
  const [error, setError] = useState<{
    message: TranslationKey;
    detail?: string;
  } | null>(null);
  const [deferredCase, setDeferredCase] = useState("");
  const followupPending = useRef(false);
  const [notice, setNotice] = useState("");
  const [cancelling, setCancelling] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [previousScan, setPreviousScan] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [comparingAPKs, setComparingAPKs] = useState(false);
  const evidenceBusy = changingClamAV || startingPhone || state.running || replaying || comparingAPKs;
  const [importConsent, setImportConsent] = useState(false);
  const [launchingBackup, setLaunchingBackup] = useState(false);
  const [iosDecryptedCopy, setIOSDecryptedCopy] = useState(false);
  const iosPasswordInput = useRef<HTMLInputElement>(null);
  const api = window.go?.main.Desktop;
  const knownCase = useRef("");
  const exportPending = useRef(false);
  const exportCase = useCallback(async (summaryCaseID?: string) => {
    if (exportPending.current) return;
    setError(null);
    setNotice("");
    if (!api?.Export) {
      setError({ message: "configuration" });
      return;
    }
    exportPending.current = true;
    setExporting(true);
    try {
      const path = summaryCaseID
        ? await api.ExportAISummary?.(language, summaryCaseID)
        : await api.Export(language);
      if (path) setNotice(translate(language, summaryCaseID ? "aiSummarySaved" : "exported"));
    } catch (e) {
      setError({
        message: summaryCaseID ? "actionSummaryFailed" : "actionExportFailed",
        detail: String(e),
      });
    } finally {
      exportPending.current = false;
      setExporting(false);
    }
  }, [api, language]);
  const t = (key: TranslationKey) => translate(language, key);
  const report = state.report;
  // Stay on the selected report if the owner cancels the native picker.
  useEffect(() => {
    if (state.running && followupPending.current) setPage("dashboard");
  }, [state.running]);
  const followup = state.clamav_followup;
  const followupBusy = evidenceBusy || exporting || launchingBackup || checkingPhone;
  async function startFollowup() {
    if (!api?.ExtendedClamAV || !report || !followup || state.integrity_blocked ||
        followupBusy || followupPending.current) return;
    followupPending.current = true;
    setReplaying(true);
    setError(null);
    setNotice("");
    try {
      const outcome = await api.ExtendedClamAV(language, report.case_id, followup.mode, true);
      if (!outcome) return;
      const next = await api.Status("");
      setState(next);
      if (outcome === "NOTHING_PENDING") {
        setDeferredCase(report.case_id);
        setNotice(t("nothingPending"));
      } else if (next.report && next.report.case_id !== report.case_id) {
        setBackupNext(null);
        setPage("fullReport");
        setNotice(t(followup.mode === "COPY" ? "reanalyzed" : "supplementSaved"));
      }
    } catch (e) {
      setError({ message: "actionReplayFailed", detail: String(e) });
    } finally {
      followupPending.current = false;
      setReplaying(false);
    }
  }
  const nativeScanProgress = state.progress === "ANALYSIS_NATIVE_SCHEDULED";
  const importProgress = state.running && [
    "IMPORTING_ANDROIDQF", "SAVING_ANDROIDQF_ZIP", "SAVING_ANDROIDQF", "VERIFYING_ANDROIDQF",
    "ANALYSIS_ANDROIDQF_MVT", "ANALYSIS_ANDROIDQF_FILES",
  ].includes(state.progress);
  const progressNumber = importProgress ? state.saved_bytes_done : nativeScanProgress ? state.native_file_completed : state.apk_package_number;
  const progressTotal = importProgress ? state.saved_bytes_total : nativeScanProgress ? state.native_file_total : state.apk_package_total;
  const integrityBlocked = Boolean(state.integrity_blocked);
  const phoneCheckBlocked = !api || evidenceBusy || checkingPhone || launchingBackup ||
    integrityBlocked || state.workspace_mode === "STORAGE_ONLY";
  const showConfirmation = phoneCheckBlocked ? null : confirmation;
  async function collectAndroidQFMetadata() {
    const serial = confirmation?.serial;
    if (!api?.CollectAndroidQFMetadata || phoneCheckBlocked || !serial || androidqfConsentFor !== serial) return;
    setConfirmation(null);
    setAndroidqfConsentFor("");
    setError(null);
    setNotice("");
    setReplaying(true);
    try {
      if (await api.CollectAndroidQFMetadata(serial, true)) {
        setState(await api.Status(""));
        setPage("fullReport");
      }
    } catch (error) {
      setError({ message: "androidqfCollectionFailed", detail: String(error) });
    } finally {
      setReplaying(false);
    }
  }
  useEffect(() => {
    if (!showConfirmation) return;
    const dialog = phoneDialog.current;
    dialog?.showModal();
    backButton.current?.focus();
    return () => dialog?.close();
  }, [showConfirmation]);
  useEffect(() => {
    if (confirmation && phoneCheckBlocked) setConfirmation(null);
  }, [confirmation, phoneCheckBlocked]);
  useEffect(() => {
    document.documentElement.lang = language;
    document.documentElement.dir = language === "fa" ? "rtl" : "ltr";
    localStorage.setItem("language", language);
  }, [language]);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("theme", theme);
  }, [theme]);
  useEffect(() => {
    if (!api) return;
    let alive = true;
    let pending = false;
    const poll = async () => {
      if (pending || !alive) return;
      pending = true;
      try {
        const next = await api.Status(knownCase.current);
        if (alive) {
          knownCase.current =
            next.has_report === false
              ? ""
              : next.case_id || next.report?.case_id || "";
          setState((previous) => {
            if (next.has_report === true && !next.report) {
              if (previous.report?.case_id === next.case_id)
                return { ...next, report: previous.report };
              knownCase.current = "";
            }
            return next;
          });
        }
      } catch {
        /* A failed poll must not replace a valid local report. */
      } finally {
        pending = false;
      }
    };
    void poll();
    const timer = setInterval(poll, 1000);
    const off = window.runtime?.EventsOn("investigation-error", (m) => {
      phoneSession.current = null;
      setError({ message: "actionAnalysisFailed", detail: String(m) });
    });
    const offCloseBlocked = window.runtime?.EventsOn("close-blocked", () => setCloseBlocked(true));
    return () => {
      alive = false;
      clearInterval(timer);
      off?.();
      offCloseBlocked?.();
    };
  }, [api]);
  useEffect(() => {
    if (!state.running && !startingPhone) setCloseBlocked(false);
  }, [state.running, startingPhone]);
  const reviewPhone = (device: Device) => {
    setConsent(false);
    setExtended(false);
    setAPKs(false);
    setAndroidqfConsentFor("");
    setConfirmation(device);
  };
  const closeConfirmation = () => {
    phoneDialog.current?.close();
    setConfirmation(null);
    (reviewPhoneButton.current ?? phoneCheckButton.current)?.focus();
  };
  const start = async () => {
    if (!api || !confirmation || !consent || phoneCheckBlocked) return;
    const serial = confirmation.serial;
    setConfirmation(null);
    setStartingPhone(true);
    setError(null);
    const previousCase = knownCase.current || report?.case_id || "";
    phoneSession.current = { serial, previousCase };
    try {
      if (apks) {
        if (!api.StartDeep || !extended) throw new Error(t("extendedUnavailable"));
        await api.StartDeep(serial, consent, extended, apks, risk);
      } else if (extended) {
        if (!api.StartExtended) throw new Error(t("extendedUnavailable"));
        await api.StartExtended(serial, consent, extended, risk);
      } else {
        await api.Start(serial, consent, risk);
      }
      setPhoneChoices(null);
      setState((s) => (s.report && s.report.case_id !== previousCase) || s.integrity_blocked
        ? s : { ...s, running: true, progress: "STARTING" });
    } catch (e) {
      phoneSession.current = null;
      setError({ message: "actionAnalysisFailed", detail: String(e) });
    } finally {
      setStartingPhone(false);
    }
  };
  async function checkPhone() {
    setAndroidqfConsentFor("");
    if (!api || phoneCheckBlocked) return;
    setNotice("");
    setError(null);
    setBackupNext(null);
    setAwaitingCopy(false);
    setShowPhoneHelp(false);
    setPhoneChoices(null);
    setSelected("");
    setCheckingPhone(true);
    try {
      const [android, apple] = await Promise.allSettled([
        api.Devices(),
        api.ApplePhonePresent?.() ?? false,
      ]);
      const available = android.status === "fulfilled"
        ? android.value.filter((item) => item.state === "device") : [];
      const applePresent = apple.status === "fulfilled" && apple.value;
      if (available.length === 1 && !applePresent) {
        reviewPhone(available[0]);
      } else if (applePresent && available.length === 0) {
        setBackupNext("ios");
      } else if (available.length) {
        setPhoneChoices({ android: available, apple: applePresent });
      } else {
        if (android.status === "rejected") throw android.reason;
        if (apple.status === "rejected") throw apple.reason;
        setShowPhoneHelp(true);
      }
    } catch (e) {
      setError({ message: "actionDevicesFailed", detail: String(e) });
    } finally {
      setCheckingPhone(false);
    }
  }
  const cancel = async () => {
    if (cancelling) return;
    setCancelling(true);
    setError(null);
    try {
      if (!api?.Cancel) throw Error(t("configuration"));
      await api.Cancel();
      phoneSession.current = null;
    } catch (e) {
      setError({ message: "actionStopFailed", detail: String(e) });
    } finally {
      setCancelling(false);
    }
  };
  async function openBackupGuide(platform: BackupGuide) {
    setError(null);
    try {
      await api?.OpenOfficialBackupGuide?.(platform);
    } catch (error) {
      setError({ message: "actionGuideFailed", detail: String(error) });
    }
  }
  const startPhoneBackup = useCallback(async (provider: "ios" | "samsung", authorized: boolean) => {
    if (!api?.StartPhoneBackup || !authorized) return;
    setError(null);
    setNotice("");
    setLaunchingBackup(true);
    try {
      const result = await api.StartPhoneBackup(provider, authorized);
      if (result === "OPENED") {
        setNotice(translate(language, "backupToolOpened"));
      } else if (result === "UNAVAILABLE") {
        setNotice(translate(language, "backupToolUnavailable"));
      } else {
        setError({ message: "backupToolFailed" });
      }
    } catch {
      setError({ message: "backupToolFailed" });
    } finally {
      setLaunchingBackup(false);
    }
  }, [api, language]);
  useEffect(() => {
    if (state.running) return;
    const pending = phoneSession.current;
    if (!pending) return;
    if (state.integrity_blocked || state.progress === "FAILED" || state.progress === "ERROR") {
      phoneSession.current = null;
      return;
    }
    if (state.progress !== "FINISHED" || !report || report.case_id === pending.previousCase ||
        report.device.serial !== pending.serial) return;
    phoneSession.current = null;
    setPage("fullReport");
    const samsung = report.device.manufacturer?.trim().toLowerCase() === "samsung";
    setBackupNext(samsung ? "samsung" : "other");
  }, [state.running, state.integrity_blocked, state.progress, report]);
  async function installPhoneBackup(provider: "ios" | "samsung") {
    if (launchingBackup) return;
    setError(null);
    setNotice("");
    setLaunchingBackup(true);
    try {
      const result = await api?.InstallPhoneBackup?.(provider);
      if (result === "INSTALLED") {
        setNotice(t("backupToolInstalled"));
      } else {
        await openBackupGuide(provider === "ios" ? "ios-install" : "samsung-install");
        setNotice(t("backupStoreOpened"));
      }
    } catch {
      setError({ message: "backupToolFailed" });
    } finally {
      setLaunchingBackup(false);
    }
  }
  async function deletePhoneBackup(caseID: string) {
    if (!api?.DeletePhoneBackup || exportPending.current) return;
    exportPending.current = true;
    setExporting(true);
    setError(null);
    setNotice("");
    try {
      if (await api.DeletePhoneBackup(language, caseID)) {
        knownCase.current = "";
        setState((previous) => previous.report?.case_id === caseID
          ? { ...previous, report: undefined, case_id: "", case_path: "", has_report: false }
          : previous);
        setNotice(t("backupDeleted"));
      }
    } catch (error) {
      setError({ message: "actionDeleteBackupFailed", detail: String(error) });
    } finally {
      exportPending.current = false;
      setExporting(false);
    }
  }
  const importCapture = async (
    archive: boolean,
    format: "androidqf" | "ios" | "ios-filesystem" | "bugreport" | "intrusion" | "samsung" = "androidqf",
    fromQuickCheck = false,
  ) => {
    setError(null);
    setNotice("");
    if (!api) {
      setError({ message: "configuration" });
      return;
    }
    // The vendor workflow always opens an Apple backup, even if the vault
    // was previously set to import a plaintext MVT export.
    const iosImporter = !fromQuickCheck && iosDecryptedCopy
      ? api.ImportIOSDecryptedBackup
      : api.ImportIOSBackup;
    if (format === "ios" && !iosImporter) {
      setError({ message: "configuration" });
      return;
    }
    if (format === "ios-filesystem" && !api.ImportIOSFilesystem) {
      setError({ message: "configuration" });
      return;
    }
    setReplaying(true);
    const authorized = importConsent || fromQuickCheck;
    const password = format === "ios" && !fromQuickCheck && !iosDecryptedCopy
      ? iosPasswordInput.current?.value
      : undefined;
    if (password && iosPasswordInput.current) iosPasswordInput.current.value = "";
    try {
      const path =
        format === "samsung"
          ? await (archive ? api.ImportSamsungZIP : api.ImportSamsungBackup)?.(language, authorized)
          : format === "intrusion"
          ? await api.ImportIntrusionLogs(language, authorized, archive)
          : format === "bugreport"
            ? await api.ImportBugreport(language, authorized)
            : format === "ios"
              ? password && api.ImportIOSBackupWithPassword
                ? await api.ImportIOSBackupWithPassword(language, authorized, archive, password)
                : await iosImporter?.(language, authorized, archive)
              : format === "ios-filesystem"
                ? await api.ImportIOSFilesystem?.(language, authorized, archive)
                : await api.ImportAndroidQF(language, authorized, archive);
      setState(await api.Status(""));
      if (path) {
        if (fromQuickCheck) {
          setBackupNext(null);
        }
        if (fromQuickCheck || format === "ios-filesystem") {
          setPage("fullReport");
        }
        setNotice(
          t(
            format === "samsung"
              ? "backupSamsungImported"
              : format === "intrusion"
              ? "intrusionImported"
              : format === "bugreport"
                ? "bugreportImported"
                : format === "ios"
                  ? "iosImported"
                  : format === "ios-filesystem"
                    ? "iosFilesystemImported"
                    : "androidqfImported",
          ),
        );
      }
    } catch (e) {
      setError({ message: "actionImportFailed", detail: String(e) });
      try {
        setState(await api.Status(""));
      } catch {
        /* Preserve the original operation error. */
      }
    } finally {
      setReplaying(false);
    }
  };
  const preserveBackup = async (kind: "IOS_BACKUP" | "IOS_BACKUP_FOLDER" | "DISK_IMAGE", scan = false) => {
    if (!api || !(scan ? api.AnalyzeDiskImage : api.PreserveBackup) || !importConsent || evidenceBusy || integrityBlocked)
      return;
    setError(null);
    setNotice("");
    setReplaying(true);
    try {
      const path = scan
        ? await api.AnalyzeDiskImage!(language, importConsent)
        : await api.PreserveBackup!(language, kind, importConsent);
      if (path) {
        setState(await api.Status(""));
        setPage("fullReport");
        const notices = {
          IOS_BACKUP: "iosPreserved",
          IOS_BACKUP_FOLDER: "iosFolderPreserved",
          DISK_IMAGE: "diskImagePreserved",
        } as const;
        setNotice(t(scan ? "diskImageScanFinished" : notices[kind]));
      }
    } catch (e) {
      setError({ message: scan ? "actionImportFailed" : "backupPreserveInterrupted", detail: String(e) });
      try {
        setState(await api.Status(""));
      } catch {
        /* Preserve the original operation error. */
      }
    } finally {
      setReplaying(false);
    }
  };
  const checks = report?.checks || [];
  const findings = report?.findings || [];
  const observationCount = report?.finding_coverage?.observed ?? findings.length;
  const chosenPhone = phoneChoices?.android.find((device) => device.serial === selected);
  const continueQuickCheck = async () => {
    if (!backupNext) return;
    if (awaitingCopy) {
      await importCapture(false, backupNext === "other" ? "androidqf" : backupNext, true);
    } else {
      setAwaitingCopy(true);
      if (backupNext !== "other") await startPhoneBackup(backupNext, true);
    }
  };
  const nextAction = awaitingCopy ? "quickOpenBackup" : "quickContinue";
  const backupInstruction = awaitingCopy
    ? (backupNext === "other" ? "quickOtherBackup" : "quickVendorBackup")
    : "quickFullRequired";
  const renderTable = () => (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("module")}</th>
            <th>{t("result")}</th>
            <th>{t("reason")}</th>
          </tr>
        </thead>
        <tbody>
          {checks.length ? (
            checks.map((c) => (
              <tr key={c.id}>
                <td>
                  <strong title={c.id}>{checkLabel(language, c.id)}</strong>
                  <small>{c.tool}</small>
                </td>
                <td>
                  <span
                    className={
                      "badge " + (c.status === "COMPLETED" ? "done" : "warning")
                    }
                  >
                    {statusLabel(language, c.status)}
                  </span>
                </td>
                <td dir="auto">{checkSummary(language, c)}</td>
              </tr>
            ))
          ) : (
            <tr>
              <td colSpan={3}>{t("none")}</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
  return (
    <div className="layout">
      <a className="skip-link" href="#main-content" onClick={(event) => {
        event.preventDefault();
        mainContent.current?.focus();
      }}>
        {t("skipToContent")}
      </a>
      <aside>
        <a
          className="brand"
          href="#"
          onClick={(e) => {
            e.preventDefault();
            setPage("dashboard");
          }}
        >
          <span>
            guard<small>{t("tagline")}</small>
          </span>
        </a>
        <div className="sidebar-label">{t("workspace")}</div>
        <nav aria-label={t("workspace")}>
          {pages.map((p) => (
            <button
              key={p}
              className={page === p ? "nav active" : "nav"}
              aria-current={page === p ? "page" : undefined}
              onClick={() => setPage(p)}
            >
              {t(p)}
              {p === "findings" && observationCount > 0 && (
                <>
                  {" "}
                  <em>{observationCount}</em>
                </>
              )}
            </button>
          ))}
          <div
            className="supporting-navigation"
            role="group"
            aria-label={t("supportingTools")}
          >
            <div className="sidebar-label">{t("supportingTools")}</div>
            {supportingPages.map((p) => (
              <button
                key={p}
                className={page === p ? "nav active" : "nav"}
                aria-current={page === p ? "page" : undefined}
                onClick={() => setPage(p)}
              >
                {t(p)}
              </button>
            ))}
          </div>
        </nav>
        <div className="sidebar-bottom">
          <span className="privacy-dot" />
          {t("privacy")}
          <small>{t("build")}</small>
        </div>
      </aside>
      <main ref={mainContent} id="main-content" tabIndex={-1} aria-label={t(page)}>
        {integrityBlocked && (
          <div className="error" role="alert">
            {t("runtimeReviewRequired")}
            {state.integrity_failure_reason && (
              <p dir="auto">{state.integrity_failure_reason}</p>
            )}
            {state.integrity_persistence === "RECORDED_BLOCK" && (
              <p>{t("integrityStoredBlock")}</p>
            )}
            {["WRITE_FAILED", "CHECK_FAILED"].includes(
              state.integrity_persistence || "",
            ) && <p>{t("integrityStorageFailed")}</p>}
            {state.integrity_persistence === "MEMORY_ONLY" && (
              <p>{t("integrityMemoryOnly")}</p>
            )}
          </div>
        )}
        <header>
          <span className="breadcrumb">
            guard <span>/</span> {t(page)}
          </span>
          <div className="header-controls">
            <span className="alpha">{t("alpha")}</span>
            <select
              aria-label={t("language")}
              value={language}
              onChange={(e) => setLanguage(e.target.value as Language)}
            >
              {(["en", "zh", "ru", "fa"] as Language[]).map((code) => (
                <option key={code} value={code}>
                  {languageNames[code]}
                </option>
              ))}
            </select>
          </div>
        </header>
        <div className="content">
          {state.volatile_session && (
            <section
              className="panel"
              role="status"
              aria-label={t("volatileSessionTitle")}
            >
              <strong>{t("volatileSessionTitle")}</strong>
              <p>{t("volatileSessionHelp")}</p>
            </section>
          )}
          {state.progress === "CONFIGURATION_REQUIRED" && (
            <section className="error" role="alert">
              <strong>{t("configuration")}</strong>
              <p>{t("launchConfigurationHelp")}</p>
              {state.error && (
                <p>
                  <bdi dir="auto">{state.error}</bdi>
                </p>
              )}
            </section>
          )}
          {state.workspace_mode === "STORAGE_ONLY" && (
            <section className="panel" aria-label={t("storageWorkspaceTitle")}>
              <strong>{t("storageWorkspaceTitle")}</strong>
              <p>{t("storageWorkspaceHelp")}</p>
              <div className="actions">
                <button
                  className="secondary"
                  onClick={() => setPage("evidence")}
                >
                  {t("evidence")}
                </button>
                <button
                  className="secondary"
                  onClick={() => setPage("readiness")}
                >
                  {t("readiness")}
                </button>
              </div>
            </section>
          )}
          {(risk || report?.high_risk) && (
            <section className="safety" role="alert">
              <strong>⚠ {t("safetyTitle")}</strong>
              <p>{t("safety")}</p>
            </section>
          )}
          {error && (
            <div className="error" role="alert">
              <strong>{t(error.message)}</strong>
              {error.detail && (
                <p><bdi dir="auto">{error.detail}</bdi></p>
              )}
              <button
                className="secondary"
                aria-label={t("dismissError")}
                onClick={() => setError(null)}
              >
                ×
              </button>
            </div>
          )}
          {notice && <p role="status">{notice}</p>}
          {api?.ExtendedClamAV && report && followup && followup.limited > 0 &&
            !state.running && !integrityBlocked && !replaying &&
            (page === "dashboard" || page === "fullReport" || page === "evidence") &&
            (deferredCase !== report.case_id || page === "evidence") && (
              <section className="panel" aria-labelledby="clam-followup-title">
                <h2 id="clam-followup-title">{t("followupTitle")}</h2>
                <p role="status">{t("followupLimits").replace("{count}", new Intl.NumberFormat(language).format(followup.limited))}</p>
                <p id="clam-followup-scope">
                  {t(followup.mode === "COPY" ? "followupCopy" : "followupFiles")}{" "}
                  {followup.mode === "SUPPLEMENT" && t("followupOriginal") + " "}
                  {t("followupTime")}
                </p>
                <div className="actions">
                  <button disabled={followupBusy} aria-describedby="clam-followup-scope" onClick={startFollowup}>
                    {t("followupStart")}
                  </button>
                  {deferredCase !== report.case_id && (
                    <button className="secondary" disabled={followupBusy} onClick={() => {
                      setDeferredCase(report.case_id);
                      if (page === "evidence") setPage("fullReport");
                      setNotice(t("followupDeferred").replace("{page}", t("evidence")));
                    }}>{t("followupLater")}</button>
                  )}
                </div>
              </section>
            )}
          {closeBlocked && <p className="panel" role="status">{t("closeBlocked")}</p>}
          {exporting && <p role="status">{t("exporting")}</p>}
          {page === "dashboard" && (
            <section className="panel phone-check" aria-labelledby="phone-check-title">
              <h1 id="phone-check-title">{t("title")}</h1>
              <SafetyNote language={language} checks={report?.checks} />
              <p>{t("quickDashboardHelp")}</p>
              {phoneChoices && (
                <div className="phone-choice">
                  <label htmlFor="device">{t("selectDevice")}</label>
                  <select id="device" value={selected} disabled={phoneCheckBlocked}
                    onChange={(event) => setSelected(event.target.value)}>
                    <option value="">{t("selectDevice")}</option>
                    {phoneChoices.android.map((phone) => (
                      <option key={phone.serial} value={phone.serial}>
                        {phone.description ? `${phone.description} · ${phone.serial}` : phone.serial}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {backupNext && (
                <p>
                  {backupNext === "ios" && !awaitingCopy && <>{t("quickAppleDetected")} </>}
                  {t(backupInstruction)}
                </p>
              )}
              <div className="actions">
                {state.running ? (
                  <button className="secondary" disabled={cancelling} onClick={cancel}>{t("cancel")}</button>
                ) : (
                  <>
                    {phoneChoices && (
                      <button ref={reviewPhoneButton} disabled={!chosenPhone || phoneCheckBlocked}
                        onClick={() => chosenPhone && reviewPhone(chosenPhone)}>
                        {t("reviewPhoneCheck")}
                      </button>
                    )}
                    {phoneChoices?.apple && (
                      <button className="secondary" disabled={phoneCheckBlocked} onClick={() => {
                        setPhoneChoices(null);
                        setBackupNext("ios");
                      }}>
                        {t("checkAppleBackup")}
                      </button>
                    )}
                    {backupNext && (
                      <button disabled={phoneCheckBlocked} onClick={continueQuickCheck}>{t(nextAction)}</button>
                    )}
                    <button ref={phoneCheckButton} className={phoneChoices || backupNext ? "secondary" : undefined}
                      disabled={phoneCheckBlocked} onClick={checkPhone}>
                      {t(phoneChoices || backupNext ? "checkAnotherPhone" : "quickCheck")}
                    </button>
                  </>
                )}
              </div>
              {(checkingPhone || startingPhone || state.running || showPhoneHelp) && (
                <p role="status">
                  {checkingPhone ? t("quickChecking") : startingPhone ? progressLabel(language, "STARTING") :
                    state.running ? progressLabel(language, state.progress, progressNumber, progressTotal) : t("quickNoAndroid")}
                </p>
              )}
              {state.running && (nativeScanProgress || state.progress === "RESOURCE_BACKPRESSURE_NATIVE") &&
                state.native_available_mib !== undefined && state.native_active !== undefined && (
                  <p className="native-capacity">
                    {t("nativeCapacity")
                      .replace("{ram}", new Intl.NumberFormat(language).format(state.native_available_mib))
                      .replace("{active}", new Intl.NumberFormat(language).format(state.native_active))}
                  </p>
                )}
              {state.running && state.native_outcomes && state.native_file_total !== undefined && (
                <div className="native-capacity">
                  {([["yara", "YARA"], ["yara-x", "YARA-X"], ["clamav", "ClamAV"]] as const).map(([kind, label]) => {
                    const counts = state.native_outcomes?.[kind];
                    if (!counts) return null;
                    const format = new Intl.NumberFormat(language);
                    return <div key={kind}>{t("nativeOutcomes")
                      .replace("{engine}", label)
                      .replace("{complete}", format.format(counts.complete))
                      .replace("{total}", format.format(state.native_file_total ?? 0))
                      .replace("{limited}", format.format(counts.limited))}</div>;
                  })}
                </div>
              )}
              {backupNext === "ios" && awaitingCopy && api?.OpenOfficialBackupGuide && (
                <p>
                  <a href="https://docs.mvt.re/en/stable/ios/backup/pymobiledevice3/"
                    onClick={(event) => { event.preventDefault(); void openBackupGuide("ios-linux"); }}>
                    {t("backupLinuxIOSGuide")}
                  </a>
                </p>
              )}
              <label className="check risk-option">
                <input type="checkbox" checked={risk} onChange={(event) => setRisk(event.target.checked)}
                  disabled={state.running || startingPhone} />
                <span>{t("risk")}</span>
              </label>
              <div className="phone-alternatives">
                <button className="secondary" onClick={() => setPage("evidence")}>{t("openEvidence")}</button>
                {report && (
                  <button className="secondary" onClick={() => setPage("fullReport")}>{t("latestReport")}</button>
                )}
              </div>
            </section>
          )}
          {page === "findings" && (
            <>
              <h1>{t("findingsTitle")}</h1>
              <SafetyNote language={language} checks={report?.checks} />
              <FindingCoverage
                coverage={report?.finding_coverage}
                language={language}
              />
              {findings.length ? (
                findings.map((f) => (
                  <section className="panel" key={f.id}>
                    <span className="badge warning">{f.severity}</span>
                    <h2>{f.title}</h2>
                    {f.artifact === "processes.txt" && <p><strong>{t("processSnapshotCaution")}</strong></p>}
                    <p>{f.detail}</p>
                    <code>{f.artifact}</code>
                  </section>
                ))
              ) : (
                <section className="panel">
                  <p>
                    {report
                      ? t(report.finding_coverage?.omitted ? "findingSummaryNoRows" : "noFindings")
                      : t("none")}
                  </p>
                </section>
              )}
            </>
          )}
          {page === "coverage" && (
            <>
              <h1>{t("coverageTitle")}</h1>
              <p className="lead">{t("coverageText")}</p>
              <section className="panel">{renderTable()}</section>
            </>
          )}
          {backupNext && page === "fullReport" && (
            <section className="panel" aria-label={t("backupWorkflow")}>
              <p>{t(backupInstruction)}</p>
              <button disabled={evidenceBusy || launchingBackup || integrityBlocked} onClick={continueQuickCheck}>{t(nextAction)}</button>
              {backupNext === "samsung" && awaitingCopy && api?.OpenOfficialBackupGuide && (
                <p><a href="https://www.samsung.com/us/apps/smart-switch/"
                  onClick={(event) => { event.preventDefault(); void openBackupGuide("samsung-official"); }}>
                  {t("backupSamsungOfficial")}
                </a></p>
              )}
            </section>
          )}
          {page === "fullReport" && (
            <FullReport
              report={report}
              language={language}
              locked={!api?.Export || state.running || exporting}
              onExport={() => exportCase()}
              onExportAISummary={api?.ExportAISummary ? (caseID) => exportCase(caseID) : undefined}
              onDeletePhoneBackup={api?.DeletePhoneBackup ? deletePhoneBackup : undefined}
              loadTimeline={api?.IntrusionTimeline}
              loadSafariTimeline={api?.IOSSafariTimeline}
              loadCrashContext={api?.IOSCrashContext}
              loadAPKCoverage={api?.APKPackageCoverage}
              loadScannerFiles={api?.ScannerFiles}
              busy={state.running}
            />
          )}

          {page === "readiness" && (
            <ReadinessPanel
              api={api}
              language={language}
              running={state.running}
            />
          )}
          {page === "host" && (
            <HostPanel
              api={api}
              language={language}
              running={state.running}
              historical={report?.host}
            />
          )}
          {page === "evidence" && (
            <>
              <h1>{t("vaultTitle")}</h1>
              <p className="lead">{t("vaultText")}</p>
              <label className="check">
                <input
                  type="checkbox"
                  checked={importConsent}
                  disabled={evidenceBusy || launchingBackup}
                  onChange={(e) => setImportConsent(e.target.checked)}
                />
                {t("analysisConsent")}
              </label>
              {api?.OpenOfficialBackupGuide && (
                <section className="panel">
                  <h2>{t("backupWorkflow")}</h2>
                  <p>{t("backupWorkflowHelp")}</p>
                  {api.StartPhoneBackup && (
                    <div className="actions">
                      <button disabled={!importConsent || evidenceBusy || launchingBackup || integrityBlocked} onClick={() => startPhoneBackup("ios", importConsent)}>
                        {t("backupStartIOS")}
                      </button>
                      <button disabled={!importConsent || evidenceBusy || launchingBackup || integrityBlocked} onClick={() => startPhoneBackup("samsung", importConsent)}>
                        {t("backupStartSamsung")}
                      </button>
                    </div>
                  )}
                  <p>{t("backupAnalysisLimits")}</p>
                  <div className="actions">
                    <button onClick={() => openBackupGuide("ios")}>{t("backupAppleGuide")}</button>
                    <button onClick={() => openBackupGuide("ios-linux")}>{t("backupLinuxIOSGuide")}</button>
                    <button onClick={() => openBackupGuide("samsung")}>{t("backupSamsungGuide")}</button>
                    <button onClick={() => openBackupGuide("samsung-official")}>{t("backupSamsungOfficial")}</button>
                    <button onClick={() => openBackupGuide("ios-linux-upstream")}>{t("backupLinuxUpstream")}</button>
                  </div>
                  <p>{t("backupStoreHelp")}</p>
                  <div className="actions">
                    <button disabled={launchingBackup || evidenceBusy || integrityBlocked} onClick={() => installPhoneBackup("ios")}>{t("backupAppleStore")}</button>
                    <button disabled={launchingBackup || evidenceBusy || integrityBlocked} onClick={() => installPhoneBackup("samsung")}>{t("backupSamsungStore")}</button>
                  </div>
                </section>
              )}
              <section className="panel">
                <h2>{t("importAndroidQF")}</h2>
                <p>{t("importAndroidQFHelp")}</p>
                {importProgress && <p role="status">{progressLabel(language, state.progress, progressNumber, progressTotal)}</p>}
                <div className="actions">
                  <button
                    disabled={
                      !importConsent ||
                      evidenceBusy ||
                      integrityBlocked
                    }
                    onClick={() => importCapture(false)}
                  >
                    {t("importAndroidQF")}
                  </button>
                  <button
                    disabled={
                      !importConsent ||
                      evidenceBusy ||
                      integrityBlocked
                    }
                    onClick={() => importCapture(true)}
                  >
                    {t("importAndroidQFArchive")}
                  </button>
                  {importProgress && (
                    <button className="secondary" disabled={cancelling} onClick={cancel}>{t("cancel")}</button>
                  )}
                </div>
              </section>
              <section className="panel">
                <h2>{t("importIntrusionLogs")}</h2>
                <p>{t("importIntrusionLogsHelp")}</p>
                <div className="actions">
                  <button
                    disabled={
                      !api?.ImportIntrusionLogs ||
                      !importConsent ||
                      evidenceBusy ||
                      integrityBlocked
                    }
                    onClick={() => importCapture(false, "intrusion")}
                  >
                    {t("importIntrusionDirectory")}
                  </button>
                  <button
                    disabled={
                      !api?.ImportIntrusionLogs ||
                      !importConsent ||
                      evidenceBusy ||
                      integrityBlocked
                    }
                    onClick={() => importCapture(true, "intrusion")}
                  >
                    {t("importIntrusionArchive")}
                  </button>
                </div>
              </section>
              <section className="panel">
                <h2>{t("importBugreport")}</h2>
                <p>{t("importBugreportHelp")}</p>
                <button
                  disabled={
                    !api?.ImportBugreport ||
                    !importConsent ||
                    evidenceBusy ||
                    integrityBlocked
                  }
                  onClick={() => importCapture(true, "bugreport")}
                >
                  {t("importBugreport")}
                </button>
              </section>
              <section className="panel" aria-labelledby="ios-backup-title">
                <h2 id="ios-backup-title">{t("iosBackupTitle")}</h2>
                <p>{t("importIOSHelp")}</p>
                {api?.ImportIOSBackupWithPassword && !iosDecryptedCopy && (
                  <label>
                    {t("iosPasswordOptional")}
                    <input
                      ref={iosPasswordInput}
                      type="password"
                      maxLength={1024}
                      autoComplete="off"
                      aria-describedby="ios-backup-password-help"
                      disabled={evidenceBusy || integrityBlocked}
                    />
                    <small id="ios-backup-password-help">{t("iosPasswordHelp")}</small>
                  </label>
                )}
                {api?.ImportIOSDecryptedBackup && (
                  <label className="consent">
                    <input
                      type="checkbox"
                      checked={iosDecryptedCopy}
                      disabled={evidenceBusy || integrityBlocked}
                      onChange={(event) => setIOSDecryptedCopy(event.target.checked)}
                    />
                    {t("importIOSDecryptedCopy")}
                  </label>
                )}
                {iosDecryptedCopy && <p>{t("importIOSDecryptedHelp")}</p>}
                <div className="actions">
                  <button
                    disabled={
                      !importConsent ||
                      evidenceBusy ||
                      integrityBlocked
                    }
                    onClick={() => importCapture(false, "ios")}
                  >
                    {t("iosAnalyzeFolder")}
                  </button>
                  <button
                    disabled={
                      !importConsent ||
                      evidenceBusy ||
                      integrityBlocked
                    }
                    onClick={() => importCapture(true, "ios")}
                  >
                    {t("importIOSArchive")}
                  </button>
                </div>
                {api?.ImportIOSFilesystem && (
                  <details>
                    <summary>{t("iosFilesystemImport")}</summary>
                    <p id="ios-filesystem-help">{t("iosFilesystemHelp")}</p>
                    <div className="actions">
                      <button disabled={!importConsent || evidenceBusy || integrityBlocked}
                        aria-describedby="ios-filesystem-help" onClick={() => importCapture(false, "ios-filesystem")}>
                        {t("iosFilesystemFolder")}
                      </button>
                      <button disabled={!importConsent || evidenceBusy || integrityBlocked}
                        aria-describedby="ios-filesystem-help" onClick={() => importCapture(true, "ios-filesystem")}>
                        {t("iosFilesystemZIP")}
                      </button>
                    </div>
                  </details>
                )}
                {api?.PreserveBackup && (
                  <>
                    <p id="ios-preserve-help">{t("iosPreserveHelp")}</p>
                    <div className="actions">
                      <button
                        className="secondary"
                        aria-describedby="ios-preserve-help"
                        disabled={!importConsent || evidenceBusy || integrityBlocked}
                        onClick={() => preserveBackup("IOS_BACKUP")}
                      >
                        {t("iosPreserveAction")}
                      </button>
                      <button
                        className="secondary"
                        aria-describedby="ios-preserve-help"
                        disabled={!importConsent || evidenceBusy || integrityBlocked}
                        onClick={() => preserveBackup("IOS_BACKUP_FOLDER")}
                      >
                        {t("iosPreserveFolder")}
                      </button>
                    </div>
                  </>
                )}
                <p>{t("iosSafetyAdvice")}</p>
              </section>
              {api?.PreserveBackup && (
                <section className="panel" aria-labelledby="disk-image-title">
                  <h2 id="disk-image-title">{t("diskImageTitle")}</h2>
                  <p id="disk-image-help">{t("diskImageHelp")}</p>
                  {api.AnalyzeDiskImage && <p>{t("diskImageScanHelp")}</p>}
                  <div className="actions">
                    {api.AnalyzeDiskImage && <button disabled={!importConsent || evidenceBusy || integrityBlocked}
                      onClick={() => preserveBackup("DISK_IMAGE", true)}>{t("analyzeDiskImage")}</button>}
                    <button className="secondary" disabled={!importConsent || evidenceBusy || integrityBlocked}
                      aria-describedby="disk-image-help" onClick={() => preserveBackup("DISK_IMAGE")}>
                      {t("diskImageSelect")}
                    </button>
                  </div>
                </section>
              )}
              {api?.ImportSamsungBackup && (
                <section className="panel">
                  <h2>{t("backupSamsungImport")}</h2>
                  <p>{t("backupSamsungScope")}</p>
                  <div className="actions">
                    <button disabled={!importConsent || evidenceBusy || integrityBlocked}
                      onClick={() => importCapture(false, "samsung")}>{t("backupSamsungImport")}</button>
                    {api.ImportSamsungZIP && <button className="secondary" disabled={!importConsent || evidenceBusy || integrityBlocked}
                      onClick={() => importCapture(true, "samsung")}>{t("importSamsungZIP")}</button>}
                  </div>
                </section>
              )}
              <section className="panel">
                <h2>{t("openCase")}</h2>
                <p>{t("savedCaseHelp")}</p>
                <button
                  disabled={evidenceBusy || !api?.OpenSavedCase}
                  onClick={async () => {
                    setReplaying(true);
                    setError(null);
                    setNotice("");
                    try {
                      const id = await api!.OpenSavedCase(language);
                      if (id) {
                        setState(await api!.Status(""));
                        setNotice(t("savedCaseOpened"));
                      }
                    } catch (e) {
                      setError({ message: "actionOpenCaseFailed", detail: String(e) });
                    } finally {
                      setReplaying(false);
                    }
                  }}
                >
                  {t("savedCaseOpen")}
                </button>
                <p>{t("reanalyzeHelp")}</p>
                <button
                  disabled={evidenceBusy || integrityBlocked}
                  onClick={async () => {
                    setError(null);
                    setNotice("");
                    if (!api) {
                      setError({ message: "configuration" });
                      return;
                    }
                    setReplaying(true);
                    try {
                      const path = await api.ReplayCase(language);
                      setState(await api.Status(""));
                      if (path) setNotice(t("reanalyzed"));
                    } catch (e) {
                      setError({ message: "actionReplayFailed", detail: String(e) });
                    } finally {
                      setReplaying(false);
                    }
                  }}
                >
                  {replaying ? t("reanalyzing") : t("openCase")}
                </button>
                {api?.ContinueNative && (
                  <>
                    <p>{t("continueFilesHelp")}</p>
                    <label>
                      <input
                        type="checkbox"
                        checked={previousScan}
                        disabled={evidenceBusy || integrityBlocked}
                        onChange={(e) => setPreviousScan(e.target.checked)}
                      />{" "}
                      {t("useSupplement")}
                    </label>
                    <div className="actions">
                      {[true, false].map((clamOnly) => (
                        <button
                          className="secondary"
                          key={String(clamOnly)}
                          disabled={evidenceBusy || integrityBlocked}
                          onClick={async () => {
                            setReplaying(true);
                            setError(null);
                            setNotice("");
                            try {
                              const path = await api.ContinueNative!(language, clamOnly, previousScan);
                              if (path) {
                                setState(await api.Status(""));
                                setNotice(t(path === "NOTHING_PENDING" ? "nothingPending" : "supplementSaved"));
                              }
                            } catch (e) {
                              setError({ message: "actionReplayFailed", detail: String(e) });
                            } finally {
                              setReplaying(false);
                            }
                          }}
                        >
                          {t(clamOnly ? "retryClam" : "continueFiles")}
                        </button>
                      ))}
                    </div>
                  </>
                )}
                {state.running && !importProgress && (
                  <button
                    className="secondary"
                    disabled={cancelling}
                    onClick={cancel}
                  >
                    {t("cancel")}
                  </button>
                )}
              </section>
              <APKComparisonPanel
                api={api}
                language={language}
                busy={evidenceBusy || exporting}
                consent={importConsent}
                onBusy={setComparingAPKs}
              />
              <BackupPanel
                api={api}
                language={language}
                running={evidenceBusy}
                blocked={integrityBlocked}
              />
              <RecoveryPanel
                api={api}
                language={language}
                running={evidenceBusy}
              />
              <section className="panel">
                <h2>{t("export")}</h2>
                <p>{t("exportHelp")}</p>
                <code>{state.case_path || "—"}</code>
                <div className="actions">
                  <button
                    disabled={
                      !report || !api?.Export || evidenceBusy || exporting
                    }
                    onClick={() => exportCase()}
                  >
                    {t("export")} ↗
                  </button>
                </div>
              </section>
            </>
          )}
          {page === "databases" && (
            <SourcesPanel
              api={api}
              language={language}
              running={state.running}
            />
          )}
          {page === "logs" && (
            <LogsPanel api={api} language={language} running={state.running} />
          )}
          {page === "settings" && (
            <>
              <h1>{t("settings")}</h1>
              {api?.SetLongClamAV && state.long_clamav !== undefined && (
                <section className="panel">
                  <h2>ClamAV</h2>
                  <label className="check">
                    <input type="checkbox" checked={state.long_clamav}
                      disabled={evidenceBusy || checkingPhone || exporting}
                      aria-describedby="long-clamav-help"
                      onChange={async (event) => {
                        const enabled = event.currentTarget.checked;
                        setChangingClamAV(true);
                        try {
                          await api.SetLongClamAV!(enabled);
                          setState((previous) => ({ ...previous, long_clamav: enabled }));
                        } catch (error) {
                          setError({ message: "longClamAVError", detail: String(error) });
                        } finally {
                          setChangingClamAV(false);
                        }
                      }} />
                    <span>{t("longClamAV")}</span>
                  </label>
                  <p id="long-clamav-help">{t("longClamAVHelp")}</p>
                </section>
              )}
              <ApplicationUpdates api={api} language={language} running={state.running} />
              <section className="panel">
                <h2>{t("theme")}</h2>
                <div className="theme-grid">
                  {(["white", "black", "gray"] as const).map((c) => (
                    <button
                      key={c}
                      className={
                        "theme-option " + c + (theme === c ? " chosen" : "")
                      }
                      aria-pressed={theme === c}
                      onClick={() => setTheme(c)}
                    >
                      <span />
                      {t(c)}
                    </button>
                  ))}
                </div>
              </section>
            </>
          )}
          {page === "docs" && (
            <>
              <h1>{t("documentation")}</h1>
              <Standards language={language} />
              <section className="panel">
                <p>{t("docsText")}</p>
                <p>{t("hostText")}</p>
                <p>{t("noVerdict")}</p>
                <ul>
                  {report?.limitations.map((l, i) => (
                    <li key={i}>{l}</li>
                  ))}
                </ul>
              </section>
            </>
          )}
        </div>
        <footer>
          <span>guard · {t("build")}</span>
          <span>
            {t("readOnly")} / {t("privacy")}
          </span>
        </footer>
      </main>
      <dialog ref={phoneDialog} className="modal" aria-labelledby="confirm-title"
        onCancel={(event) => { event.preventDefault(); closeConfirmation(); }}>
        {showConfirmation && (
          <>
            <h2 id="confirm-title">{t("confirmTitle")}</h2>
            <p className="safety" role="note">{t("usbTraceRisk")}</p>
            <p><strong><bdi>{showConfirmation.description}</bdi></strong> <bdi>{showConfirmation.serial}</bdi></p>
            <label className="check">
              <input type="checkbox" checked={consent} onChange={(event) => setConsent(event.target.checked)} />
              <span>{t("consent")}</span>
            </label>
            {api?.StartExtended && (
              <label className="check">
                <input type="checkbox" checked={extended} onChange={(event) => {
                  setExtended(event.target.checked);
                  if (!event.target.checked) setAPKs(false);
                }} />
                <span>{t("extendedConsent")}</span>
              </label>
            )}
            {api?.StartDeep && api.StartExtended && (
              <label className="check">
                <input type="checkbox" checked={apks} disabled={!extended}
                  onChange={(event) => setAPKs(event.target.checked)} />
                <span>{t("apkConsent")}</span>
              </label>
            )}
            <div className="actions">
              <button ref={backButton} onClick={closeConfirmation} className="secondary">{t("back")}</button>
              <button disabled={!consent} onClick={start}>{t("quickStart")}</button>
            </div>
            {state.androidqf_metadata && api?.CollectAndroidQFMetadata && (
              <details className="phone-advanced">
                <summary>{t("phoneAdditionalCheck")}</summary>
                <label className="check">
                  <input type="checkbox" checked={androidqfConsentFor === showConfirmation.serial}
                    onChange={(event) => setAndroidqfConsentFor(event.target.checked ? showConfirmation.serial : "")} />
                  <span>{t("androidqfMetadataConsent")}</span>
                </label>
                <div className="actions">
                  <button className="secondary" disabled={androidqfConsentFor !== showConfirmation.serial}
                    onClick={collectAndroidQFMetadata}>{t("androidqfMetadataAction")}</button>
                </div>
              </details>
            )}
          </>
        )}
      </dialog>
    </div>
  );
}
