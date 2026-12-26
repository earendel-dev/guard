import { useEffect, useRef, useState } from "react";
import { translate, type Language, type TranslationKey } from "./i18n";

import { catalogDates, type CatalogDates } from "./status";

type FileCheck = {
  role: string;
  name: string;
  status: string;
  expected_sha256?: string;
  observed_sha256?: string;
  size: number;
};
type Engine = {
  id: string;
  state: string;
  reason: string;
  version?: string;
  expires?: string;
  database_health?: string;
  catalog?: CatalogDates;
  metadata_modules?: number;
  files: FileCheck[];
};
type Snapshot = {
  checked_at: string;
  platform: string;
  integrity_blocked: boolean;
  executed: boolean;
  engines: Engine[];
  maintenance?: {
    status: string;
    checked_at?: string;
    results?: MaintenanceResult[];
  };
};
type MaintenanceResult = {
  id: string;
  status: string;
  release_state?: string;
  latest?: string;
};
export type ReadinessBackend = { Readiness: () => Promise<Snapshot> };
const engineLabels: Record<string, TranslationKey> = {
  adb: "readyAdb",
  posture: "readyPosture",
  ioc: "readyIoc",
  mvt: "readyMvt",
  "disk-image-files": "readyDiskImageReader",
  "apk-signatures": "readyApkSignatures",
  yara: "readyYara",
  clamav: "readyClam",
  "androidqf-live": "readyQF",
  "yara-x": "readyYaraX",
};
const maintenanceLabels: Record<string, TranslationKey> = {
  adb_engine: "readyAdb",
  androidqf_engine: "readyQF",
  mobile_hashes: "maintenanceHashes",
  guard_application: "maintenanceGuard",
  mobile_catalog: "maintenanceCatalog",
  clamav_engine: "maintenanceClamEngine",
  clamav_data: "maintenanceClamData",
  mvt_engine: "readyMvt",
  yara_engine: "maintenanceYaraEngine",
  yara_x_engine: "readyYaraX",
  apk_signature_runtime: "readyApkSignatures",
  ioc_worker: "maintenanceIocWorker",
  ioc_data: "maintenanceIocData",
  yara_family_rules: "maintenanceYaraRules",
  novispy_rules: "maintenanceRulesAmnesty",
  eset_rules: "maintenanceRulesEset",
  zimperium_rules: "maintenanceZimperium",
  talos_rules: "maintenanceTalos",
  reversinglabs_rules: "maintenanceRulesReversingLabs",
  yara_forge_rules: "maintenanceRulesForge",
};
const maintenanceStatuses: Record<string, TranslationKey> = {
  UP_TO_DATE: "maintenanceCurrent",
  UPDATED: "maintenanceUpdated",
  UPDATE_FAILED: "maintenanceFailed",
  DEFERRED_DESKTOP_OPEN: "maintenanceDeferred",
  NOT_ENROLLED: "maintenanceUnenrolled",
  NO_REVIEWED_TRANSITION: "maintenanceNoTransition",
  DISABLED_BY_SCHEDULE: "maintenanceDisabled",
  NO_APPROVED_REMOTE: "maintenanceOffline",
  REVIEW_REQUIRED: "maintenanceReleaseReview",
  SOURCE_UNAVAILABLE: "maintenanceSourceUnavailable",
  INSTALLED_VERSION_UNVERIFIED: "maintenanceUnverified",
  RULE_SOURCE_TRACKED: "maintenanceRulesTracked",
};
const statuses: Record<string, TranslationKey> = {
  FILES_VERIFIED: "readyVerified",
  VERIFIED: "readyVerified",
  NOT_CONFIGURED: "readyUnconfigured",
  BLOCKED: "readyBlocked",
  UNSUPPORTED: "readyUnsupported",
  PARTIAL: "readyPartial",
  NOT_IMPLEMENTED: "readyUnimplemented",
  MISSING: "readyMissing",
  UNREADABLE: "readyUnreadable",
  INVALID_PATH: "readyPath",
  INVALID_PIN: "readyPin",
  INTEGRITY_FAILED: "readyMismatch",
  BUDGET_EXCEEDED: "readyBudget",
};
const reasons: Record<string, TranslationKey> = {
  SAVED_IMPORT_ONLY: "readySavedOnly",
  ANDROIDQF_READ_ONLY_METADATA: "readyAndroidqfMetadata",
  CONFIGURE: "readyConfigure",
  LINUX_REQUIRED: "readyLinux",
  FILES_ONLY: "readyFilesOnly",
  REVIEW_FILES: "readyReviewFiles",
  TRUSTED_PROCESS_ONLY: "readyTrusted",
  SANDBOX_REQUIRED: "readySandbox",
  DATABASE_AGED: "readyAged",
  DATABASE_UNVERIFIED: "readyDatabase",
  DATABASE_EXPIRED: "readyDatabaseExpired",
  METADATA_REQUIRED: "readyMetadata",
  EXPIRED: "readyExpired",
  NOT_IMPLEMENTED: "readyNotImplemented",
};
const roles: Record<string, TranslationKey> = {
  EXECUTABLE: "readyExecutable",
  INTERPRETER: "readyInterpreter",
  SCRIPT: "readyScript",
  DATABASE: "readyRules",
  ARCHIVE: "readyArchive",
  RUNTIME: "readyRuntime",
  MODEL: "readyModel",
  SANDBOX: "readySandboxFile",
  LIMITER: "readyLimiter",
};
const health: Record<string, TranslationKey> = {
  CURRENT: "readyCurrent",
  AGING: "readyAging",
  STALE: "readyStale",
  EXPIRED: "readyExpiredState",
  UNVERIFIED: "readyUnverified",
  SIGNATURE_INVALID: "readySignatureBad",
  INTEGRITY_FAILED: "readyMismatch",
  NOT_CONFIGURED: "readyUnconfigured",
};

/** An explicit local inspection, never a scan or a promise of working engines. */
export function ReadinessPanel({
  api,
  language,
  running,
}: {
  api?: ReadinessBackend;
  language: Language;
  running: boolean;
}) {
  const t = (key: TranslationKey) => translate(language, key);
  const label = (mapping: Record<string, TranslationKey>, value: string) =>
    t(mapping[value] || "unknown");
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const mounted = useRef(true);
  const pending = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const inspect = async () => {
    if (!api?.Readiness || pending.current || running) return;
    pending.current = true;
    setBusy(true);
    setError(false);
    try {
      const result = await api.Readiness();
      if (mounted.current) setSnapshot(result);
    } catch {
      if (mounted.current) setError(true);
    } finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  };
  return (
    <>
      <h1>{t("readiness")}</h1>
      <p className="lead">{t("readyHelp")}</p>
      <p className="notice-bar">{t("readyDisclaimer")}</p>
      <button disabled={busy || running || !api?.Readiness} onClick={inspect}>
        {busy ? t("readyChecking") : t("readyCheck")}
      </button>
      {!api?.Readiness && <p>{t("configuration")}</p>}
      {error && (
        <p className="error" role="alert">
          {t("readyError")}
        </p>
      )}
      {snapshot && (
        <>
          <p role="status">
            {t("readyChecked")}:{" "}
            <bdi dir="ltr">
              {new Date(snapshot.checked_at).toLocaleString(language)}
            </bdi>{" "}
            · <bdi dir="ltr">{snapshot.platform}</bdi>
          </p>
          <p>{t("readySnapshot")}</p>
          {snapshot.integrity_blocked && (
            <p className="error" role="alert">
              {t("runtimeReviewRequired")}
            </p>
          )}
          {snapshot.maintenance && (
            <section className="panel" aria-labelledby="maintenance-heading">
              <h2 id="maintenance-heading">{t("maintenanceHeading")}</h2>
              {snapshot.maintenance.status === "REPORTED" &&
              snapshot.maintenance.checked_at ? (
                <>
                  <p>
                    {t("readyChecked")}{" "}
                    <bdi dir="ltr">
                      <time dateTime={snapshot.maintenance.checked_at}>
                        {new Date(
                          snapshot.maintenance.checked_at,
                        ).toLocaleString(language)}
                      </time>
                    </bdi>
                  </p>
                  <ul className="maintenance-results">
                    {snapshot.maintenance.results?.map((result) => (
                      <li key={result.id}>
                        <strong>{label(maintenanceLabels, result.id)}</strong>
                        <span>
                          {label(maintenanceStatuses, result.status)}
                          {result.release_state && (
                            <>
                              {" "}
                              ·{" "}
                              {label(maintenanceStatuses, result.release_state)}
                            </>
                          )}
                          {result.latest && (
                            <>
                              {" "}
                              <bdi dir="ltr">{result.latest}</bdi>
                            </>
                          )}
                        </span>
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p>{t("maintenanceUnreadable")}</p>
              )}
            </section>
          )}
          {snapshot.engines.map((engine) => (
            <section className="panel" key={engine.id}>
              <h2>{label(engineLabels, engine.id)}</h2>
              <span className="badge warning">
                {label(statuses, engine.state)}
              </span>
              <p>{label(reasons, engine.reason)}</p>
              {engine.id === "androidqf-live" && engine.metadata_modules && (
                <p>{t("readyMetadataModules")} <bdi>{engine.metadata_modules}</bdi></p>
              )}
              {engine.catalog && catalogDates(engine.catalog).range && (
                <div>
                  <p>{t("scopeCollections")} {engine.catalog.catalog_collections}
                    {" · "}{t("scopeOldest")} <bdi dir="ltr">{engine.catalog.indicator_date}</bdi>
                    {" · "}{t("scopeNewest")} <bdi dir="ltr">{engine.catalog.latest_indicator_date}</bdi>
                    {" · "}{t("scopeReview")} <bdi dir="ltr">{engine.catalog.catalog_review_date}</bdi>
                  </p>
                  {catalogDates(engine.catalog).comparison && (
                    <p>{t("scopeSourceMatch")} <bdi dir="ltr">{catalogDates(engine.catalog).comparison}</bdi>. {t("readyMatchAge")}</p>
                  )}
                </div>
              )}
              {engine.version && (
                <p>
                  {t("readyVersion")}: <bdi dir="ltr">{engine.version}</bdi>
                </p>
              )}
              {engine.expires && (
                <p>
                  {t("readyExpiry")}: <bdi dir="ltr">{engine.expires}</bdi>
                </p>
              )}
              {engine.database_health && (
                <p>
                  {t("readyHealth")}: {label(health, engine.database_health)}
                </p>
              )}
              {engine.files.length > 0 && (
                <details>
                  <summary>
                    {t("readyFiles")} ({engine.files.length})
                  </summary>
                  {engine.files.map((file, index) => (
                    <div className="readiness-file" key={index}>
                      <strong>{label(roles, file.role)}</strong>:{" "}
                      <bdi dir="ltr">{file.name || "—"}</bdi> —{" "}
                      {label(statuses, file.status)}
                      {file.expected_sha256 && (
                        <p>
                          {t("readyExpected")}:{" "}
                          <code dir="ltr">{file.expected_sha256}</code>
                        </p>
                      )}
                      {file.observed_sha256 && (
                        <p>
                          {t("readyObserved")}:{" "}
                          <code dir="ltr">{file.observed_sha256}</code>
                        </p>
                      )}
                    </div>
                  ))}
                </details>
              )}
            </section>
          ))}
        </>
      )}
    </>
  );
}
