import { useState, type ReactNode } from "react";
import { translate, type Language, type TranslationKey } from "./i18n";
import { catalogDates, checkLabel, statusLabel } from "./status";
import type { CaseReport } from "./FullReport";

type Counts = { supported: number; incomplete: number };
export type IOCCoverage = Counts & {
  unsupported: number;
  inactive: number;
  api23_only?: { apks: number; patterns: number; matches: number };
  types: Record<string, Counts>;
};
const categories: [TranslationKey, string[]][] = [
  ["scopeNetwork", ["domain-name:value", "ipv4-addr:value", "url:value"]],
  ["scopeProcesses", ["process:name"]],
  ["scopeApps", ["app:id", "android-app:package_name"]],
  ["scopeProperties", ["android-property:name"]],
  ["scopeFiles", ["file:hashes.sha256"]],
  ["scopeFileNames", ["file:name"]],
  ["scopeFilePaths", ["file:path"]],
  ["scopeEmail", ["email-addr:value"]],
  ["scopeProfiles", ["configuration-profile:id"]],
  ["scopeSigners", ["app:cert.sha256", "app:cert.sha1", "app:cert.md5"]],
];
const native =
  /^(?:(?:androidqf|samsung|disk-image-files|disk-image-bytes|apk|import)(?:-dex|-large)?-)?(?:clamav|yara|yara-x)$/;

// Large reports can contain thousands of per-file checks. Build the second
// list only while its disclosure is expanded.
function ScopeDetails({
  title,
  children,
}: {
  title: ReactNode;
  children: () => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{title}</summary>
      {open && children()}
    </details>
  );
}

export function EvidenceScope({
  checks,
  language,
}: {
  checks: CaseReport["checks"];
  language: Language;
}) {
  const t = (k: TranslationKey) => translate(language, k);
  const format = new Intl.NumberFormat(language);
  const counts = checks.filter((c) => c.ioc_coverage);
  const signatures = checks.filter(
    (c) => c.id === "package-signatures" || c.id.endsWith("-apk-signatures"),
  );
  const engines = checks.filter(
    (c) =>
      native.test(c.id) ||
      c.id === "mvt" ||
      /-(mobile|zimperium|talos)-hashes$/.test(c.id) ||
      c.id === "spyware-ioc" ||
      c.id === "android-ioc-references" ||
      c.id.endsWith("-apk-dex-ioc") ||
      c.id.endsWith("-ioc-jar23") ||
      signatures.includes(c),
  );
  const health = checks.filter(
    (c) =>
      c.id === "database-health" ||
      c.id === "mvt-ioc-freshness" ||
      c.id.endsWith("-ioc-database-health"),
  );
  const missing = checks.filter(
    (c) =>
      c.status !== "COMPLETED" && !engines.includes(c) && !health.includes(c),
  );
  const list = (items: CaseReport["checks"]) => (
    <ul tabIndex={0}>
      {items.map((c, i) => {
        const files = c.scanner_coverage;
        const disputed =
          files &&
          (files.eligible <= 0 ||
            files.eligible !== files.completed ||
            files.limited !== 0 ||
            files.unprocessed !== 0);
        const status =
          c.status === "COMPLETED" &&
          (disputed ||
            (c.ioc_coverage &&
              (c.ioc_coverage.incomplete !== 0 ||
                c.ioc_coverage.unsupported !== 0 ||
                c.ioc_coverage.supported <= 0)))
            ? "INCONCLUSIVE"
            : c.status;
        const { range, comparison } = catalogDates(c);
        const ref = c.reference_coverage;
        const hashes = c.hash_coverage;
        return (
          <li key={i}>
            <bdi>{checkLabel(language, c.id)}</bdi> ·{" "}
            {statusLabel(language, status)}
            {files && (
              <bdi dir="ltr">
                {" "}
                ({format.format(files.completed)} /{" "}
                {format.format(files.eligible)})
              </bdi>
            )}
            {files && c.id.endsWith("clamav") && files.archives_checked !== undefined &&
              files.archives_consistent !== undefined && files.verified_members !== undefined &&
              [files.archives_checked, files.archives_consistent, files.verified_members].every(n => Number.isSafeInteger(n) && n >= 0) &&
              files.archives_checked > 0 && files.archives_checked <= files.limited && files.archives_consistent <= files.archives_checked &&
              <span>
                {" · "}{t("scopeArchive")} <bdi>{format.format(files.archives_consistent)} / {format.format(files.archives_checked)}</bdi>
                {" · "}{t("scopeMembers")} <bdi>{format.format(files.verified_members)}</bdi>
              </span>}
            {files && c.id.endsWith("clamav") && files.member_inputs !== undefined &&
              files.member_completed !== undefined && Number.isSafeInteger(files.member_inputs) &&
              Number.isSafeInteger(files.member_completed) && files.member_completed >= 0 &&
              files.member_inputs > 0 && files.member_completed <= files.member_inputs &&
              files.member_inputs <= (files.verified_members ?? 0) &&
              <span>{" · "}{t("scopeMemberScans")} <bdi>{format.format(files.member_completed)} / {format.format(files.member_inputs)}</bdi></span>}
            {hashes && /-(mobile|zimperium|talos)-hashes$/.test(c.id) &&
              [hashes.files, hashes.indicators, hashes.matches].every(n => Number.isSafeInteger(n) && n >= 0) &&
              hashes.indicators > 0 && hashes.matches <= hashes.files && /^[0-9a-f]{40}$/.test(hashes.revision) &&
              <span>
                {" · "}{t("scopeHashFiles")} <bdi>{format.format(hashes.files)}</bdi>
                {" · "}SHA-256 <bdi>{format.format(hashes.indicators)}</bdi>
                {" · "}{t("scopeMatches")} <bdi>{format.format(hashes.matches)}</bdi>
                {hashes.checked && /^\d{4}-\d{2}-\d{2}$/.test(hashes.checked) &&
                  <span>{" · "}{t("scopeReview")} <bdi dir="ltr">{hashes.checked}</bdi></span>}
                {" · "}<bdi dir="ltr">{hashes.revision.slice(0, 10)}</bdi>
              </span>}
            {ref && c.id === "android-ioc-references" &&
              [ref.paths,ref.logs,ref.patterns,ref.matches,ref.skipped,ref.rejected].every(n=>Number.isSafeInteger(n) && n>=0) &&
              <span>
                {" · "}{t("scopeRefPaths")} <bdi>{format.format(ref.paths)}</bdi>
                {" · "}{t("scopeRefLogs")} <bdi>{format.format(ref.logs)}</bdi>
                {" · "}{t("scopeRefPatterns")} <bdi>{format.format(ref.patterns)}</bdi>
                {" · "}{t("scopeRefMatches")} <bdi>{format.format(ref.matches)}</bdi>
                {" · "}{t("scopeRefSkipped")} <bdi>{format.format(ref.skipped)}</bdi>
                {" · "}{t("scopeRefRejected")} <bdi>{format.format(ref.rejected)}</bdi>
              </span>}
            {c.jar_rejected_api24_and_25 !== undefined && Number.isSafeInteger(c.jar_rejected_api24_and_25) && c.jar_rejected_api24_and_25 > 0 &&
              <span>{" · "}{t("scopeNougat")} {format.format(c.jar_rejected_api24_and_25)}</span>}
            {c.reason_code &&
              ["AGING", "STALE", "EXPIRED", "CURRENT"].includes(
                c.reason_code,
              ) && <bdi> · {c.reason_code}</bdi>}
            {c.indicator_date &&
              /^\d{4}-\d{2}-\d{2}$/.test(c.indicator_date) && (
                <span>
                  {" · "}
                  {t(range ? "scopeOldest" : "scopeSourceDate")} <bdi dir="ltr">{c.indicator_date}</bdi>
                  {range && <>
                    {" · "}{t("scopeNewest")} <bdi dir="ltr">{c.latest_indicator_date}</bdi>
                    {" · "}{t("scopeReview")} <bdi dir="ltr">{c.catalog_review_date}</bdi>
                    {" · "}{t("scopeCollections")} {format.format(c.catalog_collections!)}
                    {comparison && <span>{" · "}{t("scopeSourceMatch")} <bdi dir="ltr">{comparison}</bdi></span>}
                  </>}
                </span>
              )}
          </li>
        );
      })}
    </ul>
  );
  return (
    <section className="evidence-scope">
      <h3>{t("scopeTitle")}</h3>
      <p>{t("scopeHelp")}</p>
      {counts.length === 0 && <p>{t("scopeMissing")}</p>}
      {counts.map((c, i) => {
        const data = c.ioc_coverage!;
        const jar = data.api23_only;
        return (
          <div key={i}>
            <strong>
              <bdi>{checkLabel(language, c.id)}</bdi>
            </strong>
            <table>
              <thead>
                <tr>
                  <th scope="col">{t("scopeKinds")}</th>
                  <th scope="col">{t("scopeAvailable")}</th>
                  <th scope="col">{t("scopeIncomplete")}</th>
                </tr>
              </thead>
              <tbody>
                {categories.map(([label, keys]) => {
                  const rows = keys.map((k) => data.types?.[k]).filter(Boolean);
                  if (!rows.length) return null;
                  const total = rows.reduce((n, c) => n + c.supported, 0);
                  const incomplete = rows.reduce((n, c) => n + c.incomplete, 0);
                  return (
                    <tr key={label}>
                      <th scope="row">{t(label)}</th>
                      <td>{format.format(total - incomplete)}</td>
                      <td>{format.format(incomplete)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {jar && [jar.apks, jar.patterns, jar.matches].every(n => Number.isSafeInteger(n) && n >= 0) &&
              jar.apks > 0 && jar.patterns <= data.supported && (
              <p>
                {t("scopeHistorical")} · APK <bdi>{format.format(jar.apks)}</bdi>
                {" · "}{t("scopePatterns")} <bdi>{format.format(jar.patterns)}</bdi>
                {" · "}{t("scopeMatches")} <bdi>{format.format(jar.matches)}</bdi>
                <br />{t("scopeHistoricalLimit")}
              </p>
            )}
            <p>
              {t("scopeUnsupported")}{" "}
              <bdi>{format.format(data.unsupported)}</bdi> ·{" "}
              {t("scopeInactive")} <bdi>{format.format(data.inactive)}</bdi>
            </p>
          </div>
        );
      })}
      {health.length > 0 && (
        <ScopeDetails title={t("scopeDates")}>
          {() => list(health)}
        </ScopeDetails>
      )}
      {engines.length > 0 && (
        <ScopeDetails title={t("scopeEngine")}>
          {() => (
            <>
              {list(engines)}
              {signatures.length > 0 && <p>{t("scopeV1")}</p>}
            </>
          )}
        </ScopeDetails>
      )}
      {missing.length > 0 && (
        <ScopeDetails
          title={
            <>
              {t("scopeGaps")} <bdi>{format.format(missing.length)}</bdi>
            </>
          }
        >
          {() => list(missing)}
        </ScopeDetails>
      )}
      <p>{t("scopeAction")}</p>
    </section>
  );
}
