import { translate, type Language } from "./i18n";
import { catalogDates, type CatalogDates, type ScannerCoverage } from "./status";

type Check = CatalogDates & {
  id: string;
  status: string;
  reason_code?: string;
  scanner_coverage?: ScannerCoverage;
  ioc_coverage?: { supported: number; incomplete: number; unsupported: number };
};

export function SafetyNote({
  language,
  checks,
}: {
  language: Language;
  checks?: Check[];
}) {
  const health = checks?.filter(({ id }) =>
    [
      "database-health",
      "androidqf-ioc-database-health",
      "samsung-ioc-database-health",
      "disk-image-files-ioc-database-health",
      "mvt-ioc-freshness",
    ].includes(id),
  );
  const stale = health?.some((c) => c.reason_code === "STALE");
  const aging = health?.some((c) => c.reason_code === "AGING");
  const comparisons = health
    ?.filter(c => c.reason_code === "STALE" || c.reason_code === "AGING")
    .map(c => catalogDates(c).comparison);
  const comparison = comparisons?.[0] && comparisons.every(value => value === comparisons[0])
    ? comparisons[0] : undefined;
  const seen = new Set<string>();
  const gaps = checks?.filter(
    ({ id, status, scanner_coverage: files, ioc_coverage: ioc }) => {
      const duplicate = seen.has(id);
      seen.add(id);
      return (
        !id ||
        duplicate ||
        status !== "COMPLETED" ||
        (ioc &&
          (ioc.supported <= 0 ||
            ioc.incomplete !== 0 ||
            ioc.unsupported !== 0)) ||
        (files &&
          (files.eligible <= 0 ||
            files.completed !== files.eligible ||
            files.limited !== 0 ||
            files.unprocessed !== 0))
      );
    },
  ).length;
  return (
    <div className="safety" role="note">
      {checks && !checks.length && (
        <strong>{translate(language, "noChecksRecorded")}</strong>
      )}
      {!!gaps && (
        <strong>
          {translate(language, "checkGapCount")} <bdi>{gaps}</bdi>
        </strong>
      )}
      {(stale || aging) && (
        <p>{translate(language, stale ? "mvtIOCStale" : "mvtIOCAging")}</p>
      )}
      {comparison && (
        <p>{translate(language, "scopeSourceMatch")} <bdi dir="ltr">{comparison}</bdi></p>
      )}
      {checks?.some((c) => c.reason_code === "APK_V2_DECLARATION_MISMATCH") && (
        <p>{translate(language, "scopeMismatch")}</p>
      )}
      <p>{translate(language, "safetyBeforeUse")}</p>
      <details>
        <summary>{translate(language, "helpSafely")}</summary>
        <p>{translate(language, "safeContact")}</p>
        <ul>
          <li>
            <bdi dir="ltr">
              Amnesty International · securitylab.amnesty.org/get-help/
            </bdi>
          </li>
          <li>
            <bdi dir="ltr">Access Now · www.accessnow.org/help/</bdi>
          </li>
        </ul>
      </details>
    </div>
  );
}
