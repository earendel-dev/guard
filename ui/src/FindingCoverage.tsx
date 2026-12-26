import { translate, type Language } from "./i18n";

export type FindingCoverageSummary = {
  observed: number;
  included: number;
  omitted: number;
  source_integrity: string;
  sources: Record<
    string,
    { observed: number; included: number; omitted: number; sha256?: string }
  >;
};

export function FindingCoverage({
  coverage,
  language,
  headingLevel = 2,
}: {
  coverage?: FindingCoverageSummary;
  language: Language;
  headingLevel?: 2 | 3;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  if (
    !coverage ||
    (coverage.omitted === 0 && coverage.source_integrity === "COMPLETED")
  )
    return null;
  const Heading = headingLevel === 3 ? "h3" : "h2";
  return (
    <section
      className="panel"
      role="note"
      aria-label={t("findingSummaryLimited")}
    >
      <Heading>{t("findingSummaryLimited")}</Heading>
      <p>
        {t(
          coverage.omitted > 0
            ? "findingSummaryHelp"
            : "findingSummaryUnverified",
        )}
      </p>
      {coverage.omitted > 0 && coverage.source_integrity !== "COMPLETED" && (
        <p>{t("findingSummaryUnverified")}</p>
      )}
      <dl>
        {[
          [t("findingSummaryObserved"), coverage.observed],
          [t("findingSummaryIncluded"), coverage.included],
          [t("findingSummaryOmitted"), coverage.omitted],
        ].map(([label, count]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              <bdi dir="ltr">{count}</bdi>
            </dd>
          </div>
        ))}
      </dl>
      <details>
        <summary>{t("findingSummarySources")}</summary>
        <ul>
          {Object.entries(coverage.sources || {}).map(([artifact, counts]) => (
            <li key={artifact}>
              <code>{artifact}</code> — {t("findingSummaryIncluded")}:{" "}
              <bdi dir="ltr">{counts?.included ?? "—"}</bdi>;{" "}
              {t("findingSummaryObserved")}:{" "}
              <bdi dir="ltr">{counts?.observed ?? "—"}</bdi>
              {counts?.sha256 && (
                <small>
                  <bdi dir="ltr">SHA-256: {counts.sha256}</bdi>
                </small>
              )}
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}
