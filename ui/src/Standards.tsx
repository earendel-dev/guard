import { useState } from "react";
import registry from "../../knowledge/references/standards.json";
import { translate, type Language } from "./i18n";
import { statusLabel } from "./status";

/** Reviewed public reference metadata stays separate from certification or live-case results. */
export function Standards({ language }: { language: Language }) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const reviewLabel = (level: string) =>
    t(
      level === "CATALOG_ONLY"
        ? "standardsCatalogOnly"
        : level === "SOURCE_UNAVAILABLE"
          ? "standardsUnavailable"
          : "standardsPublicScope",
    );
  const [search, setSearch] = useState("");
  const filter = search.trim().toLowerCase();
  const rows = registry.records.filter((row) =>
    `${row.title} ${row.version} ${row.id}`.toLowerCase().includes(filter),
  );
  return (
    <section className="panel">
      <h2>{t("standardsRegistry")}</h2>
      <p>{t("standardsDisclaimer")}</p>
      <p>{t("standardsLanguage")}</p>
      <p>
        <bdi dir="ltr">{registry.revision}</bdi> · {t("standardsReviewed")}:{" "}
        <bdi dir="ltr">{registry.reviewed_on}</bdi>
      </p>
      <label className="field-label" htmlFor="standards-search">
        {t("standardsSearch")}
      </label>
      <input
        id="standards-search"
        type="search"
        value={search}
        onChange={(event) => setSearch(event.target.value)}
        maxLength={256}
      />
      <p role="status">
        {rows.length} / {registry.records.length}
      </p>
      {rows.map((row) => (
        <details key={row.id}>
          <summary>
            <bdi dir="ltr">
              {row.version} · {row.title}
            </bdi>
          </summary>
          <dl>
            <dt>{t("standardsPublication")}</dt>
            <dd>
              <bdi dir="ltr">{row.publication_date || t("unknown")}</bdi> —{" "}
              <bdi>{row.publication_note}</bdi>
            </dd>
            <dt>{t("standardsScope")}</dt>
            <dd>
              {reviewLabel(row.review_level)} ·{" "}
              {statusLabel(language, row.project_status)}
            </dd>
            <dt>{t("standardsTopics")}</dt>
            <dd>
              <ul>
                {row.applicable_topics.map((topic) => (
                  <li key={topic}>
                    <bdi>{topic}</bdi>
                  </li>
                ))}
              </ul>
            </dd>
            <dt>{t("standardsLimits")}</dt>
            <dd>
              <ul>
                {row.known_deviations.map((gap) => (
                  <li key={gap}>
                    <bdi>{gap}</bdi>
                  </li>
                ))}
              </ul>
            </dd>
            <dt>{t("standardsSource")}</dt>
            <dd>
              {row.official_sources.map((url) => (
                <p key={url} dir="ltr" style={{ overflowWrap: "anywhere" }}>
                  <code>{url}</code>
                </p>
              ))}
            </dd>
          </dl>
        </details>
      ))}
      {rows.length === 0 && <p>{t("none")}</p>}
    </section>
  );
}
