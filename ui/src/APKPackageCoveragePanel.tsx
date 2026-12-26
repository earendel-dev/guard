import { useState } from "react";
import { translate, type Language } from "./i18n";
import { statusLabel } from "./status";
import {
  TimelineDisclosure,
  TimelineTable,
  type TimelineLoader,
  type TimelineSelection,
} from "./TimelineDisclosure";

type PackageCoverageRow = {
  package: string;
  path_check: string;
  path_status: string;
  reported_paths?: number;
  reads?: Record<string, string>;
  reads_omitted_by_count_limit?: number;
  status: "COMPLETE" | "PARTIAL" | "NO_COMPLETE_APK" | "UNASSESSED";
};
type APKCoverageView = {
  case_id: string;
  sha256: string;
  inventory: {
    package_inventory_complete: boolean;
    packages_omitted: number;
    packages: PackageCoverageRow[];
  };
};
export type APKPackageCoverageLoader = TimelineLoader<APKCoverageView>;

export function APKPackageCoveragePanel(
  props: TimelineSelection<APKCoverageView>,
) {
  const t = (key: Parameters<typeof translate>[1]) =>
    translate(props.language, key);
  return (
    <TimelineDisclosure
      {...props}
      title={t("apkCoverageTitle")}
      scope={t("apkCoverageScope")}
      labels={{
        open: t("apkCoverageOpen"),
        close: t("apkCoverageClose"),
        loading: t("apkCoverageLoading"),
        error: t("apkCoverageError"),
        verified: t("apkCoverageVerified"),
      }}
    >
      {(view) => <APKCoverageTable view={view} language={props.language} />}
    </TimelineDisclosure>
  );
}

function APKCoverageTable({
  view,
  language,
}: {
  view: APKCoverageView;
  language: Language;
}) {
  const [search, setSearch] = useState("");
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const inventory = view.inventory;
  const count = new Intl.NumberFormat(language);
  const completePackages = inventory.packages.filter((item) => item.status === "COMPLETE").length;
  const listedPackages = inventory.packages.length + inventory.packages_omitted;
  const value = search.trim().toLowerCase();
  const rows = inventory.packages.filter((item) =>
    item.package.toLowerCase().includes(value),
  );
  return (
    <>
      <p>{t("apkCoverageSummary").replace("{complete}", count.format(completePackages)).replace("{listed}", count.format(listedPackages))}</p>
      {!inventory.package_inventory_complete && <p>{t("apkCoverageInventoryPartial")}</p>}
      {inventory.packages_omitted > 0 && (
        <p>{t("apkCoverageInventoryOmitted").replace("{count}", count.format(inventory.packages_omitted))}</p>
      )}
      <label>
        {t("apkCoverageSearch")}{" "}
        <input
          type="search"
          dir="ltr"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      </label>
      {rows.length === 0 ? (
        <p>{t("apkCoverageEmpty")}</p>
      ) : (
        <TimelineTable
          key={value}
          rows={rows}
          language={language}
          title={t("apkCoverageTitle")}
          regionLabel={t("apkCoverageList")}
          headings={[
            t("apkCoveragePackage"),
            t("apkCoverageReads"),
            t("result"),
          ]}
          rowKey={(row) => row.package}
          renderRow={(row) => {
            const reads = Object.entries(row.reads ?? {});
            const complete = reads.filter(
              ([, status]) => status === "COMPLETED",
            ).length;
            const status = {
              COMPLETE: "COMPLETED",
              PARTIAL: "PARTIAL",
              NO_COMPLETE_APK: "INCOMPLETE",
              UNASSESSED: "NOT_AVAILABLE",
            }[row.status];
            return (
              <>
                <td>
                  <bdi dir="ltr">{row.package}</bdi>
                </td>
                <td>
                  {row.reported_paths !== undefined ? (
                    <bdi>
                      {count.format(complete)} / {count.format(row.reported_paths)}
                    </bdi>
                  ) : (
                    "–"
                  )}
                  <details>
                    <summary>{t("coverage")}</summary>
                    <div>
                      <code dir="ltr">{row.path_check}</code> ·{" "}
                      {statusLabel(language, row.path_status)}
                    </div>
                    {reads.map(([id, result]) => (
                      <div key={id}>
                        <code dir="ltr">{id}</code> ·{" "}
                        {statusLabel(language, result)}
                      </div>
                    ))}
                    {!!row.reads_omitted_by_count_limit && (
                      <div>
                        {t("apkCoverageReadLimit")}{" "}
                        <bdi>{row.reads_omitted_by_count_limit}</bdi>
                      </div>
                    )}
                  </details>
                </td>
                <td>{statusLabel(language, status)}</td>
              </>
            );
          }}
        />
      )}
    </>
  );
}
