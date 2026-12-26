import { translate, type Language } from "./i18n";
import { statusLabel } from "./status";
import {
  TimelineDisclosure,
  TimelineTable,
  type TimelineLoader,
  type TimelineSelection,
} from "./TimelineDisclosure";

type SafariReference = {
  artifact: string;
  mvt_output_row: number;
  reported_time_utc: string;
  visit_id?: string;
};
type SafariLink = {
  hostname: string;
  url_sha256: string;
  history: SafariReference;
  browser_state: SafariReference;
};
type OutputCoverage = {
  status: "UNAVAILABLE" | "INVALID" | "LIMIT" | "READ";
  rows: number;
  unusable: number;
};
type SafariTimelineView = {
  case_id: string;
  sha256: string;
  timeline: {
    schema?: number;
    verified_profiles?: number;
    history: OutputCoverage;
    browser_state: OutputCoverage;
    matched: number;
    unmatched_state_records: number;
    unassessed_state_records: number;
    ambiguous_state_records: number;
    links_omitted: number;
    sources: Record<
      string,
      { path: string; sha256: string; domain: string; manifest_path: string }
    >;
    links: SafariLink[];
  };
};

export type IOSSafariTimelineLoader = TimelineLoader<SafariTimelineView>;

const coverageStatus = {
  UNAVAILABLE: "NOT_AVAILABLE",
  INVALID: "FAILED",
  LIMIT: "PARTIAL",
  READ: "COMPLETED",
};

export function IOSSafariTimelinePanel(
  props: TimelineSelection<SafariTimelineView>,
) {
  const title = translate(props.language, "safariTimelineTitle");
  return (
    <TimelineDisclosure
      {...props}
      title={title}
      scope={translate(props.language, "safariTimelineScope")}
    >
      {(view) => (
        <SafariTimelineData
          timeline={view.timeline}
          language={props.language}
          title={title}
        />
      )}
    </TimelineDisclosure>
  );
}

function SafariTimelineData({
  timeline,
  language,
  title,
}: {
  timeline: SafariTimelineView["timeline"];
  language: Language;
  title: string;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  function source(ref: SafariReference) {
    const file = timeline.sources[ref.artifact];
    const utc = ref.reported_time_utc;
    return (
      <>
        <time dateTime={utc} dir="ltr">
          {utc.replace("T", " ").replace("Z", " UTC")}
        </time>
        <div>
          <bdi>{file.manifest_path}</bdi>
        </div>
        <div>
          {t("safariTimelineRow")} <bdi>{ref.mvt_output_row}</bdi>
        </div>
        {ref.visit_id && (
          <div>
            {t("safariTimelineVisit")} <bdi>{ref.visit_id}</bdi>
          </div>
        )}
        <details>
          <summary>{t("timelineSourceDetails")}</summary>
          <small>
            <bdi>{file.domain}</bdi>
          </small>
          <small>
            <bdi>{file.path}</bdi>
          </small>
          <code dir="ltr">{ref.artifact}</code>
          <small>
            SHA-256 <bdi dir="ltr">{file.sha256}</bdi>
          </small>
        </details>
      </>
    );
  }
  return (
    <>
      <dl>
        {(
          [
            ["safariTimelineHistory", timeline.history],
            ["safariTimelineTab", timeline.browser_state],
          ] as const
        ).map(([label, coverage]) => (
          <div key={label}>
            <dt>{t(label)}</dt>
            <dd>
              {coverage.status === "READ"
                ? t("safariTimelineRowsRead")
                : statusLabel(language, coverageStatus[coverage.status])} ·{" "}
              <bdi>{coverage.rows}</bdi>
            </dd>
          </div>
        ))}
        {timeline.schema === 2 && (
          <div>
            <dt>{t("safariTimelineVerifiedProfiles")}</dt>
            <dd><bdi>{timeline.verified_profiles ?? 0}</bdi></dd>
          </div>
        )}
        {(
          [
            ["timelineMatched", timeline.matched],
            ["safariTimelineAmbiguous", timeline.ambiguous_state_records],
            ["safariTimelineUnmatched", timeline.unmatched_state_records],
            ["safariTimelineUnassessed", timeline.unassessed_state_records],
            [
              "timelineUnusable",
              timeline.history.unusable + timeline.browser_state.unusable,
            ],
            ["timelineOmitted", timeline.links_omitted],
          ] as const
        ).map(([label, count]) => (
          <div key={label}>
            <dt>{t(label)}</dt>
            <dd>
              <bdi>{count}</bdi>
            </dd>
          </div>
        ))}
      </dl>
      {timeline.schema !== 2 && <p>{t("safariTimelineHistorical")}</p>}
      <TimelineTable
        rows={timeline.links}
        title={title}
        language={language}
        headings={[
          t("safariTimelineHost"),
          t("safariTimelineHistory"),
          t("safariTimelineTab"),
        ]}
        rowKey={(row) =>
          row.browser_state.artifact + ":" + row.browser_state.mvt_output_row
        }
        renderRow={(row) => (
          <>
            <td>
              <bdi>{row.hostname}</bdi>
              <details>
                <summary>{t("safariTimelineURLHash")}</summary>
                <code dir="ltr">{row.url_sha256}</code>
              </details>
            </td>
            <td>{source(row.history)}</td>
            <td>{source(row.browser_state)}</td>
          </>
        )}
      />
    </>
  );
}
