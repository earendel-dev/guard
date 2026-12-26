import { translate, type Language } from "./i18n";
import {
  TimelineDisclosure,
  TimelineTable,
  type TimelineLoader,
  type TimelineSelection,
} from "./TimelineDisclosure";

type EventRef = { artifact: string; line: number; time_ms: number };
type TimelineLink = {
  package: string;
  hostname: string;
  ip: string;
  dns: EventRef;
  connection: EventRef;
};
type TimelineView = {
  case_id: string;
  sha256: string;
  sources: Record<string, { path: string; sha256: string }>;
  timeline: {
    matched: number;
    dns_unusable: number;
    connection_ambiguous: number;
    connection_unmatched: number;
    connection_unusable: number;
    links_omitted: number;
    links: TimelineLink[];
  };
};

export type IntrusionTimelineLoader = TimelineLoader<TimelineView>;

export function IntrusionTimelinePanel(props: TimelineSelection<TimelineView>) {
  const title = translate(props.language, "timelineTitle");
  return (
    <TimelineDisclosure
      {...props}
      title={title}
      scope={translate(props.language, "timelineScope")}
    >
      {(view) => (
        <IntrusionTimelineData
          view={view}
          language={props.language}
          title={title}
        />
      )}
    </TimelineDisclosure>
  );
}

function IntrusionTimelineData({
  view,
  language,
  title,
}: {
  view: TimelineView;
  language: Language;
  title: string;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const timeline = view.timeline;
  function event(ref: EventRef) {
    const source = view.sources[ref.artifact];
    const utc = new Date(ref.time_ms).toISOString();
    return (
      <>
        <time dateTime={utc} dir="ltr">
          {utc.replace("T", " ").replace("Z", " UTC")}
        </time>
        <div>
          <bdi>{source.path}</bdi> · {t("timelineLine")} <bdi>{ref.line}</bdi>
        </div>
        <details>
          <summary>{t("timelineSourceDetails")}</summary>
          <code dir="ltr">{ref.artifact}</code>
          <small>
            SHA-256 <bdi dir="ltr">{source.sha256}</bdi>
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
            ["timelineMatched", timeline.matched],
            ["timelineAmbiguous", timeline.connection_ambiguous],
            ["timelineUnmatched", timeline.connection_unmatched],
            [
              "timelineUnusable",
              timeline.dns_unusable + timeline.connection_unusable,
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
      <TimelineTable
        rows={timeline.links}
        title={title}
        language={language}
        headings={[
          t("timelineNetwork"),
          t("timelineDNS"),
          t("timelineConnect"),
        ]}
        rowKey={(link) => link.connection.artifact + ":" + link.connection.line}
        renderRow={(link) => (
          <>
            <td>
              <bdi>{link.package}</bdi>
              <div>
                <bdi>{link.hostname}</bdi>
              </div>
              <bdi dir="ltr">{link.ip}</bdi>
            </td>
            <td>{event(link.dns)}</td>
            <td>{event(link.connection)}</td>
          </>
        )}
      />
    </>
  );
}
