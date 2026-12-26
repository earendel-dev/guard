import { translate, type Language } from "./i18n";
import {
  TimelineDisclosure,
  TimelineTable,
  type TimelineLoader,
  type TimelineSelection,
} from "./TimelineDisclosure";

type CrashBody = {
  state: keyof typeof coverageStates;
  sha256?: string;
  process?: string;
  pid?: number;
  parent_process?: string;
  parent_pid?: number;
  reported_capture_at?: string;
  reported_launch_at?: string;
  exception_type?: string;
  signal?: string;
  termination_namespace?: string;
  termination_code?: string;
  faulting_stack?: CrashStack;
};

type CrashStack = {
  state: keyof typeof stackStates;
  thread_index?: number;
  frame_count: number;
  unresolved_frames: number;
  omitted_frames: number;
  frames?: {
    index: number;
    image_uuid: string;
    image_name?: string;
    image_offset: string;
  }[];
};

type CrashRecord = {
  member: string;
  ips: {
    state: keyof typeof coverageStates;
    header_sha256?: string;
    process?: string;
    bundle_id?: string;
    incident_id?: string;
    source_timestamp?: string;
    body?: CrashBody;
  };
};

type CrashContextView = {
  case_id: string;
  sha256: string;
  source_sha256: string;
  coverage: {
    files: number;
    body: {
      parsed: number;
      missing: number;
      invalid: number;
      unbound: number;
      limited: number;
    };
  };
  records: CrashRecord[];
  records_omitted: number;
};

export type IOSCrashContextLoader = TimelineLoader<CrashContextView>;

const coverageStates = {
  PARSED: "crashParsed",
  MISSING_BODY: "crashMissing",
  UNBOUND_INCIDENT: "crashUnbound",
  INVALID_BODY: "crashInvalid",
  BODY_LIMIT: "crashLimited",
  HEADER_LIMIT: "crashLimited",
  INCOMPLETE_HEADER: "crashInvalid",
  INVALID_HEADER: "crashInvalid",
  UNSUPPORTED_TYPE: "crashUnsupported",
} as const;

const stackStates = {
  COMPLETE: "crashStackResolved",
  PARTIAL: "crashStackPartial",
  INVALID: "crashInvalid",
  UNAVAILABLE: "crashStackUnavailable",
} as const;

export function IOSCrashContextPanel(
  props: TimelineSelection<CrashContextView>,
) {
  const t = (key: Parameters<typeof translate>[1]) =>
    translate(props.language, key);
  return (
    <TimelineDisclosure
      {...props}
      title={t("crashTitle")}
      scope={t("crashScope")}
      labels={{
        open: t("crashOpen"),
        close: t("crashClose"),
        loading: t("crashLoading"),
        error: t("crashError"),
        verified: t("crashVerified"),
      }}
    >
      {(view) => <CrashContext view={view} language={props.language} />}
    </TimelineDisclosure>
  );
}

function CrashContext({
  view,
  language,
}: {
  view: CrashContextView;
  language: Language;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const coverage = view.coverage.body;
  const summary = [
    [t("crashFiles"), view.coverage.files],
    [t("crashParsed"), coverage.parsed],
    [t("crashMissing"), coverage.missing],
    [t("crashInvalid"), coverage.invalid],
    [t("crashUnbound"), coverage.unbound],
    [t("crashLimited"), coverage.limited],
    [t("crashOmitted"), view.records_omitted],
  ] as const;
  return (
    <>
      <dl>
        {summary.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
        <div>
          <dt>{t("reportOriginalHash")}</dt>
          <dd>
            <code dir="ltr">{view.source_sha256}</code>
          </dd>
        </div>
      </dl>
      <TimelineTable
        rows={view.records}
        language={language}
        title={t("crashRecords")}
        regionLabel={t("crashRecords")}
        headings={[
          t("crashMember"),
          t("crashProcess"),
          t("crashTimes"),
          t("crashException"),
        ]}
        rowKey={(row) => row.member}
        renderRow={({ member, ips }) => {
          const body = ips.body;
          return (
            <>
              <td>
                <bdi>{member}</bdi>
                <small>{t(coverageStates[body?.state ?? ips.state])}</small>
                <details>
                  <summary>{t("timelineSourceDetails")}</summary>
                  {ips.incident_id && <code dir="ltr">{ips.incident_id}</code>}
                  {ips.header_sha256 && (
                    <small>
                      {t("crashHeaderHash")}{" "}
                      <code dir="ltr">{ips.header_sha256}</code>
                    </small>
                  )}
                  {body?.sha256 && (
                    <small>
                      {t("crashBodyHash")} <code dir="ltr">{body.sha256}</code>
                    </small>
                  )}
                </details>
              </td>
              <td>
                <bdi>
                  {processLabel(body?.process || ips.process, body?.pid)}
                </bdi>
                {ips.bundle_id && (
                  <small>
                    <bdi>{ips.bundle_id}</bdi>
                  </small>
                )}
                {(body?.parent_process || body?.parent_pid !== undefined) && (
                  <small>
                    {t("crashParent")}{" "}
                    <bdi>
                      {processLabel(body?.parent_process, body?.parent_pid)}
                    </bdi>
                  </small>
                )}
              </td>
              <td>
                {body?.reported_capture_at && (
                  <div>
                    {t("crashCaptured")}{" "}
                    <time dir="ltr" dateTime={body.reported_capture_at}>
                      {body.reported_capture_at}
                    </time>
                  </div>
                )}
                {body?.reported_launch_at && (
                  <div>
                    {t("crashLaunched")}{" "}
                    <time dir="ltr" dateTime={body.reported_launch_at}>
                      {body.reported_launch_at}
                    </time>
                  </div>
                )}
                {!body?.reported_capture_at && (
                  <bdi>{ips.source_timestamp}</bdi>
                )}
              </td>
              <td>
                <bdi>
                  {[body?.exception_type, body?.signal]
                    .filter(Boolean)
                    .join(" · ")}
                </bdi>
                <small>
                  <bdi>
                    {[body?.termination_namespace, body?.termination_code]
                      .filter(Boolean)
                      .join(" · ")}
                  </bdi>
                </small>
                {body?.faulting_stack && (
                  <FaultingStack
                    stack={body.faulting_stack}
                    language={language}
                  />
                )}
              </td>
            </>
          );
        }}
      />
    </>
  );
}

function FaultingStack({
  stack,
  language,
}: {
  stack: CrashStack;
  language: Language;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  return (
    <details>
      <summary>{t("crashStackTitle")}</summary>
      <small>{t(stackStates[stack.state])}</small>
      {stack.thread_index !== undefined && (
        <small>
          {t("crashStackThread")} {stack.thread_index}
        </small>
      )}
      {stack.frame_count > 0 && (
        <small>
          {t("crashStackFrames")} {stack.frame_count} ·{" "}
          {t("crashStackUnresolved")} {stack.unresolved_frames} ·{" "}
          {t("crashStackOmitted")} {stack.omitted_frames}
        </small>
      )}
      {stack.frames?.map((frame) => (
        <div key={frame.index}>
          <small>
            #{frame.index} {frame.image_name && <bdi>{frame.image_name}</bdi>}{" "}
            <code dir="ltr">
              {frame.image_uuid} + {frame.image_offset}
            </code>
          </small>
        </div>
      ))}
    </details>
  );
}

function processLabel(name?: string, pid?: number) {
  if (pid === undefined) return name;
  return name ? `${name} (${pid})` : String(pid);
}
