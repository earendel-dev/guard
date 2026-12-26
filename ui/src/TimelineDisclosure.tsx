import { useId, useState, type ReactNode } from "react";
import { translate, type Language } from "./i18n";

type TimelineIdentity = { case_id: string; sha256: string };
export type TimelineLoader<T extends TimelineIdentity> = (
  caseID: string,
) => Promise<T>;
export type TimelineSelection<T extends TimelineIdentity> = {
  caseID: string;
  digest: string;
  language: Language;
  load?: TimelineLoader<T>;
  busy: boolean;
};

export function TimelineDisclosure<T extends TimelineIdentity>({
  caseID,
  digest,
  language,
  load,
  busy,
  title,
  scope,
  controls,
  labels,
  children,
}: TimelineSelection<T> & {
  title: string;
  scope?: string;
  controls?: ReactNode;
  labels?: {
    open: string;
    close: string;
    loading: string;
    error: string;
    verified: string;
  };
  children: (result: T) => ReactNode;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const contentID = useId();
  const [result, setResult] = useState<T>();
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState("");
  const requestID = `${caseID}:${digest}`;
  const visibleResult = result?.case_id === caseID && result.sha256 === digest ? result : undefined;

  async function toggle() {
    if (visibleResult) {
      setResult(undefined);
      return;
    }
    if (!load || pending || busy) return;
    setFailure("");
    setPending(true);
    try {
      const view = await load(caseID);
      if (view.case_id !== caseID || view.sha256 !== digest) {
        setFailure(requestID);
      } else {
        setResult(view);
      }
    } catch {
      setFailure(requestID);
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="panel intrusion-timeline" aria-label={title}>
      <h2>{title}</h2>
      {scope && <p>{scope}</p>}
      {controls}
      <button
        type="button"
        className="secondary"
        aria-disabled={!visibleResult && (pending || busy || !load)}
        aria-controls={contentID}
        aria-expanded={!!visibleResult}
        onClick={toggle}
      >
        {visibleResult
          ? (labels?.close ?? t("timelineClose"))
          : (labels?.open ?? t("timelineOpen"))}
      </button>
      {pending && (
        <p role="status">{labels?.loading ?? t("timelineLoading")}</p>
      )}
      {failure === requestID && <p role="alert">{labels?.error ?? t("timelineError")}</p>}
      <div id={contentID}>
        {visibleResult && (
          <>
            <p role="status">{labels?.verified ?? t("timelineVerified")}</p>
            {children(visibleResult)}
          </>
        )}
      </div>
    </section>
  );
}

export function TimelineTable<T>({
  rows,
  title,
  headings,
  language,
  regionLabel,
  rowKey,
  renderRow,
}: {
  rows: T[];
  title: string;
  headings: string[];
  language: Language;
  regionLabel?: string;
  rowKey: (row: T) => string;
  renderRow: (row: T) => ReactNode;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [page, setPage] = useState(0);
  if (rows.length === 0) return <p>{t("timelineEmpty")}</p>;
  const pageSize = 20;
  const start = page * pageSize;
  const end = Math.min(start + pageSize, rows.length);
  return (
    <>
      <div
        className="table-wrap"
        role="region"
        aria-label={regionLabel ?? t("timelineMatched")}
        tabIndex={0}
      >
        <table aria-label={title}>
          <thead>
            <tr>
              {headings.map((label) => (
                <th key={label} scope="col">
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(start, end).map((row) => (
              <tr key={rowKey(row)}>{renderRow(row)}</tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > pageSize && (
        <div className="actions">
          <button
            className="secondary"
            disabled={page === 0}
            onClick={() => setPage(page - 1)}
          >
            {t("apkComparePrevious")}
          </button>
          <span role="status">
            <bdi>
              {start + 1}–{end} / {rows.length}
            </bdi>
          </span>
          <button
            className="secondary"
            disabled={end === rows.length}
            onClick={() => setPage(page + 1)}
          >
            {t("apkCompareNext")}
          </button>
        </div>
      )}
    </>
  );
}
