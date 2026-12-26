import { useEffect, useRef, useState } from "react";
import { translate, type Language } from "./i18n";

type Event = {
  sequence: number;
  at: string;
  kind: string;
  subject: string;
  status: string;
  previous: string;
  hash: string;
};
type Filter = {
  text: string;
  kind: string;
  status: string;
  offset: number;
  limit: number;
};
type AuditPage = {
  pending?: boolean;
  tail_status?: string;
  ciphertext_sha256?: string;
  case_id: string;
  verified_at: string;
  expires: string;
  stream: string;
  kinds: string[];
  statuses: string[];
  page: {
    events: Event[];
    total: number;
    matched: number;
    offset: number;
    has_more: boolean;
  };
};
export type AuditBackend = {
  OpenPendingLogs: (language: string) => Promise<AuditPage | null>;
  OpenLogs: (language: string) => Promise<AuditPage | null>;
  QueryLogs: (filter: Filter) => Promise<AuditPage>;
  ClearLogs: () => Promise<void>;
  ExportLogCase: (language: string) => Promise<string>;
};

/** Render a verified memory snapshot. Filtering never replaces the full evidence export. */
export function LogsPanel({
  api,
  language,
  running,
}: {
  api?: AuditBackend;
  language: Language;
  running: boolean;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [view, setView] = useState<AuditPage | null>(null);
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: "logExpired" | "actionLogFailed" | "actionStopFailed"; detail?: string } | null>(null);
  const [notice, setNotice] = useState("");
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      void api?.ClearLogs?.().catch(() => {});
    };
  }, [api]);
  useEffect(() => {
    if (!view) return;
    const expiry = Date.parse(view.expires);
    if (!Number.isFinite(expiry)) return;
    const timer = setTimeout(
      () => {
        setView(null);
        setError({ message: "logExpired" });
        void api?.ClearLogs().catch(() => {});
      },
      Math.max(0, expiry - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [view, api, language]);
  const run = async (action: () => Promise<void>) => {
    if (busy || running) return;
    setBusy(true);
    setError(null);
    setNotice("");
    try {
      if (!api?.OpenLogs) throw Error(t("configuration"));
      await action();
    } catch (e) {
      if (mounted.current) setError({ message: "actionLogFailed", detail: String(e) });
    } finally {
      if (mounted.current) setBusy(false);
    }
  };
  const query = (offset: number) =>
    run(async () => {
      const next = await api!.QueryLogs({
        text,
        kind,
        status,
        offset,
        limit: 100,
      });
      if (mounted.current) setView(next);
    });
  const locked = busy || running;
  return (
    <>
      <h1>{t("logs")}</h1>
      <p className="lead">{t("logsHelp")}</p>
      {error && (
        <div role="alert" className="error">
          <p>{t(error.message)}</p>
          {error.detail && <bdi dir="auto">{error.detail}</bdi>}
        </div>
      )}
      {notice && <p role="status">{notice}</p>}
      <section className="panel">
        <div className="actions">
          <button
            disabled={locked}
            onClick={() =>
              run(async () => {
                setView(null);
                setText("");
                setKind("");
                setStatus("");
                const next = await api!.OpenLogs(language);
                if (mounted.current) setView(next);
              })
            }
          >
            {busy ? t("logVerifying") : t("openLogs")}
          </button>
          <button
            className="secondary"
            disabled={locked || !view}
            onClick={() =>
              run(async () => {
                await api!.ClearLogs();
                setView(null);
              })
            }
          >
            {t("closeLogs")}
          </button>
          <button
            className="secondary"
            disabled={locked || !api?.OpenPendingLogs}
            onClick={() =>
              run(async () => {
                setView(null);
                setText("");
                setKind("");
                setStatus("");
                const next = await api!.OpenPendingLogs(language);
                if (mounted.current) setView(next);
              })
            }
          >
            {t("openPendingLogs")}
          </button>
          {busy && (
            <button
              className="secondary"
              onClick={() =>
                void window.go?.main.Desktop.Cancel().catch((e) =>
                  setError({ message: "actionStopFailed", detail: String(e) }),
                )
              }
            >
              {t("cancel")}
            </button>
          )}
        </div>
        {!view && <p>{t("noLogSelected")}</p>}
      </section>
      {view && (
        <>
          <section className="panel">
            <h2>
              {t("logCase")}: <code>{view.case_id}</code>
            </h2>
            <p>
              {t("logVerifiedAt")}:{" "}
              {new Date(view.verified_at).toLocaleString(language)} ·{" "}
              {view.stream}
            </p>
            {view.pending ? (
              <div className="notice-bar" role="alert">
                <div>
                  <strong>{t("pendingLogTitle")}</strong>
                  <p>{t("pendingLogHelp")}</p>
                  <p>
                    {t(
                      view.tail_status === "TRUNCATED_OR_INVALID_TAIL"
                        ? "pendingLogTailBad"
                        : "pendingLogTailBoundary",
                    )}
                  </p>
                  <p>
                    {t("pendingLogHash")}:{" "}
                    <bdi dir="ltr">
                      <code>{view.ciphertext_sha256}</code>
                    </bdi>
                  </p>
                </div>
              </div>
            ) : (
              <p>{t("logIntegrityHelp")}</p>
            )}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void query(0);
              }}
            >
              <label className="field-label" htmlFor="log-text">
                {t("logSearch")}
              </label>
              <input
                id="log-text"
                className="log-input"
                type="search"
                maxLength={256}
                value={text}
                onChange={(e) => setText(e.target.value)}
                disabled={locked}
              />
              <div className="log-filter-grid">
                <div>
                  <label className="field-label" htmlFor="log-kind">
                    {t("logKind")}
                  </label>
                  <select
                    id="log-kind"
                    value={kind}
                    onChange={(e) => setKind(e.target.value)}
                    disabled={locked}
                  >
                    <option value="">{t("logAll")}</option>
                    {view.kinds.map((k) => (
                      <option key={k} value={k}>
                        {k}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="field-label" htmlFor="log-status">
                    {t("logStatus")}
                  </label>
                  <select
                    id="log-status"
                    value={status}
                    onChange={(e) => setStatus(e.target.value)}
                    disabled={locked}
                  >
                    <option value="">{t("logAll")}</option>
                    {view.statuses.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <button type="submit" disabled={locked}>
                {t("logApply")}
              </button>
            </form>
          </section>
          <section className="panel">
            <p role="status">
              {t("logMatched")}: {view.page.matched} / {view.page.total}
            </p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("logSequence")}</th>
                    <th>{t("logTime")}</th>
                    <th>{t("logKind")}</th>
                    <th>{t("logSubject")}</th>
                    <th>{t("logStatus")}</th>
                  </tr>
                </thead>
                <tbody>
                  {view.page.events.map((event) => (
                    <tr key={event.sequence}>
                      <td>
                        {event.sequence}
                        <details>
                          <summary>{t("details")}</summary>
                          <code className="source-hash">
                            SHA-256: {event.hash}
                          </code>
                        </details>
                      </td>
                      <td>{new Date(event.at).toLocaleString(language)}</td>
                      <td>{event.kind}</td>
                      <td>{event.subject}</td>
                      <td>{event.status}</td>
                    </tr>
                  ))}
                  {!view.page.events.length && (
                    <tr>
                      <td colSpan={5}>{t("logNoMatches")}</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <div className="actions">
              <button
                className="secondary"
                disabled={locked || view.page.offset === 0}
                onClick={() => query(Math.max(0, view.page.offset - 100))}
              >
                {t("logPrevious")}
              </button>
              <button
                className="secondary"
                disabled={locked || !view.page.has_more}
                onClick={() =>
                  query(view.page.offset + view.page.events.length)
                }
              >
                {t("logNext")}
              </button>
              <button
                disabled={locked || !!view.pending}
                onClick={() =>
                  run(async () => {
                    const path = await api!.ExportLogCase(language);
                    if (path && mounted.current) setNotice(t("exported"));
                  })
                }
              >
                {t("exportLogCase")}
              </button>
            </div>
          </section>
        </>
      )}
    </>
  );
}
