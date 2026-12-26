import { useEffect, useRef, useState } from "react";
import { translate, type Language } from "./i18n";
type Snapshot = Record<string, unknown>;
type Row = { id: string; source?: string; status: string; value?: unknown };
export function HostPanel({
  api,
  language,
  running,
  historical,
}: {
  api?: { Host: () => Promise<Snapshot> };
  language: Language;
  running: boolean;
  historical?: Snapshot;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [current, setCurrent] = useState<Snapshot>(),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [search, setSearch] = useState(""),
    [status, setStatus] = useState("");
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  const view = current || historical;
  const rows: Row[] = Array.isArray(view?.checks)
    ? view.checks.filter(
        (x): x is Row =>
          typeof x === "object" &&
          x !== null &&
          typeof x.id === "string" &&
          typeof x.status === "string",
      )
    : [];
  const matching = rows.filter(
    (row) =>
      (!status || row.status === status) &&
      JSON.stringify(row).toLowerCase().includes(search.toLowerCase()),
  );
  return (
    <>
      <h1>{t("hostTitle")}</h1>
      <p className="lead">{t("hostText")}</p>
      <button
        disabled={!api?.Host || running || busy}
        onClick={async () => {
          setBusy(true);
          setError("");
          try {
            const next = await api!.Host();
            if (alive.current) setCurrent(next);
          } catch (e) {
            if (alive.current) setError(String(e));
          } finally {
            if (alive.current) setBusy(false);
          }
        }}
      >
        {t("assessHost")}
      </button>
      {busy && <p role="status">{t("hostChecking")}</p>}
      {error && (
        <div className="error" role="alert">
          {t("hostRefreshFailed")} {error}
        </div>
      )}
      <section className="panel">
        <h2>{t(current ? "hostCurrent" : "hostHistorical")}</h2>
        <div className="notice-bar">
          <p>{t("hostNoAttestation")}</p>
        </div>
        {view ? (
          <>
            <p>
              {t("hostObservedAt")}:{" "}
              <bdi dir="ltr">{String(view.observed_at || t("unknown"))}</bdi> ·{" "}
              <bdi dir="ltr">
                {String(view.mode || view.os || t("unknown"))}
              </bdi>
            </p>
            {view.mode === "WSL2" && (
              <p className="error">{t("hostWSLWarning")}</p>
            )}
            <label className="field-label" htmlFor="host-search">
              {t("hostSearch")}
            </label>
            <input
              className="log-input"
              id="host-search"
              type="search"
              maxLength={256}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <label className="field-label" htmlFor="host-status">
              {t("hostFilter")}
            </label>
            <select
              id="host-status"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
            >
              <option value="">{t("logAll")}</option>
              {[...new Set(rows.map((row) => row.status))]
                .sort()
                .map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
            </select>
            <p role="status">
              {t("hostRows")}: {matching.length} / {rows.length}
            </p>
            {matching.map((row, index) => (
              <article className="panel" key={row.id + index}>
                <h3>
                  <bdi dir="ltr">{row.id}</bdi>
                </h3>
                <p>
                  <bdi dir="ltr">{row.status}</bdi>
                </p>
                {row.source && (
                  <p>
                    <bdi dir="ltr">{row.source}</bdi>
                  </p>
                )}
                {row.value !== undefined && (
                  <details>
                    <summary>{t("hostValues")}</summary>
                    <pre
                      dir="auto"
                      style={{
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {typeof row.value === "string"
                        ? row.value
                        : JSON.stringify(row.value, null, 2)}
                    </pre>
                  </details>
                )}
              </article>
            ))}
            {!rows.length && <p>{t("hostLegacy")}</p>}
            <details>
              <summary>{t("hostRaw")}</summary>
              <pre
                dir="ltr"
                style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
              >
                {JSON.stringify(view, null, 2)}
              </pre>
            </details>
          </>
        ) : (
          <p>{t("hostNoSnapshot")}</p>
        )}
      </section>
    </>
  );
}
