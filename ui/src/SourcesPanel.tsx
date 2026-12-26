import { useCallback, useEffect, useRef, useState } from "react";
import { translate, type Language } from "./i18n";

type Source = {
  component: string;
  publisher: string;
  fingerprint: string;
  active_signer_fingerprint?: string;
  current_signing_fingerprint?: string;
  key_generation?: number;
  data_health: string;
  version: string;
  sequence: number;
  remote_available: boolean;
  active: boolean;
  approved_licenses?: string[];
  license?: string;
  aging_hours?: number;
  stale_hours?: number;
  expiry_hours?: number;
  payload_sha256?: string;
  signature_status?: string;
  bundle_objects?: number;
  source_updated?: string;
  catalog_review?: {
    catalog_reviewed: string;
    collections: { campaign: string; last_indicator_update: string; indicators: number }[];
  };
  metadata_expires?: string;
  last_integrity_verification?: string;
  last_update: {
    status: string;
    checked_at?: string;
    last_successful_install?: string;
    last_successful_download?: string;
    last_failed_update?: string;
  };
};
type Review = {
  nonce: string;
  expires: string;
  proposal: {
    fingerprint: string;
    descriptor_sha256: string;
    descriptor: {
      component: string;
      publisher: string;
      licenses: string[];
      aging_hours: number;
      stale_hours: number;
      expiry_hours: number;
      remote?: { metadata: string; signature: string; payload: string };
    };
  };
};
export type SourceBackend = {
  Sources: () => Promise<Source[]>;
  ReviewSource: (language: string) => Promise<Review | null>;
  ConfirmSource: (nonce: string, fingerprint: string) => Promise<void>;
  SelectSource: (id: string) => Promise<void>;
  UpdateSource: (id: string) => Promise<{ status: string }>;
  InstallSource: (
    language: string,
    id: string,
  ) => Promise<{ status: string } | null>;
};

function sourceDate(value: string | undefined, language: Language) {
  if (!value || value.startsWith("0001-")) return undefined;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return undefined;
  return date.toLocaleString(language, { timeZoneName: "short" });
}

/** Public source decisions are kept separate from case evidence and device consent. */
export function SourcesPanel({
  api,
  language,
  running,
}: {
  api?: SourceBackend;
  language: Language;
  running: boolean;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [sources, setSources] = useState<Source[]>();
  const [review, setReview] = useState<Review | null>(null);
  const [fingerprint, setFingerprint] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  // A slow initial probe must not overwrite a later update or manual refresh.
  const latestProbe = useRef(0);
  const refresh = useCallback(async () => {
    if (!api?.Sources) return;
    const probe = ++latestProbe.current;
    try {
      const next = await api.Sources();
      if (probe === latestProbe.current) setSources(next);
    } catch (e) {
      if (probe === latestProbe.current) setError((prior) => prior || String(e));
    }
  }, [api]);
  useEffect(() => {
    if (!running) void refresh();
    return () => {
      latestProbe.current++;
    };
  }, [refresh, running]);
  const run = async (action?: () => Promise<void>) => {
    if (busy || running || !api?.Sources) return;
    latestProbe.current++;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await action?.();
    } catch (e) {
      setError(String(e));
    } finally {
      await refresh();
      setBusy(false);
    }
  };
  const locked = busy || running;
  const unknown = t("unknown");
  return (
    <>
      <h1>{t("databases")}</h1>
      <p className="lead">{t("sourcesHelp")}</p>
      {error && (
        <div className="error" role="alert">
          <p>{t("actionSourceFailed")}</p>
          <bdi dir="auto">{error}</bdi>
        </div>
      )}
      {notice && <p role="status">{notice}</p>}
      <section className="panel">
        <div className="actions">
          <button
            disabled={locked || !api?.ReviewSource || !api.Sources}
            onClick={() =>
              run(async () => {
                const proposal = await api!.ReviewSource(language);
                setReview(proposal);
                setFingerprint("");
                setConfirmed(false);
              })
            }
          >
            {t("reviewSource")}
          </button>
          <button
            className="secondary"
            disabled={locked || !api?.Sources}
            onClick={() => run()}
          >
            {t("refresh")}
          </button>
        </div>
        {!api?.Sources && <p>{t("configuration")}</p>}
        {sources?.length === 0 && <p>{t("noSources")}</p>}
      </section>
      {review && (
        <section className="panel" aria-label={t("reviewSource")}>
          <h2>{review.proposal.descriptor.publisher}</h2>
          <dl>
            <div>
              <dt>{t("sourceIdentity")}</dt>
              <dd>{review.proposal.descriptor.component}</dd>
            </div>
            <div>
              <dt>{t("sourceFingerprint")}</dt>
              <dd>
                <code className="source-hash">
                  {review.proposal.fingerprint}
                </code>
              </dd>
            </div>
            <div>
              <dt>{t("sourceLicense")}</dt>
              <dd>{review.proposal.descriptor.licenses.join(", ")}</dd>
            </div>
            <div>
              <dt>{t("sourceFreshness")}</dt>
              <dd>
                {[
                  review.proposal.descriptor.aging_hours,
                  review.proposal.descriptor.stale_hours,
                  review.proposal.descriptor.expiry_hours,
                ].join(" / ")}
              </dd>
            </div>
            {review.proposal.descriptor.remote && (
              <div>
                <dt>{t("sourceEndpoints")}</dt>
                <dd>
                  <pre>
                    {Object.values(review.proposal.descriptor.remote).join(
                      "\n",
                    )}
                  </pre>
                </dd>
              </div>
            )}
          </dl>
          <p>{t("sourceTrustHelp")}</p>
          <label className="field-label" htmlFor="source-fingerprint">
            {t("confirmFingerprint")}
          </label>
          <input
            id="source-fingerprint"
            className="source-fingerprint"
            autoComplete="off"
            spellCheck={false}
            maxLength={64}
            value={fingerprint}
            disabled={locked}
            onChange={(e) =>
              setFingerprint(e.target.value.trim().toLowerCase())
            }
          />
          <label className="check">
            <input
              type="checkbox"
              disabled={locked}
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            {t("sourceTrustConfirm")}
          </label>
          <div className="actions">
            <button
              disabled={
                locked ||
                !confirmed ||
                fingerprint !== review.proposal.fingerprint
              }
              onClick={() =>
                run(async () => {
                  await api!.ConfirmSource(review.nonce, fingerprint);
                  setReview(null);
                  setNotice(t("sourceEnrolled"));
                })
              }
            >
              {t("enrollSource")}
            </button>
            <button
              className="secondary"
              disabled={locked}
              onClick={() => setReview(null)}
            >
              {t("back")}
            </button>
          </div>
        </section>
      )}
      {sources?.map((source) => (
        <section className="panel" key={source.component}>
          <div className="section-heading">
            <h2>{source.publisher}</h2>
            <span className="badge warning">{source.data_health}</span>
          </div>
          <dl>
            <div>
              <dt>{t("sourceIdentity")}</dt>
              <dd>
                {source.component}
                {source.active && ` · ${t("sourceActive")}`}
              </dd>
            </div>
            <div>
              <dt>{t("sourceFingerprint")}</dt>
              <dd>
                <bdi dir="ltr">
                  <code className="source-hash">{source.fingerprint}</code>
                </bdi>
                {!!source.key_generation && (
                  <>
                    <p>{t("sourceRootKey")}</p>
                    <p>
                      {t("sourceCurrentKey")}:{" "}
                      <bdi dir="ltr">
                        <code className="source-hash">
                          {source.current_signing_fingerprint}
                        </code>
                      </bdi>
                    </p>
                    <p>
                      {t("sourceActiveKey")}:{" "}
                      <bdi dir="ltr">
                        <code className="source-hash">
                          {source.active_signer_fingerprint}
                        </code>
                      </bdi>
                    </p>
                    <p>
                      {t("sourceKeyGeneration")}: {source.key_generation}
                    </p>
                  </>
                )}
              </dd>
            </div>
            <div>
              <dt>{t("sourceVersion")}</dt>
              <dd>
                {source.version
                  ? `${source.version} · ${source.sequence}`
                  : unknown}
              </dd>
            </div>
            <div>
              <dt>{t("sourceLastUpdate")}</dt>
              <dd>
                {[
                  source.last_update?.status || unknown,
                  sourceDate(source.last_update?.checked_at, language),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </dd>
            </div>
          </dl>
          <details>
            <summary>{t("sourceHealthDetails")}</summary>
            <dl>
              <div>
                <dt>{t("sourceLicense")}</dt>
                <dd>{source.approved_licenses?.join(", ") || unknown}</dd>
              </div>
              <div>
                <dt>{t("sourceActiveLicense")}</dt>
                <dd>{source.license || unknown}</dd>
              </div>
              <div>
                <dt>{t("sourceFreshness")}</dt>
                <dd>
                  {source.aging_hours &&
                  source.stale_hours &&
                  source.expiry_hours
                    ? `${source.aging_hours} / ${source.stale_hours} / ${source.expiry_hours}`
                    : unknown}
                </dd>
              </div>
              <div>
                <dt>{t("sourcePayloadHash")}</dt>
                <dd>
                  {source.payload_sha256 ? (
                    <bdi dir="ltr">
                      <code className="source-hash">
                        {source.payload_sha256}
                      </code>
                    </bdi>
                  ) : (
                    unknown
                  )}
                </dd>
              </div>
              <div>
                <dt>{t("sourceSignatureStatus")}</dt>
                <dd>
                  {source.signature_status === "VERIFIED"
                    ? t("sourceSignatureVerified")
                    : source.signature_status === "INVALID"
                      ? t("sourceSignatureInvalid")
                      : unknown}
                </dd>
              </div>
              <div>
                <dt>{t("sourceBundleObjects")}</dt>
                <dd>
                  {source.bundle_objects?.toLocaleString(language) ?? unknown}
                </dd>
              </div>
              {(
                [
                  ["sourcePublishedUpdate", source.source_updated],
                  ["sourceSignedExpiry", source.metadata_expires],
                  ["sourceIntegrityTime", source.last_integrity_verification],
                  [
                    "sourceLastInstall",
                    source.last_update?.last_successful_install,
                  ],
                  [
                    "sourceLastDownload",
                    source.last_update?.last_successful_download,
                  ],
                  ["sourceLastFailure", source.last_update?.last_failed_update],
                ] as const
              ).map(([label, value]) => (
                <div key={label}>
                  <dt>{t(label)}</dt>
                  <dd>{sourceDate(value, language) ?? unknown}</dd>
                </div>
              ))}
            </dl>
            <p className="muted">{t("sourceBundleScope")}</p>
          </details>
          {source.catalog_review && (
            <details>
              <summary>{t("sourceCampaignDates")}</summary>
              <p>{t("sourceCatalogReviewed")} {sourceDate(source.catalog_review.catalog_reviewed, language) ?? unknown}</p>
              <dl aria-label={t("sourceCampaignIndicatorDate")}>
                {source.catalog_review.collections.map((collection) => (
                  <div key={collection.campaign}>
                    <dt><bdi>{collection.campaign}</bdi></dt>
                    <dd>{sourceDate(collection.last_indicator_update, language) ?? unknown}</dd>
                  </div>
                ))}
              </dl>
            </details>
          )}
          <div className="actions">
            <button
              className="secondary"
              disabled={locked || source.active}
              onClick={() => run(() => api!.SelectSource(source.component))}
            >
              {t("sourceUse")}
            </button>
            {source.remote_available && (
              <button
                disabled={locked}
                onClick={() =>
                  run(async () => {
                    await api!.UpdateSource(source.component);
                    setNotice(t("sourceUpdateFinished"));
                  })
                }
              >
                {t("sourceUpdate")}
              </button>
            )}
            <button
              className="secondary"
              disabled={locked}
              onClick={() =>
                run(async () => {
                  const result = await api!.InstallSource(
                    language,
                    source.component,
                  );
                  if (result) setNotice(t("sourceUpdateFinished"));
                })
              }
            >
              {t("sourceOffline")}
            </button>
          </div>
        </section>
      ))}
      {locked && <p role="status">{t("sourceBusy")}</p>}
    </>
  );
}
