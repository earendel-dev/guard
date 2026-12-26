import { useEffect, useState } from "react";
import { translate, type Language } from "./i18n";

type StagedUpdate = {
  version: string;
  sequence: string;
  manifest_sha256: string;
};

export type ApplicationUpdateBackend = {
  ApplicationUpdatesEnabled: () => Promise<boolean>;
  StageApplicationUpdate: (language: string) => Promise<StagedUpdate | null>;
  SelectApplicationUpdate: (sequence: string, digest: string) => Promise<void>;
};

export function ApplicationUpdates({
  api,
  language,
  running,
}: {
  api?: Partial<ApplicationUpdateBackend>;
  language: Language;
  running: boolean;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [enabled, setEnabled] = useState(false);
  const [review, setReview] = useState<StagedUpdate | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(false);

  useEffect(() => {
    let mounted = true;
    void api?.ApplicationUpdatesEnabled?.().then((allowed) => {
      if (mounted) setEnabled(allowed);
    }).catch(() => {
      if (mounted) setEnabled(false);
    });
    return () => { mounted = false; };
  }, [api]);

  const run = async (action: () => Promise<void>) => {
    if (busy || running) return;
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!enabled || !api?.StageApplicationUpdate || !api.SelectApplicationUpdate) return null;

  return (
    <section className="panel" aria-labelledby="application-updates-title">
      <h2 id="application-updates-title">{t("applicationUpdates")}</h2>
      <p>{t("applicationUpdatesHelp")}</p>
      <div className="actions">
        <button className="secondary" disabled={busy || running} onClick={() =>
          run(async () => {
            setReview(null);
            setSelected(false);
            setReview(await api.StageApplicationUpdate!(language));
          })
        }>{t("chooseApplicationUpdate")}</button>
        {review && (
          <button disabled={busy || running} onClick={() =>
            run(async () => {
              await api.SelectApplicationUpdate!(review.sequence, review.manifest_sha256);
              setReview(null);
              setSelected(true);
            })
          }>{t("applyApplicationUpdate")}</button>
        )}
      </div>
      {review && <p role="status">{t("applicationUpdateVerified")} <bdi>{review.version}</bdi></p>}
      {selected && <p role="status">{t("applicationUpdateSelected")}</p>}
      {error && <div className="error" role="alert"><p>{t("applicationUpdateFailed")}</p><bdi dir="auto">{error}</bdi></div>}
    </section>
  );
}
