import { useState } from "react";
import { translate, type Language, type TranslationKey } from "./i18n";

export type PendingRecoveryResult = { path: string; recovered: number; skipped: number };

export function RecoveryPanel({
  api,
  language,
  running,
}: {
  api?: {
    RecoverCase: (language: string, consent: boolean) => Promise<string>;
    RecoverPendingCase?: (language: string, consent: boolean) => Promise<PendingRecoveryResult>;
    PreserveInterruptedCase?: (language: string, consent: boolean) => Promise<string>;
  };
  language: Language;
  running: boolean;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [consent, setConsent] = useState(false),
    [pendingConsent, setPendingConsent] = useState(false),
    [encryptedConsent, setEncryptedConsent] = useState(false),
    [busy, setBusy] = useState<"complete" | "pending" | "encrypted" | null>(null),
    [error, setError] = useState<{ title: TranslationKey; detail: string } | null>(null),
    [path, setPath] = useState(""),
    [encryptedPath, setEncryptedPath] = useState(""),
    [pendingResult, setPendingResult] = useState<PendingRecoveryResult | null>(null);

  async function recover(kind: "complete" | "pending" | "encrypted") {
    if (!api || busy || running) return;
    setBusy(kind);
    setError(null);
    setPath("");
    setEncryptedPath("");
    setPendingResult(null);
    try {
      if (kind === "complete") {
        setPath(await api.RecoverCase(language, consent));
      } else if (kind === "encrypted") {
        setEncryptedPath(await api.PreserveInterruptedCase?.(language, encryptedConsent) ?? "");
      } else {
        const result = await api.RecoverPendingCase?.(language, pendingConsent);
        if (result?.path) setPendingResult(result);
      }
    } catch (e) {
      setError({ title: kind === "encrypted" ? "encryptedRecoveryFailed" : "actionRecoveryFailed", detail: String(e) });
    } finally {
      setBusy(null);
    }
  }
  return (
    <section className="panel">
      <h2>{t("recoveryTitle")}</h2>
      <p>{t("recoveryWarning")}</p>
      <label className="check">
        <input
          type="checkbox"
          checked={consent}
          disabled={Boolean(busy) || running}
          onChange={(e) => setConsent(e.target.checked)}
        />
        {t("recoveryConsent")}
      </label>
      <button
        disabled={!consent || Boolean(busy) || running || !api?.RecoverCase}
        onClick={() => recover("complete")}
      >
        {t("recoveryTitle")}
      </button>
      {(api?.RecoverPendingCase || api?.PreserveInterruptedCase) && (
        <details>
          <summary>{t("pendingRecoveryTitle")}</summary>
          {api.PreserveInterruptedCase && (
            <div>
              <label className="check">
                <input type="checkbox" checked={encryptedConsent} disabled={Boolean(busy) || running}
                  onChange={(event) => setEncryptedConsent(event.target.checked)} />
                {t("encryptedRecoveryConsent")}
              </label>
              <button disabled={!encryptedConsent || Boolean(busy) || running} onClick={() => recover("encrypted")}>
                {t("encryptedRecoveryAction")}
              </button>
            </div>
          )}
          {api.RecoverPendingCase && (
            <div>
              <p>{t("pendingRecoveryWarning")}</p>
              <label className="check">
                <input type="checkbox" checked={pendingConsent} disabled={Boolean(busy) || running}
                  onChange={(event) => setPendingConsent(event.target.checked)} />
                {t("pendingRecoveryConsent")}
              </label>
              <button disabled={!pendingConsent || Boolean(busy) || running} onClick={() => recover("pending")}>
                {t("pendingRecoveryAction")}
              </button>
            </div>
          )}
        </details>
      )}
      {busy && <p role="status">{t(busy === "encrypted" ? "encryptedRecoveryPreparing" : busy === "pending" ? "pendingRecoveryPreparing" : "recoveryPreparing")}</p>}
      {error && (
        <div className="error" role="alert">
          <p>{t(error.title)}</p>
          <bdi dir="auto">{error.detail}</bdi>
        </div>
      )}
      {path && (
        <p role="status">
          {t("recoveryFinished")} <code dir="ltr">{path}</code>
        </p>
      )}
      {encryptedPath && <p role="status">{t("encryptedRecoveryFinished")} <code dir="ltr">{encryptedPath}</code></p>}
      {pendingResult && (
        <div role="status">
          <p>{t("pendingRecoveryFinished")} <code dir="ltr">{pendingResult.path}</code></p>
          <dl>
            <dt>{t("pendingRecoveryFiles")}</dt>
            <dd>{pendingResult.recovered}</dd>
            <dt>{t("pendingRecoverySkipped")}</dt>
            <dd>{pendingResult.skipped}</dd>
          </dl>
        </div>
      )}
    </section>
  );
}
