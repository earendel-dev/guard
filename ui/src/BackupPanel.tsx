import { useState } from "react";
import { translate, type Language } from "./i18n";
export type BackupBackend = {
  PreserveBackup: (
    language: string,
    kind: string,
    consent: boolean,
  ) => Promise<string>;
  RestoreBackup: (language: string, consent: boolean) => Promise<string>;
};
export function BackupPanel({
  api,
  language,
  running,
  blocked,
}: {
  api?: BackupBackend;
  language: Language;
  running: boolean;
  blocked: boolean;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [kind, setKind] = useState("OPAQUE_BACKUP");
  const [owner, setOwner] = useState(false),
    [plaintext, setPlaintext] = useState(false);
  const [busy, setBusy] = useState(false),
    [operation, setOperation] = useState<"preserve" | "restore">("preserve"),
    [error, setError] = useState(""),
    [path, setPath] = useState("");
  async function run(restore: boolean) {
    setOperation(restore ? "restore" : "preserve");
    setBusy(true);
    setError("");
    setPath("");
    try {
      setPath(
        await (restore
          ? api!.RestoreBackup(language, plaintext)
          : api!.PreserveBackup(language, kind, owner)),
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel">
      <h2>{t("backupTitle")}</h2>
      <p>{t("backupHelp")}</p>
      <details>
        <summary>{t("backupRestoreGuide")}</summary>
        <ol>
          <li>{t("backupRestoreStep1")}</li>
          <li>{t("backupRestoreStep2")}</li>
          <li>{t("backupRestoreStep3")}</li>
        </ol>
      </details>
      <label>
        {t("backupKind")}{" "}
        <select
          value={kind}
          disabled={busy || running}
          onChange={(e) => setKind(e.target.value)}
        >
          <option value="OPAQUE_BACKUP">{t("backupOpaque")}</option>
          <option value="ANDROID_BACKUP">Android</option>
          <option value="IOS_BACKUP">iPhone / iPad</option>
          <option value="IOS_SYSDIAGNOSE">iOS sysdiagnose (.tar.gz)</option>
        </select>
      </label>
      <label className="check">
        <input
          type="checkbox"
          checked={owner}
          disabled={busy || running}
          onChange={(e) => setOwner(e.target.checked)}
        />
        {t("backupOwnerConsent")}
      </label>
      <button
        disabled={!owner || busy || running || blocked || !api?.PreserveBackup}
        onClick={() => run(false)}
      >
        {t("backupPreserve")}
      </button>
      <label className="check">
        <input
          type="checkbox"
          checked={plaintext}
          disabled={busy || running}
          onChange={(e) => setPlaintext(e.target.checked)}
        />
        {t("backupPlaintextConsent")}
      </label>
      <button
        disabled={!plaintext || busy || running || !api?.RestoreBackup}
        onClick={() => run(true)}
      >
        {t("backupRestore")}
      </button>
      {busy && (
        <p role="status">
          {t(operation === "restore" ? "backupRestoring" : "backupPreserving")}
        </p>
      )}
      {error && (
        <div role="alert" className="error">
          <p>
            {t(
              operation === "restore"
                ? "backupRestoreInterrupted"
                : "backupPreserveInterrupted",
            )}
          </p>
          <details>
            <summary>{t("backupErrorDetails")}</summary>
            <pre dir="auto">{error}</pre>
          </details>
        </div>
      )}
      {path && (
        <p role="status">
          {t("backupFinished")} <code dir="ltr">{path}</code>
        </p>
      )}
    </section>
  );
}
