import { useState } from "react";
import { translate, type Language } from "./i18n";
import { checkLabel, statusLabel } from "./status";
import { TimelineDisclosure, TimelineTable } from "./TimelineDisclosure";

type FileResult = {
  artifact: string;
  path?: string;
  sha256: string;
  status: string;
  reason?: string;
  reason_code?: string;
};

type ScannerFiles = { case_id: string; sha256: string; files: FileResult[] };
export type ScannerFilesLoader = (caseID: string, checkID: string, artifact: string) => Promise<ScannerFiles>;
export type ScannerFileCheck = { id: string; artifact: string; artifact_sha256: string };

export function ScannerFilesPanel({ caseID, checks, language, busy, load }: {
  caseID: string;
  checks: ScannerFileCheck[];
  language: Language;
  busy: boolean;
  load: ScannerFilesLoader;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [active, setActive] = useState("");
  const selected = checks.find((check) => check.id === active) ?? checks[0];
  if (!selected) return null;
  return (
    <TimelineDisclosure
      caseID={caseID}
      digest={selected.artifact_sha256}
      language={language}
      busy={busy}
      title={t("scannerFilesTitle")}
      load={(id) => load(id, selected.id, selected.artifact)}
      controls={checks.length > 1 ? (
        <p>
          <label>
            {t("module")}{" "}
            <select value={selected.id} onChange={(event) => setActive(event.target.value)}>
              {checks.map((check) => <option key={check.id} value={check.id}>{checkLabel(language, check.id)}</option>)}
            </select>
          </label>
        </p>
      ) : <p>{checkLabel(language, selected.id)}</p>}
      labels={{
        open: t("scannerFilesOpen"),
        close: t("scannerFilesClose"),
        loading: t("scannerFilesLoading"),
        error: t("scannerFilesError"),
        verified: t("scannerFilesVerified"),
      }}
    >
      {(result) => <ScannerFilesTable key={selected.id} result={result} language={language} />}
    </TimelineDisclosure>
  );
}

function ScannerFilesTable({ result, language }: { result: ScannerFiles; language: Language }) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const [search, setSearch] = useState("");
  const reason = (file: FileResult) => {
    switch (file.reason_code) {
      case "CLAMAV_BYTECODE_TIMEOUT": return t("scannerClamAVTimeout");
      case "CLAMAV_SCAN_TIMEOUT": return t("scannerClamAVScanTimeout");
      case "CLAMAV_SCAN_LIMIT": return t("scannerClamAVLimit");
      case "CLAMAV_MULTIPLE_LIMITS": return t("scannerClamAVMultiple");
      default: return file.reason || "";
    }
  };
  const keyword = search.trim().toLowerCase();
  const files = result.files.filter((item) =>
    item.artifact.toLowerCase().includes(keyword) || item.path?.toLowerCase().includes(keyword) ||
    statusLabel(language, item.status).toLowerCase().includes(keyword) ||
    reason(item).toLowerCase().includes(keyword) || item.reason_code?.toLowerCase().includes(keyword),
  );
  return (
    <>
      <label>
        {t("scannerFilesSearch")}{" "}
        <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} />
      </label>
      {files.length === 0 ? <p>{t("scannerFilesEmpty")}</p> : (
        <TimelineTable
          key={keyword}
          rows={files}
          title={t("scannerFilesTitle")}
          regionLabel={t("scannerFilesList")}
          headings={[t("scannerFile"), t("result")]}
          language={language}
          rowKey={(file) => file.artifact}
          renderRow={(file) => (
            <>
              <td>
                <bdi>{file.path || file.artifact}</bdi>
                <details>
                  <summary>{t("coverage")}</summary>
                  <small><bdi dir="ltr">{file.artifact}</bdi></small>
                  <small>SHA-256 <bdi dir="ltr">{file.sha256}</bdi></small>
                  {reason(file) && <small dir="auto">{reason(file)}</small>}
                </details>
              </td>
              <td>{statusLabel(language, file.status)}</td>
            </>
          )}
        />
      )}
    </>
  );
}
