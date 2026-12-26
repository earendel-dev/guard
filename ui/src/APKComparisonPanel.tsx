import { useRef, useState } from "react";
import { translate, type Language, type TranslationKey } from "./i18n";
import { statusLabel } from "./status";

type Source = {
  case_id: string;
  check_status: string;
  inventory_status: "AVAILABLE" | "NO_INVENTORY" | "LEGACY_PROFILE";
  inventory_sha256?: string;
  authenticated: number;
  preserved: number;
};

type Evidence = {
  artifact: string;
  sha256: string;
  manifest_sha256: string;
  long_version_code?: string;
  manifest_sdk?: ManifestSDK;
};

const manifestSDKLabels = {
  NOT_PRESENT: "apkSDKAbsent",
  INVALID: "apkSDKInvalid",
  PARTIAL: "apkSDKPartial",
} satisfies Record<string, TranslationKey>;

const manifestSDKFields = [
  ["min_sdk", "apkSDKMinimum"],
  ["target_sdk", "apkSDKTarget"],
  ["max_sdk", "apkSDKMaximum"],
] as const;

type ManifestSDKField = (typeof manifestSDKFields)[number][0];
type ManifestSDK = Partial<Record<ManifestSDKField, number>> & {
  status: "READ" | keyof typeof manifestSDKLabels;
  unresolved_fields?: ManifestSDKField[];
};

const rowLabels = {
  UNCHANGED: "apkCompareUnchanged",
  VERSION_INCREASED: "apkCompareHigher",
  VERSION_DECREASED: "apkCompareLower",
  SAME_VERSION_DIFFERENT_BYTES: "apkCompareRepacked",
  VERSION_UNKNOWN: "apkCompareUnknownVersion",
  BASELINE_ONLY: "apkCompareOnlyBaseline",
  COMPARISON_ONLY: "apkCompareOnlyComparison",
  AMBIGUOUS: "apkCompareAmbiguous",
} satisfies Record<string, TranslationKey>;

const signingLabels = {
  SAME_SIGNERS: "apkSigningSame",
  BASELINE_TO_COMPARISON: "apkSigningForward",
  COMPARISON_TO_BASELINE: "apkSigningReverse",
  DIFFERENT_SIGNERS: "apkSigningDifferent",
  DIVERGENT_LINEAGE: "apkSigningDiverged",
  UNVERIFIED: "apkSigningUnverified",
} satisfies Record<string, TranslationKey>;

type SignerEvidence = {
  scheme: string;
  certificates_sha256: string[];
  lineage_sha256?: string[];
};

type SigningRange = {
  min_sdk: number;
  max_sdk: number;
  preview?: boolean;
  status: keyof typeof signingLabels;
  baseline?: SignerEvidence;
  comparison?: SignerEvidence;
};

const stampLabels = {
  ...signingLabels,
  UNVERIFIED: "apkStampUnverified",
  ABSENT_BOTH: "apkStampAbsentBoth",
  BASELINE_ONLY: "apkStampBaselineOnly",
  COMPARISON_ONLY: "apkStampComparisonOnly",
  NO_SHARED_SCHEME: "apkStampNoSharedScheme",
  CONFLICTING_RECORDS: "apkStampConflict",
} satisfies Record<string, TranslationKey>;

const stampCoverageLabels = {
  VERIFIED: "apkStampVerified",
  PARTIAL: "reportStatusPartial",
  NOT_PRESENT: "apkStampAbsent",
  INVALID: "apkStampInvalid",
  UNSUPPORTED: "apkStampUnverified",
  NOT_ASSESSED: "apkStampUnverified",
} satisfies Record<string, TranslationKey>;

type StampEvidence = {
  status: keyof typeof stampCoverageLabels;
  certificate_sha256?: string;
  verified_schemes?: number[];
  lineage?: { certificate_sha256: string }[];
};

type StampComparison = {
  status: keyof typeof stampLabels;
  shared_schemes?: number[];
  baseline?: StampEvidence;
  comparison?: StampEvidence;
};

type Result = {
  baseline: Source;
  comparison: Source;
  rows: {
    package: string;
    split?: string;
    status: keyof typeof rowLabels;
    baseline: Evidence[] | null;
    comparison: Evidence[] | null;
    signing?: SigningRange[];
    source_stamp?: StampComparison;
  }[];
};

export type APKComparisonBackend = {
  CompareAPKVersions?: (
    language: Language,
    consent: boolean,
  ) => Promise<Result | null>;
};

const pageSize = 50;

function SourceSummary({
  source,
  title,
  language,
}: {
  source: Source;
  title: string;
  language: Language;
}) {
  const t = (key: TranslationKey) => translate(language, key);
  return (
    <li>
      <strong>{title}</strong> <bdi>{source.case_id}</bdi>
      <div>
        {t("apkCompareCoverage")}{" "}
        <bdi>
          {source.authenticated}/{source.preserved}
        </bdi>
        {" · "}
        {source.check_status === "NOT_RECORDED"
          ? t("reportStatusUnavailable")
          : statusLabel(language, source.check_status)}
      </div>
      {source.inventory_status === "NO_INVENTORY" && (
        <div>{t("apkCompareNoInventory")}</div>
      )}
      {source.inventory_status === "LEGACY_PROFILE" && (
        <div>{t("apkCompareLegacy")}</div>
      )}
      {source.inventory_sha256 && (
        <details>
          <summary>{t("apkCompareInventoryDigest")}</summary>
          <code dir="ltr">{source.inventory_sha256}</code>
        </details>
      )}
    </li>
  );
}

function EvidenceCell({
  evidence,
  language,
}: {
  evidence: Evidence[] | null;
  language: Language;
}) {
  if (!evidence?.length)
    return <td>{translate(language, "apkCompareUnobserved")}</td>;
  const variant = evidence.length === 1 ? evidence[0] : null;
  return (
    <td>
      {variant &&
        (variant.long_version_code ? (
          <bdi>{variant.long_version_code}</bdi>
        ) : (
          translate(language, "apkCompareUnknownVersion")
        ))}
      <details>
        <summary>
          {translate(language, "apkCompareEvidence")}{" "}
          {variant ? null : <bdi>({evidence.length})</bdi>}
        </summary>
        {evidence.map((item) => (
          <div key={item.sha256}>
            <bdi>{item.artifact}</bdi>
            {!variant && (
              <div>
                {item.long_version_code ? (
                  <bdi>{item.long_version_code}</bdi>
                ) : (
                  translate(language, "apkCompareUnknownVersion")
                )}
              </div>
            )}
            <small>
              APK SHA-256 <bdi>{item.sha256}</bdi>
            </small>
            <small>
              {translate(language, "apkCompareManifestDigest")}{" "}
              <bdi>{item.manifest_sha256}</bdi>
            </small>
            <ManifestSDKDetails sdk={item.manifest_sdk} language={language} />
          </div>
        ))}
      </details>
    </td>
  );
}

function ManifestSDKDetails({
  sdk,
  language,
}: {
  sdk?: ManifestSDK;
  language: Language;
}) {
  const t = (key: TranslationKey) => translate(language, key);
  const coverage =
    sdk?.status === "READ"
      ? null
      : sdk
        ? manifestSDKLabels[sdk.status]
        : "apkSDKUnassessed";
  return (
    <div className="apk-manifest-sdk">
      <small>
        <strong>{t("apkSDKTitle")}</strong>
        {coverage && <> · {t(coverage)}</>}
      </small>
      {(sdk?.status === "READ" || sdk?.status === "PARTIAL") &&
        manifestSDKFields.map(([field, label]) => (
          <small key={field}>
            {t(label)}{" "}
            {sdk[field] !== undefined ? (
              <bdi>{sdk[field]}</bdi>
            ) : (
              t(
                sdk.unresolved_fields?.includes(field)
                  ? "apkSDKUnresolved"
                  : "apkSDKUndeclared",
              )
            )}
          </small>
        ))}
    </div>
  );
}

function SigningSide({
  signer,
  side,
  language,
  coverage,
}: {
  signer?: SignerEvidence;
  side: "apkCompareBaseline" | "apkCompareComparison";
  language: Language;
  coverage?: TranslationKey;
}) {
  const t = (key: TranslationKey) => translate(language, key);
  return (
    <div>
      <strong>{t(side)}</strong> {coverage && t(coverage)}{" "}
      {signer ? (
        <>
          <bdi>{signer.scheme}</bdi>
          <small>
            {t("apkSigningCertificates")}
            {signer.certificates_sha256.map((digest) => (
              <code key={digest} dir="ltr">
                {digest}
              </code>
            ))}
          </small>
          {signer.lineage_sha256 && (
            <>
              <small>{t("apkSigningLineage")}</small>
              <ol>
                {signer.lineage_sha256.map((digest) => (
                  <li key={digest}>
                    <code dir="ltr">{digest}</code>
                  </li>
                ))}
              </ol>
            </>
          )}
        </>
      ) : (
        !coverage && <small>{t("apkSigningUnavailable")}</small>
      )}
    </div>
  );
}

function stampSchemes(schemes: number[]) {
  return schemes.map((scheme) => (scheme === 3 ? "v3.0" : "v2")).join(" / ");
}

function SourceStampComparison({
  stamp,
  language,
}: {
  stamp: StampComparison;
  language: Language;
}) {
  const t = (key: TranslationKey) => translate(language, key);
  return (
    <details className="apk-stamp">
      <summary>
        <strong>{t("apkStampTitle")}</strong> · {t(stampLabels[stamp.status])}
      </summary>
      {stamp.shared_schemes && (
        <small>
          {t("apkStampSharedSchemes")}{" "}
          <bdi>{stampSchemes(stamp.shared_schemes)}</bdi>
        </small>
      )}
      {(["baseline", "comparison"] as const).map((side) => {
        const evidence = stamp[side];
        return (
          <SigningSide
            key={side}
            side={
              side === "baseline"
                ? "apkCompareBaseline"
                : "apkCompareComparison"
            }
            language={language}
            coverage={
              evidence
                ? stampCoverageLabels[evidence.status]
                : "reportStatusUnavailable"
            }
            signer={
              evidence?.certificate_sha256 && evidence.verified_schemes
                ? {
                    scheme: stampSchemes(evidence.verified_schemes),
                    certificates_sha256: [evidence.certificate_sha256],
                    lineage_sha256: evidence.lineage?.map(
                      (member) => member.certificate_sha256,
                    ),
                  }
                : undefined
            }
          />
        );
      })}
    </details>
  );
}

function SigningComparison({
  ranges,
  language,
}: {
  ranges: SigningRange[];
  language: Language;
}) {
  return (
    <ul className="apk-signing">
      {ranges.map(
        ({ min_sdk, max_sdk, preview, status, baseline, comparison }) => (
          <li key={`${min_sdk}/${Boolean(preview)}`}>
            <bdi dir="ltr">
              Android SDK {min_sdk}
              {max_sdk === 0x7fffffff
                ? "+"
                : max_sdk > min_sdk
                  ? `–${max_sdk}`
                  : ""}
            </bdi>
            {preview && <> ({translate(language, "apkSigningPreview")})</>}
            {" · "}
            {translate(language, signingLabels[status])}
            {(baseline || comparison) && (
              <details>
                <summary>{translate(language, "apkSigningEvidence")}</summary>
                <SigningSide
                  signer={baseline}
                  side="apkCompareBaseline"
                  language={language}
                />
                <SigningSide
                  signer={comparison}
                  side="apkCompareComparison"
                  language={language}
                />
              </details>
            )}
          </li>
        ),
      )}
    </ul>
  );
}

export function APKComparisonPanel({
  api,
  language,
  busy,
  consent,
  onBusy,
}: {
  api?: APKComparisonBackend;
  language: Language;
  busy: boolean;
  consent: boolean;
  onBusy: (busy: boolean) => void;
}) {
  const pending = useRef(false);
  const [result, setResult] = useState<Result | null>(null);
  const [page, setPage] = useState(0);
  const [message, setMessage] = useState<TranslationKey | null>(null);
  const [failed, setFailed] = useState(false);
  const t = (key: TranslationKey) => translate(language, key);
  async function compare() {
    if (!api?.CompareAPKVersions || busy || pending.current || !consent) return;
    pending.current = true;
    onBusy(true);
    setMessage("apkCompareWorking");
    setFailed(false);
    setResult(null);
    setPage(0);
    try {
      const compared = await api.CompareAPKVersions(language, consent);
      setResult(compared);
      setMessage(compared ? "apkCompareDone" : "apkCompareCancelled");
    } catch {
      setFailed(true);
      setMessage("apkCompareError");
    } finally {
      pending.current = false;
      onBusy(false);
    }
  }
  const offset = page * pageSize;
  return (
    <section className="panel" aria-labelledby="apk-compare-title">
      <h2 id="apk-compare-title">{t("apkCompareTitle")}</h2>
      <p>{t("apkCompareHelp")}</p>
      <button
        disabled={busy || !consent || !api?.CompareAPKVersions}
        onClick={compare}
      >
        {t("apkCompareStart")}
      </button>
      {message && <p role={failed ? "alert" : "status"}>{t(message)}</p>}
      {result && (
        <>
          <ul>
            <SourceSummary
              source={result.baseline}
              title={t("apkCompareBaseline")}
              language={language}
            />
            <SourceSummary
              source={result.comparison}
              title={t("apkCompareComparison")}
              language={language}
            />
          </ul>
          {result.rows.length === 0 ? (
            <p>{t("apkCompareEmpty")}</p>
          ) : (
            <div className="table-wrap">
              <table aria-label={t("apkCompareTitle")}>
                <thead>
                  <tr>
                    <th scope="col">{t("apkComparePackage")}</th>
                    <th scope="col">{t("apkCompareBaseline")}</th>
                    <th scope="col">{t("apkCompareComparison")}</th>
                    <th scope="col">{t("apkCompareResult")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.rows.slice(offset, offset + pageSize).map((row) => (
                    <tr key={`${row.package}/${row.split ?? ""}`}>
                      <td>
                        <bdi>{row.package}</bdi>
                        <small>
                          {row.split ? (
                            <bdi>{row.split}</bdi>
                          ) : (
                            t("apkCompareBase")
                          )}
                        </small>
                      </td>
                      <EvidenceCell
                        evidence={row.baseline}
                        language={language}
                      />
                      <EvidenceCell
                        evidence={row.comparison}
                        language={language}
                      />
                      <td>
                        {t(rowLabels[row.status])}
                        {!!row.signing?.length && (
                          <SigningComparison
                            ranges={row.signing}
                            language={language}
                          />
                        )}
                        {row.source_stamp && (
                          <SourceStampComparison
                            stamp={row.source_stamp}
                            language={language}
                          />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {result.rows.length > pageSize && (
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
                  {offset + 1}–{Math.min(offset + pageSize, result.rows.length)}{" "}
                  / {result.rows.length}
                </bdi>
              </span>
              <button
                className="secondary"
                disabled={offset + pageSize >= result.rows.length}
                onClick={() => setPage(page + 1)}
              >
                {t("apkCompareNext")}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
