import { RelatedFindings } from "./RelatedFindings";
import { EvidenceScope, type IOCCoverage } from "./EvidenceScope";
import { SafetyNote } from "./SafetyNote";
import { memo, useRef } from "react";
import { translate, type Language, type TranslationKey } from "./i18n";
import { checkLabel, checkSummary, statusLabel, type AndroidQFPackageCoverage, type AndroidQFPathCoverage, type DiskImageFileCoverage, type RecordComparison, type ScannerCoverage, type StorageSpace } from "./status";
import {
  FindingCoverage,
  type FindingCoverageSummary,
} from "./FindingCoverage";
import {
  IntrusionTimelinePanel,
  type IntrusionTimelineLoader,
} from "./IntrusionTimelinePanel";
import {
  IOSSafariTimelinePanel,
  type IOSSafariTimelineLoader,
} from "./IOSSafariTimelinePanel";
import {
  IOSCrashContextPanel,
  type IOSCrashContextLoader,
} from "./IOSCrashContextPanel";
import { APKPackageCoveragePanel, type APKPackageCoverageLoader } from "./APKPackageCoveragePanel";
import { ScannerFilesPanel, type ScannerFileCheck, type ScannerFilesLoader } from "./ScannerFilesPanel";

const deviceLabels = new Map<string, TranslationKey>([
  ["manufacturer", "deviceManufacturer"],
  ["model", "deviceModel"],
  ["android", "deviceAndroidVersion"],
  ["security_patch", "deviceAndroidSecurityPatch"],
]);

const hostStatus = new Map<unknown, TranslationKey>([
  ["TAMPERING_SUSPECTED", "reportHostTampering"],
  ["DEGRADED", "reportHostDegraded"],
]);

export type CaseReport = {
  case_id: string;
  version?: string;
  started?: string;
  finished?: string;
  conclusion: string;
  high_risk: boolean;
  device: Record<string, string>;
  host: Record<string, unknown>;
  acquisition?: {
    method: string;
    read_only_consent?: boolean;
    side_effects: string;
    saved?: {
      format: string;
      owner_consent: boolean;
      inventory?: string;
      preserved_files: number;
      preserved_bytes: number;
      archive_bytes?: number;
      archive_entries?: number;
      archive_scope?: {
        ready: boolean;
        files: { path: string; preserved: boolean; skip_reason?: string }[];
      };
      original_sha256?: string;
      complete: boolean;
    };
  };
  checks: {
    id: string;
    status: string;
    reason: string;
    reason_code?: string;
    record_comparison?: RecordComparison;
    storage_space?: StorageSpace;
    scanner_coverage?: ScannerCoverage;
    hash_coverage?: {files:number; indicators:number; matches:number; revision:string; checked?:string};
    reference_coverage?: {paths:number;logs:number;patterns:number;matches:number;skipped:number;rejected:number};
    jar_rejected_api24_and_25?: number;
    jar_api26_api30?: [number, number];
    clamav_timing?: string;
    ioc_coverage?: IOCCoverage;
    indicator_date?: string;
    latest_indicator_date?: string;
    catalog_review_date?: string;
    catalog_matched_at?: string;
    catalog_collections?: number;
    disk_image_file_coverage?: DiskImageFileCoverage;
    androidqf_path_coverage?: AndroidQFPathCoverage;
    androidqf_package_coverage?: AndroidQFPackageCoverage;
    tool: string;
    artifact?: string;
    artifact_sha256?: string;
    started?: string;
    finished?: string;
  }[];
  finding_coverage?: FindingCoverageSummary;
  findings: {
    id: string;
    severity: string;
    title: string;
    detail: string;
    artifact: string;
    assessment?: {
      classification: string;
      match: string;
      tool: string;
      source?: string;
      source_version?: string;
      analysis_artifact: string;
      provenance_artifact?: string;
      artifact_sha256?: string;
      output_reference?: {
        source_path: string;
        source_line?: number;
        result_file: string;
        result_row: number;
        alert_row: number;
        reported_at?: string;
      };
      analyzed_at: string;
      acquired_at?: string;
      confidence_rationale: string;
      false_positive: string;
      next_step: string;
      corroboration?: {
        relation: string;
        artifact: string;
        artifact_sha256: string;
        analysis_artifact: string;
        acquired_at?: string;
      };
    };
  }[];
  limitations: string[];
};

/** Show every structured report row without filtering or interpreting evidence as HTML. */
export const FullReport = memo(function FullReport({
  report,
  language,
  locked,
  onExport,
  onExportAISummary,
  onDeletePhoneBackup,
  loadTimeline,
  loadSafariTimeline,
  loadCrashContext,
  loadAPKCoverage,
  loadScannerFiles,
  busy,
}: {
  report?: CaseReport;
  language: Language;
  locked: boolean;
  onExport?: () => void;
  onExportAISummary?: (caseID: string) => void;
  onDeletePhoneBackup?: (caseID: string) => void;
  loadTimeline?: IntrusionTimelineLoader;
  loadSafariTimeline?: IOSSafariTimelineLoader;
  loadCrashContext?: IOSCrashContextLoader;
  loadAPKCoverage?: APKPackageCoverageLoader;
  loadScannerFiles?: ScannerFilesLoader;
  busy: boolean;
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key);
  const apkCoverageDigest = report?.checks.find(
    (check) => check.id === "apk-package-coverage" && check.artifact === "apk.package-coverage.json" &&
      (check.status === "PARTIAL" || check.status === "COMPLETED"),
  )?.artifact_sha256;
  const crashDigest = report?.checks.find(
    (check) =>
      check.id === "ios-diagnostic-crash-body" &&
      check.status === "PARTIAL" &&
      check.artifact === "ios.diagnostic.inventory.json",
  )?.artifact_sha256;
  const saved = report?.acquisition?.saved;
  const scannerChecks: ScannerFileCheck[] = report?.checks.flatMap((check) =>
    check.scanner_coverage?.eligible && check.artifact && check.artifact_sha256 ?
      [{ id: check.id, artifact: check.artifact, artifact_sha256: check.artifact_sha256 }] : [],
  ) ?? [];
  const archiveScope = saved?.archive_scope;
  const reviewedZIP = saved?.archive_entries !== undefined && saved.archive_entries > 0 &&
    !!saved.original_sha256 && saved.preserved_files > 0 && archiveScope?.ready !== false;
  const timelineDigest = report?.checks.find(
    (check) =>
      check.id === "intrusion-network-timeline" &&
      check.status === "PARTIAL" &&
      check.artifact === "intrusion.timeline.json",
  )?.artifact_sha256;
  const safariDigest = report?.checks.find(
    (check) =>
      check.id === "ios-safari-timeline" &&
      check.status === "PARTIAL" &&
      check.artifact === "ios.safari.timeline.json",
  )?.artifact_sha256;
  const findingsHeading = useRef<HTMLHeadingElement>(null);
  const findingCount = Math.max(
    report?.findings.length ?? 0,
    report?.finding_coverage?.observed ?? 0,
  );
  return (
    <>
      <h1>{t("fullReport")}</h1>
      {onExport && <p className="lead">{t("reportExportHelp")}</p>}
      {!report ? (
        <section className="panel">
          <p>{t("reportUnavailable")}</p>
          <SafetyNote language={language} />
        </section>
      ) : (
        <>
          <section className="panel">
            <h2>{statusLabel(language, report.conclusion)}</h2>
            <code>{report.conclusion}</code>
            <p>{t("noVerdict")}</p>
            <SafetyNote language={language} checks={report?.checks} />
            <EvidenceScope checks={report.checks} language={language} />
            <RelatedFindings report={report} language={language} />
            {findingCount > 0 && (
              <button
                type="button"
                className="secondary report-finding-indicator"
                onClick={() => findingsHeading.current?.focus()}
              >
                {t("reportFindingsPresent")} <bdi>{findingCount}</bdi>
              </button>
            )}
            <dl>
              {[
                [t("reportCase"), report.case_id],
                [t("reportVersion"), report.version || "—"],
                [t("reportStarted"), report.started || "—"],
                [t("reportFinished"), report.finished || "—"],
              ].map(([label, value]) => (
                <div key={label}>
                  <dt>{label}</dt>
                  <dd>
                    <bdi dir="ltr">{value}</bdi>
                  </dd>
                </div>
              ))}
            </dl>
            {onExport && <button className="secondary" disabled={locked} onClick={onExport}>
              {t("export")}
            </button>}
            {onExportAISummary && (
              <button className="secondary" disabled={locked} onClick={() => onExportAISummary(report.case_id)}>
                {t("aiSummaryExport")}
              </button>
            )}
            {onDeletePhoneBackup && (saved?.format === "IOS_BACKUP" || saved?.format === "SAMSUNG_BACKUP") && (
              <button className="secondary" disabled={busy || locked} onClick={() => onDeletePhoneBackup(report.case_id)}>
                {t("backupDelete")}
              </button>
            )}
          </section>
          {timelineDigest && (
            <IntrusionTimelinePanel
              key={`${report.case_id}:${timelineDigest}`}
              caseID={report.case_id}
              digest={timelineDigest}
              language={language}
              load={loadTimeline}
              busy={busy}
            />
          )}
          {safariDigest && (
            <IOSSafariTimelinePanel
              key={`${report.case_id}:${safariDigest}`}
              caseID={report.case_id}
              digest={safariDigest}
              language={language}
              load={loadSafariTimeline}
              busy={busy}
            />
          )}
          {crashDigest && (
            <IOSCrashContextPanel
              key={`${report.case_id}:${crashDigest}`}
              caseID={report.case_id}
              digest={crashDigest}
              language={language}
              load={loadCrashContext}
              busy={busy}
            />
          )}
          {apkCoverageDigest && (
            <APKPackageCoveragePanel
              key={`${report.case_id}:${apkCoverageDigest}`}
              caseID={report.case_id} digest={apkCoverageDigest} language={language}
              load={loadAPKCoverage} busy={busy}
            />
          )}
          {loadScannerFiles && scannerChecks.length > 0 && (
            <ScannerFilesPanel
              key={report.case_id}
              caseID={report.case_id}
              checks={scannerChecks}
              language={language}
              busy={busy}
              load={loadScannerFiles}
            />
          )}
          <section className="panel">
            <h2>{t("deviceInfo")}</h2>
            <dl>
              {Object.entries(report.device).map(([key, value]) => {
                const label = deviceLabels.get(key);
                return (
                  <div key={key}>
                    <dt><bdi dir="auto">{label ? t(label) : key}</bdi></dt>
                    <dd><bdi dir="auto">{value}</bdi></dd>
                  </div>
                );
              })}
            </dl>
          </section>
          <section className="panel">
            <h2>{t("host")}</h2>
            <p>{t(hostStatus.get(report.host.trust) ?? "reportHostUnverified")}</p>
            <details>
              <summary>{t("hostRaw")}</summary>
              <pre dir="ltr">{JSON.stringify(report.host, null, 2)}</pre>
            </details>
          </section>
          {report.acquisition && (
            <section className="panel">
              <h2>{t("reportAcquisition")}</h2>
              <code>{statusLabel(language, report.acquisition.method)}</code>
              {report.acquisition.read_only_consent && (
                <p>{t("reportReadOnlyConsent")}</p>
              )}
              <p dir="auto">{report.acquisition.side_effects}</p>
              {saved?.owner_consent && <p>{t("reportSavedOwnerConsent")}</p>}
              {saved && (
                <dl>
                  <dt>{t("reportSourceFormat")}</dt>
                  <dd>
                    <code>{saved.format}</code>
                  </dd>
                  {saved.inventory && (
                    <>
                      <dt>{t("reportSavedCoverage")}</dt>
                      <dd>
                        {statusLabel(
                          language,
                          saved.complete ? "COMPLETED" : archiveScope?.ready ? "PARTIAL" : "INCOMPLETE",
                        )}
                      </dd>
                      <dt>{t("reportSavedFiles")}</dt>
                      <dd>{saved.preserved_files}</dd>
                      <dt>{t("reportSavedBytes")}</dt>
                      <dd>{saved.preserved_bytes}</dd>
                      <dt>{t("reportSavedInventory")}</dt>
                      <dd>
                        <code>{saved.inventory}</code>
                      </dd>
                    </>
                  )}
                  {saved.archive_bytes !== undefined && (
                    <>
                      <dt>{t("reportOriginalArchiveBytes")}</dt>
                      <dd>{saved.archive_bytes}</dd>
                    </>
                  )}
                  {saved.original_sha256 && (
                    <>
                      <dt>{t("reportOriginalHash")}</dt>
                      <dd>
                        <code>{saved.original_sha256}</code>
                      </dd>
                    </>
                  )}
                </dl>
              )}
              {reviewedZIP && saved?.archive_entries !== undefined && (
                <p>{t("reportIOSProjectedZIP")
                  .replace("{selected}", new Intl.NumberFormat(language).format(saved.preserved_files))
                  .replace("{total}", new Intl.NumberFormat(language).format(saved.archive_entries))}</p>
              )}
              {saved?.archive_bytes !== undefined && saved.original_sha256 && !saved.complete && !reviewedZIP && (
                <p>{t("reportOriginalZipRetained")}</p>
              )}
              {archiveScope && archiveScope.files.length > 0 && (
                <details>
                  <summary>{t("reportIOSArchiveDetails")}</summary>
                  <div className="table-wrap">
                    <table className="archive-scope-table">
                      <thead>
                        <tr>
                          <th scope="col">{t("reportIOSArchivePath")}</th>
                          <th scope="col">{t("result")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {archiveScope.files.map(({ path, preserved, skip_reason }) => (
                          <tr key={path}>
                            <td><bdi dir="ltr"><code>{path}</code></bdi></td>
                            <td>{preserved
                              ? t(archiveScope.ready ? "reportIOSArchiveReady" : "reportIOSArchiveRetained")
                              : skip_reason === "MEMBER_EXCEEDS_LIMIT" ? t("reportIOSArchiveMemberLimit")
                              : skip_reason === "ANALYSIS_BUDGET" ? t("reportIOSArchiveTotalLimit")
                              : skip_reason || t("reportIOSArchiveNotExtracted")}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </details>
              )}
              {saved?.archive_bytes !== undefined && saved.original_sha256 && (saved.format === "IOS_BACKUP" || saved.format === "IOS_FILESYSTEM") && (
                <p>{t("reportIOSZipRecovery")}</p>
              )}
            </section>
          )}
          <section className="panel">
            <h2>{t("coverage")}</h2>
            <p>{t("coverageText")}</p>
            <p>{t("reportOriginalTextNote")}</p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("module")}</th>
                    <th>{t("result")}</th>
                    <th>{t("reason")}</th>
                    <th>{t("reportTool")}</th>
                  </tr>
                </thead>
                <tbody>
                  {report.checks.map((check, index) => {
                    const summary = checkSummary(language, check);
                    return (
                    <tr key={`${check.id}-${index}`}>
                      <td>
                        <bdi dir="auto" title={check.id}>{checkLabel(language, check.id)}</bdi>
                        {check.artifact && (
                          <small>
                            {t("reportArtifact")}: <code>{check.artifact}</code>
                          </small>
                        )}
                        {check.artifact_sha256 && (
                          <small>
                            SHA-256 <code>{check.artifact_sha256}</code>
                          </small>
                        )}
                      </td>
                      <td>
                        {statusLabel(language, check.status)}
                        <small>{check.status}</small>
                        {(check.id === "clamav" || check.id.endsWith("-clamav")) &&
                          (check.status === "COMPLETED" || check.status === "PARTIAL") && (
                          <small>{t(check.clamav_timing === "EXTENDED" ? "clamAVExtendedMode" :
                            check.clamav_timing === "RETRY" ? "clamAVRetryMode" :
                            check.clamav_timing === "STANDARD" ? "clamAVStandardMode" : "clamAVUnknownMode")}</small>
                        )}
                      </td>
                      <td>
                        <span className="original-text" dir="auto">{summary}</span>
                        {check.jar_api26_api30 && (
                          <small>{t("jarPolicy")} · <bdi>{check.jar_api26_api30.join(" / ")}</bdi></small>
                        )}
                        {check.reason && check.reason !== summary && (
                          <details>
                            <summary>{t("checkTechnicalDetails")}</summary>
                            <div className="original-text" dir="auto">{check.reason}</div>
                          </details>
                        )}
                      </td>
                      <td>
                        <bdi dir="ltr">{check.tool}</bdi>
                        {check.started && (
                          <small>
                            {t("reportStarted")}{" "}
                            <bdi dir="ltr">{check.started}</bdi>
                          </small>
                        )}
                        {check.finished && (
                          <small>
                            {t("reportFinished")}{" "}
                            <bdi dir="ltr">{check.finished}</bdi>
                          </small>
                        )}
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
          <section className="panel">
            <h2 ref={findingsHeading} tabIndex={-1}>
              {t("findingsTitle")}
            </h2>
            <FindingCoverage
              coverage={report.finding_coverage}
              language={language}
              headingLevel={3}
            />
            {report.findings.length ? (
              report.findings.map((finding, index) => (
                <article key={`${finding.id}-${index}`}>
                  <bdi dir="ltr">#{index + 1}</bdi>
                  <h3 dir="auto" className="original-text">
                    {finding.title}
                  </h3>
                  {finding.artifact === "processes.txt" && (
                    <p>
                      <strong>{t("processSnapshotCaution")}</strong>
                    </p>
                  )}
                  <code>{finding.id}</code>
                  <p>
                    {t("reportSeverity")}:{" "}
                    <bdi dir="ltr">{finding.severity}</bdi>
                  </p>
                  <p className="original-text" dir="auto">
                    {finding.detail}
                  </p>
                  <p>
                    {t("reportArtifact")}: <code>{finding.artifact}</code>
                  </p>
                  {finding.assessment && (
                    <>
                      <dl>
                        {[
                          [
                            t("findingClassification"),
                            statusLabel(
                              language,
                              finding.assessment.classification,
                            ),
                          ],
                          [
                            t("findingMatch"),
                            statusLabel(language, finding.assessment.match),
                          ],
                          [t("reportTool"), finding.assessment.tool],
                          [
                            t("findingSource"),
                            [
                              finding.assessment.source,
                              finding.assessment.source_version,
                            ]
                              .filter(Boolean)
                              .join(" · "),
                          ],
                          [
                            t("findingAnalysisRecord"),
                            finding.assessment.analysis_artifact,
                          ],
                          [
                            t("findingProvenance"),
                            finding.assessment.provenance_artifact,
                          ],
                          ["SHA-256", finding.assessment.artifact_sha256],
                          [
                            t(finding.assessment.output_reference?.source_line ? "findingLogPath" : "findingBackupPath"),
                            finding.assessment.output_reference?.source_path,
                          ],
                          [
                            t("findingLogLine"),
                            finding.assessment.output_reference?.source_line,
                          ],
                          [
                            t("findingMVTResult"),
                            finding.assessment.output_reference &&
                              `${finding.assessment.output_reference.result_file} · ${finding.assessment.output_reference.result_row}`,
                          ],
                          [
                            t("findingMVTAlertRow"),
                            finding.assessment.output_reference?.alert_row,
                          ],
                          [
                            t("findingReportedAt"),
                            finding.assessment.output_reference?.reported_at,
                          ],
                          [
                            t("findingAcquiredAt"),
                            finding.assessment.acquired_at,
                          ],
                          [
                            t("findingAnalyzedAt"),
                            finding.assessment.analyzed_at,
                          ],
                          [
                            t("findingConfidence"),
                            finding.assessment.confidence_rationale,
                          ],
                          [
                            t("findingFalsePositive"),
                            finding.assessment.false_positive,
                          ],
                          [t("findingNextStep"), finding.assessment.next_step],
                        ]
                          .filter(([, value]) => value)
                          .map(([label, value]) => (
                            <div key={label}>
                              <dt>{label}</dt>
                              <dd>
                                <bdi dir="auto">{value}</bdi>
                              </dd>
                            </div>
                          ))}
                      </dl>
                      {finding.assessment.corroboration && (
                        <section>
                          <h4>{t("findingCorroboration")}</h4>
                          <p dir="auto">
                            {finding.assessment.corroboration.relation ===
                            "ANDROID_ACCESSIBILITY_PACKAGE_REFERENCE"
                              ? t("findingAccessibilityPackage")
                              : finding.assessment.corroboration.relation}
                          </p>
                          <dl>
                            {[
                              [
                                t("reportArtifact"),
                                finding.assessment.corroboration.artifact,
                              ],
                              [
                                "SHA-256",
                                finding.assessment.corroboration
                                  .artifact_sha256,
                              ],
                              [
                                t("findingAnalysisRecord"),
                                finding.assessment.corroboration
                                  .analysis_artifact,
                              ],
                              [
                                t("findingAcquiredAt"),
                                finding.assessment.corroboration.acquired_at,
                              ],
                            ]
                              .filter(([, value]) => value)
                              .map(([label, value]) => (
                                <div key={label}>
                                  <dt>{label}</dt>
                                  <dd>
                                    <bdi dir="auto">{value}</bdi>
                                  </dd>
                                </div>
                              ))}
                          </dl>
                        </section>
                      )}
                    </>
                  )}
                </article>
              ))
            ) : (
              <p>
                {t(
                  report.finding_coverage?.omitted
                    ? "findingSummaryNoRows"
                    : "noFindings",
                )}
              </p>
            )}
          </section>
          <section className="panel">
            <h2>{t("reportLimitations")}</h2>
            <ul className="report-limitations">
              {report.limitations.map((text, index) => (
                <li className="original-text" dir="auto" key={index}>
                  {text}
                </li>
              ))}
            </ul>
            <p>{t("reportIntegrityNote")}</p>
          </section>
        </>
      )}
    </>
  );
});
