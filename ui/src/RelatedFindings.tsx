import type { CaseReport } from "./FullReport";
import { translate, type Language } from "./i18n";

type Finding = CaseReport["findings"][number];

// A shared input is a navigation aid, never an independent vote.
export function relatedFindings(rows: Finding[]) {
  const groups = new Map<string, Map<string, number[]>>();
  rows.forEach((row, index) => {
    const a = row.assessment;
    if (!a?.tool || !a.analysis_artifact || !a.artifact_sha256 ||
        !/^[a-f0-9]{64}$/.test(a.artifact_sha256)) return;
    const tools = groups.get(a.artifact_sha256) ?? new Map<string, number[]>();
    const indices = tools.get(a.tool) ?? [];
    indices.push(index + 1);
    tools.set(a.tool, indices);
    groups.set(a.artifact_sha256, tools);
  });
  return [...groups].filter(([, tools]) => tools.size > 1);
}

export function eventTimes(rows: Finding[], tools: Map<string,number[]>) {
  return Array.from(tools.values()).flat().flatMap(index => {
    const value = rows[index - 1]?.assessment?.output_reference?.reported_at;
    if (!value || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(value)) return [];
    const ms = Date.parse(value);
    return Number.isFinite(ms) ? [{ index, value, ms }] : [];
  }).sort((a,b) => a.ms - b.ms || a.index - b.index);
}

export function RelatedFindings({ report, language }: {report: CaseReport; language: Language}) {
  const groups = relatedFindings(report.findings);
  if (!groups.length) return null;
  return <details>
    <summary>{translate(language,"relatedEvidence")} ({groups.length})</summary>
    <p>{translate(language,"sharedWarning")}</p>
    {groups.map(([hash, tools]) => <div key={hash}>
      <bdi dir="ltr" style={{overflowWrap:"anywhere"}}>SHA-256 {hash}</bdi>
      <ul>{[...tools].map(([tool, indices]) =>
        <li key={tool}><bdi>{tool}</bdi> · <bdi dir="ltr">{indices.map(i=>"#"+i).join(", ")}</bdi></li>)}</ul>
      {eventTimes(report.findings, tools).map(({index, value}) =>
        <div key={index}>{translate(language,"findingReportedAt")} · <bdi dir="ltr">#{index} {value}</bdi></div>)}
    </div>)}
  </details>;
}
