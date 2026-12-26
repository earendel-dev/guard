import { expect, it } from "vitest";
import { eventTimes, relatedFindings } from "./RelatedFindings";
import type { CaseReport } from "./FullReport";
it("groups by verified digest, keeps every citation and rejects unbound rows",()=>{
 const row=(tool:string,h:string)=>({assessment:{tool,artifact_sha256:h,analysis_artifact:"x.json"}} as CaseReport["findings"][number]);
 const h="a".repeat(64);
 const groups=relatedFindings([row("a",h),row("a",h),row("b",""),row("b","b".repeat(64)),row("b",h)]);
 expect(groups.length).toBe(1);
 expect([...groups[0][1]]).toEqual([["a",[1,2]],["b",[5]]]);
});

it("orders source timestamps with zones only and keeps original references",()=>{
 const rows=["2026-01-01T08:00:00Z","2026-01-01T09:00:00+03:30","2026-01-01",""].map(reported_at =>
   ({assessment:{output_reference:{reported_at}}} as CaseReport["findings"][number]));
 expect(eventTimes(rows,new Map([["a",[1,3]],["b",[2,4]]])).map(t=>t.index)).toEqual([2,1]);
});
