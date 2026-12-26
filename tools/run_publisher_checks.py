"""Unprivileged maintainer queue. Never sign or publish a network response."""
import os,sys,fcntl,json,hashlib,tempfile,resource
from pathlib import Path
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_AS,(768<<20,768<<20))
if __name__ != "__main__":
    raise ImportError("publisher CLI only")
if len(sys.argv) != 2:
    raise SystemExit("expected a private queue directory")
root=Path(sys.argv[1]).absolute()
root.mkdir(mode=0o700,exist_ok=True)
if root.resolve()!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
    raise SystemExit("unsafe publisher workspace")
tools=Path(__file__).resolve().parent
os.chdir(root)
sys.path.insert(0,str(tools))
import prepare_mobile_candidate as prep
import guard_wsl_engine_maintenance as maint
import publisher_policy as policy
import prepare_research_hashes as research

lock=(root/'queue.lock').open('a')
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
queue=root/'queue'
queue.mkdir(mode=0o700,exist_ok=True)
if queue.is_symlink() or queue.resolve()!=queue: raise RuntimeError("invalid destination")
with tempfile.TemporaryDirectory(dir=root) as tmp:
    output=Path(tmp)/'draft'
    official=maint.official_versions()
    research_status=research.queue_updates(root,official,maint.RULE_BASELINES)
    engines=policy.engine_decisions(maint,official)
    status=prep.collect(output)
    status["engines"]=engines
    status["research_hashes"]=research_status
    status["admission"]=policy.mobile_decision(output,status)
    status.update(policy.rule_changes(maint.RULE_BASELINES, official))
    # package.json includes the observation time. Queue by content instead.
    draft=json.loads((output/'review-draft.json').read_bytes())
    identity={"inputs":[row["sha256"] for row in draft["collections"]],
              "exports":{k:v for k,v in status["digests"].items() if k!="package.json"},
              "admission":status["admission"]}
    key=hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()
    dest=queue/key
    if not dest.exists():
        if len(list(queue.iterdir()))>=12: raise RuntimeError('review queue full')
        output.rename(dest)
    if dest.is_symlink() or dest.resolve()!=dest:
        raise RuntimeError("invalid queue item")
    stored=json.loads((dest/"report.json").read_bytes())
    for name in status["digests"]:
        file=dest/name
        if file.resolve()!=file or hashlib.sha256(file.read_bytes()).hexdigest()!=stored["digests"][name]:
            raise RuntimeError("queued file changed")
    status["digests"]=stored["digests"]
    status["queued_at"]=stored["checked_utc"]
    status['queue_id']=key
    status['review_due']=status['admission']=='REVIEW_REQUIRED' or bool(status['rules_changed'])
    remaining=prep.utc_time(status['previous_expiry'])-prep.utc_time(status['checked_utc'])
    status['renewal_due']=remaining.days<8
    note=Path(tmp)/'latest.json'
    note.write_text(json.dumps(status,indent=2))
    os.replace(note,root/'latest.json')
