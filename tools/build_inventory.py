"""Generate an SPDX source/dependency inventory and reproducible build provenance inputs."""
import datetime
import hashlib
import json
import pathlib
import subprocess

ROOT=pathlib.Path(__file__).resolve().parents[1]
VERSION=(ROOT/'VERSION').read_text().strip()


def main():
    """Record pinned packages without including ignored evidence or local configuration."""
    output=ROOT/'work/build-metadata'
    output.mkdir(parents=True,exist_ok=True)
    packages=[{'name':'guard','SPDXID':'SPDXRef-guard','versionInfo':VERSION,'downloadLocation':'https://github.com/earendel-dev/guard','filesAnalyzed':False,'licenseConcluded':'AGPL-3.0-only','licenseDeclared':'AGPL-3.0-only','copyrightText':'NOASSERTION'}]
    notices=[]
    for name in ['react','react-dom','scheduler']:
        license_path=ROOT/'ui/node_modules'/name/'LICENSE'
        if license_path.exists():notices.append(name+'\n'+license_path.read_text(encoding='utf-8'))
    lock=json.loads((ROOT/'ui/package-lock.json').read_text())
    for name,entry in lock['packages'].items():
        if not name or 'version' not in entry:
            continue
        identity='SPDXRef-npm-'+hashlib.sha256(name.encode()).hexdigest()[:16]
        actual=ROOT/'ui'/name/'package.json'
        local=json.loads(actual.read_text()) if actual.exists() else {}
        license_id=local.get('license',entry.get('license','NOASSERTION'))
        if not isinstance(license_id,str):license_id='NOASSERTION'
        package={'name':name.removeprefix('node_modules/'),'SPDXID':identity,'versionInfo':entry['version'],'downloadLocation':entry.get('resolved','NOASSERTION'),'filesAnalyzed':False,'licenseConcluded':'NOASSERTION','licenseDeclared':license_id,'copyrightText':'NOASSERTION'}
        packages.append(package)
    modules=subprocess.check_output(['go','list','-m','-json','all'],cwd=ROOT,text=True)
    decoder=json.JSONDecoder();index=0
    while index<len(modules):
        while index<len(modules) and modules[index].isspace():index+=1
        if index>=len(modules):break
        entry,index=decoder.raw_decode(modules,index)
        if entry.get('Main'):continue
        for filename in ['LICENSE','LICENSE.txt','LICENSE.md','COPYING','NOTICE']:
            license_path=pathlib.Path(entry.get('Dir',''))/filename
            if license_path.is_file():notices.append(entry['Path']+' '+entry.get('Version','')+'\n'+license_path.read_text(encoding='utf-8',errors='replace'))
        packages.append({'name':entry['Path'],'SPDXID':'SPDXRef-go-'+hashlib.sha256(entry['Path'].encode()).hexdigest()[:16],'versionInfo':entry.get('Version','unknown'),'downloadLocation':'https://'+entry['Path'],'filesAnalyzed':False,'licenseConcluded':'NOASSERTION','licenseDeclared':'NOASSERTION','copyrightText':'NOASSERTION'})
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    now=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')
    sbom={'spdxVersion':'SPDX-2.3','dataLicense':'CC0-1.0','SPDXID':'SPDXRef-DOCUMENT','name':'guard development source/dependency inventory','documentNamespace':'https://github.com/earendel-dev/guard/spdx/'+commit,'creationInfo':{'created':now,'creators':['Tool: guard build_inventory.py']},'packages':packages,'relationships':[{'spdxElementId':'SPDXRef-DOCUMENT','relationshipType':'DESCRIBES','relatedSpdxElement':'SPDXRef-guard'}]}
    (output/'SBOM.spdx.json').write_text(json.dumps(sbom,indent=2))
    (output/'THIRD_PARTY_NOTICES.txt').write_text('\n\n'.join(notices),encoding='utf-8')
    files=subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).split(b'\0')
    sources={name.decode():hashlib.sha256((ROOT/name.decode()).read_bytes()).hexdigest() for name in files if name and (ROOT/name.decode()).is_file()}
    provenance={'schema':1,'version':VERSION,'source_commit':commit,'source_tree_dirty':bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT)),'builder':'local Windows 11 + Ubuntu 24.04 WSL2; self-reported, not independent attestation','go':subprocess.check_output(['go','version'],text=True).strip(),'source_sha256':sources,'limitations':['Not a SLSA certification','Go transitive license conclusions remain NOASSERTION pending full review','Runtime distro packages are inventoried separately in the Live filesystem manifest']}
    (output/'provenance.json').write_text(json.dumps(provenance,indent=2))
    print(f'Generated SPDX inventory for {len(packages)} packages and provenance for {len(sources)} source files')


if __name__=='__main__':
    main()
