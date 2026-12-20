#!/usr/bin/env python3
"""Fail-closed R73 AOT input inventory; no build, execution, install or device access."""
import argparse,hashlib,json,pathlib,re,stat,sys
P=argparse.ArgumentParser();P.add_argument('--catalog',type=pathlib.Path,required=True);P.add_argument('--aot-dir',type=pathlib.Path,required=True);P.add_argument('--manifest',type=pathlib.Path,required=True);P.add_argument('--manifest-sha256',required=True);P.add_argument('--report',type=pathlib.Path,required=True);A=P.parse_args()
S=A.catalog.read_text();start=S.index('static let catalog:');end=S.find('\n    ]',start);expected=re.findall(r'build: AOJITBuild\(file: "(aot_[^"]+\.S)", buildId: "([0-9a-f]{40})", package: "([^"]+)"',S[start:end])
if len(expected)!=25 or len({x[0] for x in expected})!=25:raise SystemExit('catalog must contain 25 unique recorded image rows')
st=A.aot_dir.lstat()
if not stat.S_ISDIR(st.st_mode):raise SystemExit('AOT directory must be a real directory, not a symlink')
A.aot_dir=A.aot_dir.resolve(strict=True);byname={};issues=[];total=0
for name,bid,pkg in expected:
 q=A.aot_dir/name
 try:st=q.lstat()
 except FileNotFoundError:issues.append({'file':name,'error':'missing'});continue
 if not stat.S_ISREG(st.st_mode) or st.st_size<=0 or st.st_size>256*1024*1024:issues.append({'file':name,'error':'file-type-or-size'});continue
 with q.open('rb') as f:
  h=hashlib.sha256()
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
  f.seek(0);marker=f.read(65536)
 total+=st.st_size
 if b'ish_aot' not in marker:issues.append({'file':name,'error':'expected-AOT-markers-not-found'})
 byname[name]={'build_id':bid,'package':pkg,'size':st.st_size,'sha256':h.hexdigest()}
extras=[e.name for e in A.aot_dir.iterdir() if e.name.startswith('aot_') and e.suffix=='.S' and e.name not in {x[0] for x in expected}]
if extras:issues.append({'error':'unexpected-image-files','files':sorted(extras)})
try:
 mb=A.manifest.read_bytes()
 if hashlib.sha256(mb).hexdigest()!=A.manifest_sha256:raise ValueError('manifest pin mismatch')
 m=json.loads(mb);manifest_ok=True
 for name,bid,pkg in expected:
  r=m.get(name)
  if not r or r.get('sha256')!=byname.get(name,{}).get('sha256') or r.get('build_id')!=bid or r.get('package')!=pkg:issues.append({'file':name,'error':'manifest-mismatch'});manifest_ok=False
except Exception as e:issues.append({'error':'manifest-invalid-or-unpinned','detail':type(e).__name__});manifest_ok=False
result={'schema':'r73-aot-input-preflight-r1','catalog_rows':len(expected),'found':len(byname),'total_bytes':total,'manifest_verified':manifest_ok,'images':byname,'issues':issues,'pass':len(byname)==25 and total<=2*1024*1024*1024 and not issues,'device_access':False,'build_performed':False}
A.report.parent.mkdir(parents=True,exist_ok=True);A.report.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'pass':result['pass'],'catalog_rows':result['catalog_rows'],'found':result['found'],'manifest_verified':manifest_ok,'issue_count':len(issues)}));sys.exit(0 if result['pass'] else 2)
