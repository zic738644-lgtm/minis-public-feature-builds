"""Static regression for Python guest command paths in the R73 recorder."""
from pathlib import Path
import hashlib
import json
import tarfile

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "r5-driver-confirmed.py"
CANDIDATE = ROOT / "python-driver-r6-patchcheck/scripts/r73_record_driver.py"
APK = ROOT / "python3-3.12.16-r0.apk"
TARGETS = ROOT / "failed-run-verifier-source-r1/r73-aot-targets.json"
LOCK = ROOT / "r5-apk-lock.json"
BASE_SHA = "41bd14897247848f9f523bddff97dff16233d8a1d7249410307b51048f56c64b"
APK_SHA = "778f9105e454ebc60c3078a3ae59acfdd263615a6948090cb75b06ea088a7add"

def sha(path):
 h=hashlib.sha256()
 with path.open('rb') as stream:
  for block in iter(lambda:stream.read(1048576),b''):h.update(block)
 return h.hexdigest()

def load_driver(path):
 text=path.read_text()
 config=json.loads(TARGETS.read_text()); lock=json.loads(LOCK.read_text())
 ns={'json':json,'pathlib':__import__('pathlib'),'os':__import__('os'),'re':__import__('re')}
 # Extract only fixture(), avoiding driver side effects and host paths.
 start=text.index('\ndef fixture(row):')+1; end=text.index('\ndef check_fixture',start)
 code=text[start:end]
 exec(code,ns)
 def fixture(row):return ns['fixture'](row)
 return config,fixture

def main():
 if sha(BASE)!=BASE_SHA:raise SystemExit('BASE_DRIVER_SHA_MISMATCH')
 if sha(APK)!=APK_SHA:raise SystemExit('PYTHON_APK_SHA_MISMATCH')
 base_text=BASE.read_text();candidate_text=CANDIDATE.read_text()
 if candidate_text.count("['python3','/tmp/r73/")!=0:raise SystemExit('RELATIVE_PYTHON_GUEST_PATH_REMAINS')
 if candidate_text.count("['/usr/bin/python3','/tmp/r73/")!=5:raise SystemExit('EXPECTED_FIVE_ABSOLUTE_PYTHON_ROUTES')
 if base_text.count("['python3','/tmp/r73/")!=5:raise SystemExit('BASELINE_ROUTE_COUNT_CHANGED')
 before_config,before=load_driver(BASE);after_config,after=load_driver(CANDIDATE)
 rows=after_config['images']
 if len(rows)!=25 or len(before_config['images'])!=25:raise SystemExit('TARGET_COUNT_CHANGED')
 python_targets=0;changed=[]
 for row in rows:
  before_argv,before_marker=before(row);after_argv,after_marker=after(row)
  if before_marker!=after_marker:raise SystemExit('FIXTURE_MARKER_CHANGED:'+row['name'])
  if before_argv[1:]!=after_argv[1:]:raise SystemExit('FIXTURE_ARGUMENTS_CHANGED:'+row['name'])
  is_python=after_argv[1].endswith('python_stdlib.py') or after_argv[1].endswith('python_packages.py')
  if is_python:
   python_targets+=1
   if after_argv[0]!='/usr/bin/python3':raise SystemExit('PYTHON_ROUTE_NOT_ABSOLUTE:'+row['name'])
   if before_argv[0]!='python3':raise SystemExit('BASELINE_PYTHON_ROUTE_UNEXPECTED:'+row['name'])
   changed.append(row['name'])
  elif before_argv!=after_argv:raise SystemExit('NON_PYTHON_ROUTE_CHANGED:'+row['name'])
 if python_targets!=19:raise SystemExit('PYTHON_TARGET_COUNT_CHANGED')
 with tarfile.open(APK,'r:*') as archive:members={m.name.lstrip('./'):m for m in archive.getmembers()}
 py=members.get('usr/bin/python3');py312=members.get('usr/bin/python3.12')
 if py is None or not py.issym() or py.linkname!='python3.12':raise SystemExit('PYTHON3_SYMLINK_MISMATCH')
 if py312 is None or not py312.isfile():raise SystemExit('PYTHON312_EXECUTABLE_MISSING')
 print(json.dumps({'status':'PASS_STATIC_PYTHON_GUEST_PATH_REGRESSION','targets':25,'python_targets':python_targets,'changed_routes':changed,'apk_python_symlink':py.linkname,'candidate_sha256':sha(CANDIDATE)},sort_keys=True))
if __name__=='__main__':main()
