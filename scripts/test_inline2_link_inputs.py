"""Local-only rejection tests for a single host-class link declaration."""
from pathlib import Path
from unittest.mock import patch
import hashlib,runpy,tempfile,json,sys,ast
D=Path(__file__).with_name('build_inline2_validation.py')
ns=runpy.run_path(str(D),run_name='test_link_stub_contract')
verify=ns['verify_sources']; g=verify.__globals__;checks=[]
def need(ok,msg):
 if not ok:raise RuntimeError(msg)
 checks.append(msg)
manifest=verify();stub=ns['PREFERENCES_STUB'].read_bytes()
need(manifest['preferences_link_stub_sha256']==ns['PREFERENCES_STUB_SHA256'],'exact stub SHA accepted')
need(hashlib.sha256(stub).hexdigest()=='bf80b6ddd0ff037ae036dadf100f0a86dcd2c20ba63bc75687dcdb38a78acac6','known standalone one-class stub')
with tempfile.TemporaryDirectory(prefix='inline2-link-inputs-') as td:
 p=Path(td)/'Preferences.tbd'
 for title,value in [('additional class',stub.replace(b'[ PSViewController ]',b'[ PSViewController, OtherClass ]')),('wrong framework path',stub.replace(b'Preferences.framework/Preferences',b'Fake.framework/Fake')),('wrong architecture',stub.replace(b'arm64e',b'arm64')),('appended unknown export',stub+b'exports: [ surprise ]\n'),('byte drift',stub.replace(b'current-version: 0',b'current-version: 1')),('missing stub',None)]:
  if value is None:
   if p.exists():p.unlink()
  else:p.write_bytes(value)
  with patch.dict(g,{'PREFERENCES_STUB':p}):
   try:verify()
   except (RuntimeError,OSError):checks.append('reject '+title)
   else:raise RuntimeError('mutated stub accepted: '+title)
text=D.read_text()
need("'-lSystem'" not in text and "'-lc++'" not in text,'no duplicate clang implicit libraries')
need('dynamic_lookup' not in text and "'-undefined'" not in text,'undefined-symbol checking not weakened')
need("str(PREFERENCES_STUB.parent.parent)" in text and "str(sdk/'System/Library/PrivateFrameworks')" not in text,'link searches explicit standalone stub only')
need("'-Wl,-fatal_warnings'" in text,'fatal linker warnings retained')
print(json.dumps({'status':'PASS_LOCAL_LINK_INPUT_CONTRACT_ONLY','optimization':sys.flags.optimize,'checks':len(checks),'names':checks,'driver_sha256':hashlib.sha256(D.read_bytes()).hexdigest(),'stub_sha256':hashlib.sha256(stub).hexdigest(),'real_xcode_invocations':0,'network_calls':0,'device_operations':0,'product_pass':False},indent=2))
