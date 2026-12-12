"""Exercise production main/run with subprocess mocked; never invoke Xcode or targets.
All fake outputs live under a temporary directory and are not Mach-O products.
"""
from pathlib import Path
from unittest.mock import patch
import contextlib,hashlib,importlib.util,io,json,subprocess,sys,tempfile

DRIVER=Path(__file__).with_name('build_inline2_validation.py')
CHECKS=[]

def need(ok,msg):
    if not ok:raise RuntimeError(msg)
    CHECKS.append(msg)

def load_driver():
    spec=importlib.util.spec_from_file_location('inline2_mocked_driver',DRIVER)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def exercise(case='positive'):
    m=load_driver();calls=[];capture=io.StringIO()
    with tempfile.TemporaryDirectory(prefix='inline2-driver-test-') as td:
        root=Path(td);out=root/'artifacts';sdk=root/'SDK path with spaces';sdk.mkdir()
        m.OUT=out;m.COMMANDS=[]
        def result(argv,rc=0,stdout=b'',stderr=b''):
            return subprocess.CompletedProcess(argv,rc,stdout,stderr)
        def mock_command(argv,**kwargs):
            calls.append(list(map(str,argv)))
            if argv==['xcodebuild','-version']:
                return result(argv,stdout=b'Xcode 15.4\nBuild version MOCK\n' if case=='wrong_xcode' else b'Xcode 16.4\nBuild version MOCK\n')
            if argv==['xcrun','--sdk','iphoneos','--show-sdk-version']:
                return result(argv,stdout=b'18.4\n' if case=='wrong_sdk' else b'18.5\n')
            if argv==['xcrun','--sdk','iphoneos','--show-sdk-path']:
                return result(argv,stdout=(str(root/'missing' if case=='missing_sdk_path' else sdk)+'\n').encode())
            if '-###' in argv:
                text='mock driver '+(' '.join(argv) if case!='missing_abi0_flag' else '')
                return result(argv,stderr=text.encode())
            if argv[:4]==['xcrun','--sdk','iphoneos','clang++']:
                if case=='compile_failure' and '-c' in argv:return result(argv,rc=1,stderr=b'mocked compile rejection')
                target=Path(argv[argv.index('-o')+1]);target.write_bytes(b'MOCK_NON_MACHO '+target.name.encode())
                if '-MF' in argv:Path(argv[argv.index('-MF')+1]).write_text('mock dependency\n')
                return result(argv)
            if argv[:2] in (['xcrun','otool'],['xcrun','nm']):return result(argv,stdout=b'MOCKED metadata only\n')
            if argv[:2]==['python3','-B']:
                image=Path(argv[3]);cfg=m.PRODUCTS[image.name];rows=[]
                for name,parent in cfg['classes'].items():
                    rows.append(dict(name=name,status='MATCH',raw='MOCK',fixup=dict(auth=1,key=2,addrDiv=1,diversity='0xb5ab',pointer_addend=0,bind=1,**{'import':dict(symbol='_OBJC_CLASS_$_'+parent,weak=False,addend=0)})))
                if case=='gate_reject':rows[0]['status']='REJECT'
                report=dict(status='STATIC_SUPERCLASS_SCHEMA_MATCH',sha256=m.file_sha(image),classes=rows)
                Path(argv[argv.index('--json')+1]).write_text(json.dumps(report))
                return result(argv,rc=1 if case=='gate_reject' else 0)
            raise RuntimeError('unexpected external command: '+repr(argv))
        error=None
        with patch.object(m.sys,'platform','darwin'),patch.object(m.subprocess,'run',mock_command),contextlib.redirect_stdout(capture):
            try:m.main()
            except RuntimeError as e:error=str(e)
        if case!='positive':
            need(error is not None,'reject '+case)
            need(not (out/'RESULT.json').exists(),'no success on '+case)
            return dict(case=case,rejected=True,mock_commands=len(calls),error=error)
        need(error is None,'production main returns with mocked tools')
        final=json.loads((out/'RESULT.json').read_text())
        need(final['status']=='PASS_TWO_ABI_PRODUCT_LINK_SUPERCLASS_SCHEMA_ONLY','mock full matrix reaches final receipt')
        need(set(final['variants'])=={'default','abi0'},'both ABI branches completed')
        need(len(calls)==42,'exact 42 mocked tool invocations')
        commands=json.loads((out/'COMMANDS.json').read_text())
        need(len(commands)==42,'all command receipts retained')
        need(all(Path(r['stdout_path']).is_file() and Path(r['stderr_path']).is_file() for r in commands),'receipt paths resolve to actual logs')
        need(all(hashlib.sha256(Path(r['stdout_path']).read_bytes()).hexdigest()==r['stdout_sha256'] and hashlib.sha256(Path(r['stderr_path']).read_bytes()).hexdigest()==r['stderr_sha256'] for r in commands),'receipt hashes match both log streams')
        cc=[c for c in calls if c[:4]==['xcrun','--sdk','iphoneos','clang++']]
        need(all(c[c.index('-isysroot')+1]==str(sdk) for c in cc),'SDK path with spaces preserved as one argv')
        links=[c for c in cc if '-bundle' in c or '-dynamiclib' in c]
        need(len(links)==4,'two product links per ABI')
        need(all('-lSystem' not in c and '-lc++' not in c and '-Wl,-fatal_warnings' in c for c in links),'strict links without duplicate implicit libraries')
        need(all('dynamic_lookup' not in ' '.join(c) for c in links),'no broad unresolved-symbol fallback')
        for c in links:
            if '-bundle' in c:need('-F' in c and c[c.index('-F')+1]==str(m.PREFERENCES_STUB.parent.parent),'bundle uses pinned standalone stub directory')
            else:need('-F' not in c and 'Preferences' not in c,'display link does not inherit private stub')
        link_inputs=json.loads((out/'LINK-INPUTS.json').read_text())
        need(link_inputs['preferences_stub_sha256']==m.PREFERENCES_STUB_SHA256 and link_inputs['declaration_only'] is True and link_inputs['runtime_resolution_verified'] is False,'evidence states stub identity and runtime limit')
        for v in ('default','abi0'):
            mode=json.loads((out/(v+'_ABI-MODE.json')).read_text())
            need(mode['explicit_abi0_requested']==(v=='abi0'),'requested ABI mode '+v)
        need(final['product_pass'] is False and final['runtime_PAC'] is False and final['device_load'] is False,'mock completion is not product or device PASS')
        return dict(case=case,mock_commands=len(calls),variants=['default','abi0'])

def main():
    rows=[exercise()]
    for c in ['wrong_xcode','wrong_sdk','missing_sdk_path','missing_abi0_flag','compile_failure','gate_reject']:rows.append(exercise(c))
    print(json.dumps(dict(status='PASS_LOCAL_MOCKED_PRODUCTION_MAIN_ONLY',optimization=sys.flags.optimize,checks=len(CHECKS),names=CHECKS,cases=rows,driver_sha256=hashlib.sha256(DRIVER.read_bytes()).hexdigest(),real_xcode_invocations=0,real_macho_generated=0,network_calls=0,device_operations=0,product_pass=False),indent=2))
if __name__=='__main__':main()
