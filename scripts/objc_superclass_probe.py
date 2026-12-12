"""Build a fresh generic metadata fixture on Xcode; never load or run its output."""
from pathlib import Path
import hashlib,json,os,platform,subprocess,sys,time
ROOT=Path(__file__).resolve().parent.parent
OUT=ROOT/'artifacts/objc-superclass-pac'
SOURCE=ROOT/'fixtures/objc-superclass-pac/MetadataProbe.m'
GATE=ROOT/'scripts/check_objc_superclass.py'
EXPECTED=('MetadataProbeBase','MetadataProbeChild')
COMMANDS=[]
def need(ok,message):
    if not ok:raise RuntimeError(message)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def save(name,value):
    (OUT/name).write_text(json.dumps(value,indent=2)+'\n')
def run(name,argv,timeout=120,accept=(0,)):
    start=time.monotonic()
    with (OUT/(name+'.stdout')).open('xb') as stdout,(OUT/(name+'.stderr')).open('xb') as stderr:
        result=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=timeout,check=False)
    row=dict(name=name,argv=[str(x) for x in argv],rc=result.returncode,elapsed_seconds=time.monotonic()-start)
    COMMANDS.append(row);save('COMMANDS.json',COMMANDS)
    for stream in ('stdout','stderr'):
        p=OUT/(name+'.'+stream);need(p.stat().st_size<=2097152,'unexpected tool output size')
    need(result.returncode in accept,name+' failed, rc='+str(result.returncode))
    return row

def validate_fixture_report(report):
    """Require the declared two-class inheritance, not merely an exit-code match."""
    need(report.get('status')=='STATIC_SUPERCLASS_SCHEMA_MATCH','fixture schema report rejected')
    rows=report.get('classes')
    need(isinstance(rows,list) and len(rows)==2,'fixture requires exactly two class rows')
    need(all(isinstance(row,dict) for row in rows),'invalid class row')
    by_name={row.get('name'):row for row in rows}
    need(set(by_name)==set(EXPECTED),'fixture class set differs')
    for name in EXPECTED:
        row=by_name[name];fix=row.get('fixup',{})
        need(row.get('status')=='MATCH','fixture superclass must be non-NULL MATCH: '+name)
        need(isinstance(fix,dict) and all(fix.get(k)==v for k,v in
             {'auth':1,'key':2,'addrDiv':1,'diversity':'0xb5ab'}.items()),'fixture auth schema differs: '+name)
        need(fix.get('pointer_addend',0)==0,'nonzero pointer addend: '+name)
        if fix.get('bind')==1:
            imp=fix.get('import',{})
            need(isinstance(imp,dict) and imp.get('addend')==0 and imp.get('weak') is False,'fixture import addend/weak binding: '+name)
        else:
            need(fix.get('bind')==0,'invalid superclass binding kind: '+name)
    base=by_name[EXPECTED[0]];child=by_name[EXPECTED[1]]
    bf=base['fixup'];cf=child['fixup']
    need(bf.get('bind')==1 and bf['import'].get('symbol')=='_OBJC_CLASS_$_NSObject','Base must bind NSObject')
    ordinal=bf['import'].get('library_ordinal')
    need(type(ordinal) is int and ordinal>0,'NSObject requires a concrete imported library')
    if cf.get('bind')==1:
        need(cf['import'].get('symbol')=='_OBJC_CLASS_$_MetadataProbeBase' and
             cf['import'].get('library_ordinal')==0,'Child must bind Base in this image')
        relationship='self_bind'
    else:
        need(cf.get('target')==base.get('class_va') and bool(base.get('class_va')),'Child must rebase to Base class')
        relationship='local_rebase'
    return dict(nonnull_matches=2,base_superclass='NSObject',child_superclass=EXPECTED[0],child_representation=relationship,zero_addends=True)


def main():
    need(sys.platform=='darwin','Apple Xcode runner required; no alternative toolchain fallback')
    need(not OUT.exists(),'output directory already exists; do not mix attempts')
    OUT.mkdir(parents=True)
    try:
        need(SOURCE.is_file() and GATE.is_file(),'fixture or checker missing')
        provenance=dict(schema=1,scope='GENERIC_FIXTURE_BUILD_AND_SUPERCLASS_SCHEMA_ONLY',platform=platform.platform(),python=sys.version,developer_dir=os.environ.get('DEVELOPER_DIR'),git_revision=os.environ.get('GITHUB_SHA'),run_id=os.environ.get('GITHUB_RUN_ID'),run_attempt=os.environ.get('GITHUB_RUN_ATTEMPT'),source_sha256=sha(SOURCE),checker_sha256=sha(GATE),target_execution=0,device_operations=0,signing_tools_invoked=0,product_pass=False)
        save('PROVENANCE.json',provenance)
        run('xcode-version',['xcodebuild','-version'])
        run('compiler-version',['xcrun','--sdk','iphoneos','clang++','--version'])
        run('sdk-path',['xcrun','--sdk','iphoneos','--show-sdk-path'])
        run('sdk-version',['xcrun','--sdk','iphoneos','--show-sdk-version'])
        sdk=(OUT/'sdk-path.stdout').read_text().strip()
        need(Path(sdk).is_dir(),'invalid iPhoneOS SDK path')
        compile_base=['xcrun','--sdk','iphoneos','clang++','--target=arm64e-apple-ios16.0','-isysroot',sdk,'-x','objective-c++','-std=c++17','-stdlib=libc++','-fobjc-arc','-fblocks','-fno-modules','-O2','-Wall','-Wextra','-Werror']
        obj=OUT/'MetadataProbe.arm64e.o'
        run('effective-driver',compile_base+['-###','-c',str(SOURCE),'-o',str(obj)])
        run('object',compile_base+['-c',str(SOURCE),'-o',str(obj)])
        run('llvm-ir',compile_base+['-S','-emit-llvm',str(SOURCE),'-o',str(OUT/'MetadataProbe.ll')])
        results={}
        for name,kind in [('MetadataProbe.dylib','-dynamiclib'),('MetadataProbe.bundle','-bundle')]:
            image=OUT/name
            argv=['xcrun','--sdk','iphoneos','clang++','--target=arm64e-apple-ios16.0','-isysroot',sdk,kind,str(obj),'-framework','Foundation','-Wl,-fixup_chains','-Wl,-no_adhoc_codesign','-Wl,-fatal_warnings']
            if kind=='-dynamiclib':argv+=['-Wl,-install_name,@rpath/MetadataProbe.dylib']
            argv+=['-o',str(image)]
            run(name+'-link',argv)
            run(name+'-headers',['xcrun','otool','-hv','-l',str(image)])
            run(name+'-imports',['xcrun','nm','-u',str(image)])
            check=[sys.executable,'-B',str(GATE),str(image),'--json',str(OUT/(name+'-schema.json'))]
            for klass in EXPECTED:check+=['--expect-class',klass]
            row=run(name+'-check',check,accept=(0,1,2))
            contract=None;contract_error=None
            if row['rc']==0:
                try:
                    contract=validate_fixture_report(json.loads((OUT/(name+'-schema.json')).read_text()))
                except (RuntimeError,ValueError,TypeError,KeyError) as error:
                    contract_error=type(error).__name__+': '+str(error)
            results[name]=dict(bytes=image.stat().st_size,sha256=sha(image),gate_rc=row['rc'],fixture_contract=contract,fixture_contract_error=contract_error)
        need(sha(SOURCE)==provenance['source_sha256'] and sha(GATE)==provenance['checker_sha256'],'inputs changed')
        passed=all(x['gate_rc']==0 and x['fixture_contract'] is not None for x in results.values())
        save('RESULT.json',dict(status='PASS_FIXTURE_SUPERCLASS_SCHEMA_ONLY' if passed else 'REJECTED_FIXTURE_SUPERCLASS_SCHEMA',products=results,source_sha256=sha(SOURCE),checker_sha256=sha(GATE),target_execution=0,product_pass=False,limitations=['Only superclass schema is checked, not isa/data_bits or runtime authentication.','No project binary, package, kernel trust or device feature is validated.']))
        need(passed,'compiler output failed superclass schema gate; preserve evidence, no package')
    except BaseException as error:
        save('FAILURE.json',dict(error=type(error).__name__,detail=str(error),target_execution=0,product_pass=False))
        raise
    finally:
        files={p.name:dict(bytes=p.stat().st_size,sha256=sha(p)) for p in sorted(OUT.iterdir()) if p.is_file() and p.name!='SHA256.json'}
        save('SHA256.json',files)
if __name__=='__main__':main()
