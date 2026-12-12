"""Compile approved inline2 sources twice and gate PAC metadata; never sign/run.
Default ABI (no ABI-version flag) vs explicit ABI 0 are independent builds.
"""
from pathlib import Path
import hashlib,json,os,platform,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'product-src';MAN=SRC/'SOURCE-MANIFEST.json';GATE=ROOT/'scripts/check_objc_superclass.py'
PREFERENCES_STUB=ROOT/'link-stubs/Preferences.framework/Preferences.tbd'
PREFERENCES_STUB_SHA256='bf80b6ddd0ff037ae036dadf100f0a86dcd2c20ba63bc75687dcdb38a78acac6'
OUT=ROOT/'artifacts/inline2-product-validation'
PRODUCTS={
 'InsulationInline120Prefs.bundle':{
  'kind':'-bundle','objects':['entry','row'],
  'frameworks':['Foundation','CoreFoundation','UIKit','CoreGraphics','Preferences'],
  'private_frameworks':True,
  'classes':{'IRInline120Controller':'PSViewController','IRInlineDisplayRowState20261212':'NSObject'}},
 'InsulationDisplay120.dylib':{
  'kind':'-dynamiclib','objects':['display','requests','bridge'],
  'frameworks':['Foundation','CoreFoundation','UIKit','QuartzCore'],
  'private_frameworks':False,
  'install_name':'@rpath/InsulationDisplay120.dylib',
  'classes':{'IRDisplayPolicyObserver':'NSObject','IRLinkRequest':'NSObject'}}}
COMMANDS=[]
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):return sha(p.read_bytes())
def save(n,v):
    p=OUT/n
    with p.open('x') as f:json.dump(v,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
def run(name,argv,timeout=180,accept=(0,)):
    start=time.monotonic()
    try:
        r=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
        rc=r.returncode;out=r.stdout;err=r.stderr
    except subprocess.TimeoutExpired as e:
        rc='TIMEOUT';out=e.stdout or b'';err=e.stderr or b''
    stem=name.replace('/','_')
    (OUT/(stem+'.stdout')).write_bytes(out);(OUT/(stem+'.stderr')).write_bytes(err)
    row={'name':name,'argv':[str(x) for x in argv],'rc':rc,'seconds':round(time.monotonic()-start,3),'stdout_sha256':sha(out),'stderr_sha256':sha(err),'stdout_path':str(OUT/(stem+'.stdout')),'stderr_path':str(OUT/(stem+'.stderr'))}
    COMMANDS.append(row);(OUT/'COMMANDS.json').write_text(json.dumps(COMMANDS,indent=2)+'\n')
    need(len(out)<=4*1024*1024 and len(err)<=4*1024*1024,'command output cap '+name)
    need(rc in accept,'command failed '+name+' rc='+str(rc))
    return row

def verify_sources():
    m=json.loads(MAN.read_text())
    need(len(m.get('files',[]))==20,'approved source count mismatch')
    by_path={x['path']:x for x in m['files']}
    for x in m['files']:
        p=ROOT/x['path'];b=p.read_bytes()
        need(len(b)==x['bytes'] and sha(b)==x['sha256'],'approved source SHA mismatch '+x['path'])
    m['files_by_path']=by_path
    need(PREFERENCES_STUB.is_file(),'minimal host Preferences link stub missing')
    stub=PREFERENCES_STUB.read_bytes()
    need(len(stub)<4096 and sha(stub)==PREFERENCES_STUB_SHA256 and b"!tapi-tbd-v3" in stub and b"install-name: '/System/Library/PrivateFrameworks/Preferences.framework/Preferences'" in stub and b"current-version: 0" in stub and b"compatibility-version: 0" in stub and b"flat_namespace" in stub and b"objc-classes: [ PSViewController ]" in stub and stub.count(b'objc-classes:')==1 and b'PSListController' not in stub and b'PSSpecifier' not in stub,'Preferences stub scope mismatch')
    m['preferences_link_stub_sha256']=sha(stub)
    return m
def verify_report(path,expected):
    r=path if isinstance(path,dict) else json.loads(path.read_text());need(r.get('status')=='STATIC_SUPERCLASS_SCHEMA_MATCH','gate did not accept '+str(path))
    rows={x.get('name'):x for x in r.get('classes',[])}
    need(set(rows)==set(expected),'class set mismatch '+str(path))
    for name,parent in expected.items():
        x=rows[name];f=x.get('fixup',{})
        need(x.get('status')=='MATCH','superclass rejected '+name)
        need(all(f.get(k)==v for k,v in {'auth':1,'key':2,'addrDiv':1,'diversity':'0xb5ab'}.items()),'PAC schema mismatch '+name)
        need(f.get('pointer_addend',0)==0,'superclass addend '+name)
        if parent=='NSObject' or parent=='PSViewController':
            imp=f.get('import',{})
            need(f.get('bind')==1 and imp.get('symbol')=='_OBJC_CLASS_$_'+parent and imp.get('weak') is False and imp.get('addend')==0,'superclass binding mismatch '+name)
        else:
            need(f.get('bind')==0,'expected local class rebase '+name)
    return {'status':r['status'],'sha256':r.get('sha256'),'class_count':len(rows),'classes':{n:{'parent':p,'raw':rows[n]['raw'],'fixup':rows[n]['fixup']} for n,p in expected.items()}}

def build_variant(sdk,sdkver,variant,abi_flags,manifest):
    V=OUT/variant;V.mkdir()
    sdkbase=['xcrun','--sdk','iphoneos','clang++','--target=arm64e-apple-ios16.0','-isysroot',str(sdk)]
    common=['-O2','-fptrauth-calls','-fptrauth-returns','-fptrauth-intrinsics']+abi_flags
    include=['-I',str(SRC/'entry'),'-I',str(SRC/'row-module'),'-I',str(SRC/'display')]
    object_map={};produced={}
    compile_specs=[('entry','entry/IRInline120Controller.mm',['-x','objective-c++','-std=c++17','-stdlib=libc++','-fobjc-arc','-fobjc-arc-exceptions','-fblocks','-fno-modules','-Wno-unused-parameter']),('row','row-module/IRInlineDisplayRow.mm',['-x','objective-c++','-std=c++17','-stdlib=libc++','-fobjc-arc','-fblocks','-fno-modules','-Wno-unused-parameter']),('display','display/InsulationDisplay120.mm',['-x','objective-c++','-std=c++17','-stdlib=libc++','-fobjc-arc','-fblocks','-fno-modules','-Wno-unused-parameter']),('requests','display/AppRequests.mm',['-x','objective-c++','-std=c++17','-stdlib=libc++','-fobjc-arc','-fblocks','-fno-modules','-Wno-unused-parameter'])]
    for key,rel,extra in compile_specs:
        src=SRC/rel;obj=V/(key+'.o')
        run(variant+'/'+key+'-object',sdkbase+common+extra+include+['-Wall','-Wextra','-Werror','-MMD','-MF',str(V/(key+'.d')),'-c',str(src),'-o',str(obj)])
        ir=V/(key+'.ll')
        run(variant+'/'+key+'-ir',sdkbase+common+extra+include+['-S','-emit-llvm',str(src),'-o',str(ir)])
        object_map[key]=obj;produced[key]=dict(source=rel,source_sha256=manifest['files_by_path'][str(src.relative_to(ROOT))]['sha256'],object_bytes=obj.stat().st_size,object_sha256=file_sha(obj),ir_sha256=file_sha(ir))
    asm=SRC/'display/NativeLPMBridge.S';obj=V/'bridge.o'
    run(variant+'/bridge-object',sdkbase+common+include+['-c',str(asm),'-o',str(obj)])
    object_map['bridge']=obj;produced['bridge']=dict(source='display/NativeLPMBridge.S',source_sha256=manifest['files_by_path'][str(asm.relative_to(ROOT))]['sha256'],object_bytes=obj.stat().st_size,object_sha256=file_sha(obj),ir_sha256=None)
    for name,cfg in PRODUCTS.items():
        objs=[str(object_map[key]) for key in cfg['objects']]
        image=V/name
        argv=sdkbase+common+['-miphoneos-version-min=16.0','-Wl,-fixup_chains','-Wl,-no_adhoc_codesign','-Wl,-fatal_warnings',cfg['kind']]
        if cfg.get('private_frameworks'):
            need(sha(PREFERENCES_STUB.read_bytes())==manifest['preferences_link_stub_sha256'],'link stub changed')
            argv+=['-F',str(PREFERENCES_STUB.parent.parent)]
        if cfg.get('install_name'): argv+=['-Wl,-install_name,'+cfg['install_name']]
        for framework in cfg['frameworks']: argv+=['-framework',framework]
        argv+=objs+['-lobjc','-o',str(image)]
        run(variant+'/'+name+'-link',argv,timeout=300)
        run(variant+'/'+name+'-headers',['xcrun','otool','-hv','-l',str(image)])
        run(variant+'/'+name+'-imports',['xcrun','nm','-u',str(image)])
        report=V/(name+'.superclass.json')
        check=['python3','-B',str(GATE),str(image),'--json',str(report)]
        for klass in cfg['classes']: check+=['--expect-class',klass]
        row=run(variant+'/'+name+'-superclass-gate',check,accept=(0,1,2))
        need(row['rc']==0,'parent PAC schema gate rejected '+name)
        produced[name]=dict(bytes=image.stat().st_size,sha256=file_sha(image),gate_rc=row['rc'],superclasses=verify_report(report,cfg['classes']))
    for rel,x in manifest['files_by_path'].items():
        need(file_sha(ROOT/rel)==x['sha256'],'approved source changed during build '+rel)
    return {'status':'PASS_PRODUCT_LINK_SUPERCLASS_SCHEMA_ONLY','variant':variant,'objects':produced,'source_manifest_sha256':file_sha(MAN),'target_execution':0,'codesign_invoked':False,'product_pass':False}


def main():
    need(sys.platform=='darwin','requires Apple Xcode runner; no fallback toolchain')
    need(not OUT.exists(),'output exists; do not mix reruns')
    manifest=verify_sources();OUT.mkdir(parents=True);save('PROVENANCE.json',{'scope':'PRODUCT_SOURCE_COMPILE_LINK_AND_SUPERCLASS_SCHEMA_ONLY','git_revision':os.environ.get('GITHUB_SHA'),'xcode_expected':'16.4','sdk_expected':'18.5','target':'arm64e-apple-ios16.0','source_manifest_sha256':file_sha(MAN),'source_count':20,'device_operations':0,'target_execution':0,'product_pass':False})
    save('LINK-INPUTS.json',{'preferences_stub_sha256':manifest['preferences_link_stub_sha256'],'declaration_only':True,'runtime_resolution_verified':False})
    global COMMANDS
    results={}
    for variant,flags in [('default',[]),('abi0',['-fptrauth-abi-version=0'])]:
        version_row=run(variant+'/xcode-version',['xcodebuild','-version'])
        sdk_version_row=run(variant+'/sdk-version',['xcrun','--sdk','iphoneos','--show-sdk-version'])
        sdkver=Path(sdk_version_row['stdout_path']).read_text().strip()
        xcode=Path(version_row['stdout_path']).read_text(errors='replace')
        need(xcode.splitlines()[:1]==['Xcode 16.4'] and sdkver=='18.5','toolchain differs from verified runner configuration')
        sdk_path_row=run(variant+'/sdk-path',['xcrun','--sdk','iphoneos','--show-sdk-path'])
        sdk=Path(Path(sdk_path_row['stdout_path']).read_text().strip());need(sdk.is_dir(),'SDK path missing')
        driver=run(variant+'/effective-driver',['xcrun','--sdk','iphoneos','clang++','--target=arm64e-apple-ios16.0','-isysroot',str(sdk),'-O2','-fptrauth-calls','-fptrauth-returns','-fptrauth-intrinsics']+flags+['-###','-x','objective-c++','-c',str(SRC/'display/InsulationDisplay120.mm'),'-o',str(OUT/(variant+'_probe.o'))])
        effective=(OUT/(variant+'_effective-driver.stderr')).read_text(errors='replace')
        explicit_abi0='-fptrauth-abi-version=0' in effective
        if variant=='abi0': need(explicit_abi0,'explicit ABI0 flag missing from effective driver')
        save(variant+'_ABI-MODE.json',{'requested_mode':variant,'explicit_abi0_requested':variant=='abi0','effective_driver_mentions_abi0':explicit_abi0})
        results[variant]=build_variant(sdk,sdkver,variant,flags,manifest)
        save(variant+'_RESULT.json',results[variant])
    final={'status':'PASS_TWO_ABI_PRODUCT_LINK_SUPERCLASS_SCHEMA_ONLY','variants':results,'device_load':False,'kernel_trust':False,'runtime_PAC':False,'product_pass':False}
    save('RESULT.json',final);print(json.dumps(final,indent=2))
    need(all(v['status']=='PASS_PRODUCT_LINK_SUPERCLASS_SCHEMA_ONLY' for v in results.values()),'variant gate incomplete')

if __name__=='__main__':
    try:main()
    except BaseException as e:
        if OUT.exists() and not (OUT/'FAILURE.json').exists():save('FAILURE.json',{'error':type(e).__name__,'detail':str(e),'target_execution':0,'product_pass':False})
        raise
