"""Local contract tests for the product validation driver; no Xcode calls."""
from pathlib import Path
import ast,hashlib,json,runpy
D=Path(__file__).resolve().parent/'build_inline2_validation.py'
ns=runpy.run_path(str(D),run_name='product_driver_test')
need=ns['need']; verify=ns['verify_report']; PRODUCTS=ns['PRODUCTS']
checks=[]
def ok(value,name):need(value,name);checks.append(name)
def reject(value,name):
 try: verify(value,PRODUCTS['InsulationInline120Prefs.bundle']['classes'])
 except (RuntimeError,KeyError,TypeError,ValueError):checks.append(name);return
 raise RuntimeError('accepted negative: '+name)
manifest=ns['verify_sources']();ok(len(manifest['files'])==20,'exact twenty frozen source inputs')
# A self-consistent manifest can still contain a mistyped constant. The
# profile requires a 1940-byte all-zero span; derive its SHA independently.
def check_padding(source):
 import re
 begin='static bool IR5HeaderGap('
 end='static bool IR5RX('
 need(source.count(begin)==source.count(end)==1,'unique padding reader')
 reader=source.split(begin,1)[1].split(end,1)[0]
 compact=''.join(reader.split())
 checks_needed=('first_runtime-cmd_end!=1940','CC_SHA256(gap,1940,gap_sha);',
                'if(memcmp(gap_sha,expected_gap,32))returnfalse;',
                'for(size_tj=0;j<1940;j++)if(gap[j])returnfalse;')
 need(all(compact.count(token)==1 for token in checks_needed),'padding checks or size changed')
 values=re.findall(r'staticconstuint8_texpected_gap\[32\]=\{([^{}]+)\};',compact)
 need(len(values)==1,'unique padding digest')
 words=values[0].split(',')
 need(len(words)==32 and all(re.fullmatch(r'0x[0-9a-fA-F]{2}',word) for word in words),'literal SHA-256 bytes')
 need(bytes(int(word,16) for word in words)==hashlib.sha256(bytes(1940)).digest(),'invalid zero-padding SHA-256')
source=(D.parents[1]/'product-src/display/NativeLPMFrameOnly.h').read_text()
check_padding(source);checks.append('display startup: expected digest matches required zero bytes')
wrong=source.replace('expected_gap[32]={0x2a,','expected_gap[32]={0x2b,',1)
need(wrong!=source,'digest negative control not applied')
try:check_padding(wrong)
except RuntimeError as e:
 need(str(e)=='invalid zero-padding SHA-256','wrong rejection reason')
 checks.append('display startup: single-bit digest error rejected')
else:raise RuntimeError('accepted corrupted display padding digest')
def row(name,parent,bind=1,symbol=None,target=None,weak=False,addend=0,div='0xb5ab'):
 f={'auth':1,'key':2,'addrDiv':1,'diversity':div,'pointer_addend':addend,'bind':bind}
 if bind:f['import']={'symbol':symbol or '_OBJC_CLASS_$_'+parent,'weak':weak,'addend':addend}
 else:f['target']=target
 return {'name':name,'class_va':'0x1000' if name=='IRInline120Controller' else '0x2000','status':'MATCH','raw':'0000000000000000','fixup':f}
def report(base=None,child=None):return {'status':'STATIC_SUPERCLASS_SCHEMA_MATCH','classes':[base or row('IRInline120Controller','PSViewController'),child or row('IRInlineDisplayRowState20261212','NSObject')]}
r=report();ok(verify(r,PRODUCTS['InsulationInline120Prefs.bundle']['classes'])['status']=='STATIC_SUPERCLASS_SCHEMA_MATCH','positive bundle contract')
# Test display dylib mapping independently, with its two NSObject subclasses.
display={'status':'STATIC_SUPERCLASS_SCHEMA_MATCH','classes':[row('IRDisplayPolicyObserver','NSObject'),row('IRLinkRequest','NSObject')]}
ok(verify(display,PRODUCTS['InsulationDisplay120.dylib']['classes'])['class_count']==2,'positive dylib contract')
for title,b,c in [
 ('NULL expected subclass',row('IRInline120Controller','PSViewController'),row('IRInlineDisplayRowState20261212','NSObject')|{'status':'NULL_SUPERCLASS','fixup':{}}),
 ('wrong PSViewController bind',row('IRInline120Controller','PSViewController',symbol='_OBJC_CLASS_$_NSObject'),row('IRInlineDisplayRowState20261212','NSObject')),
 ('weak parent import',row('IRInline120Controller','PSViewController',weak=True),row('IRInlineDisplayRowState20261212','NSObject')),
 ('nonzero imported addend',row('IRInline120Controller','PSViewController',addend=8),row('IRInlineDisplayRowState20261212','NSObject')),
 ('wrong PAC diversity',row('IRInline120Controller','PSViewController',div='0x1111'),row('IRInlineDisplayRowState20261212','NSObject'))]:reject(report(b,c),title)
reject(report(child=row('IRInlineDisplayRowState20261212','NSObject')|{'fixup':{'auth':1,'key':2,'addrDiv':1,'diversity':'0xb5ab','pointer_addend':0,'bind':0,'target':'0x3000'}}),'child points to wrong class')
reject({'status':'REJECT','classes':report()['classes']},'gate rejected status')
reject(report()|{'classes':report()['classes']+[row('Unexpected','NSObject')]},'unexpected class row')
tree=ast.parse(D.read_text());m=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main');
# Ensure both ABI variants remain present and no target run/install/restart command is added.
text=D.read_text();ok("('default',[])" in text and "('abi0',['-fptrauth-abi-version=0'])" in text,'default and ABI0 variants wired')
flat=' '.join(ast.unparse(n) for n in ast.walk(m));forbidden=['codesign','ldid','ssh','install_package','killall','subprocess.Popen']
ok(not any(x in flat for x in forbidden),'no signing/device/install/restart path')
print(json.dumps({'status':'PASS_LOCAL_PRODUCT_DRIVER_CONTRACT_ONLY','checks':len(checks),'names':checks,'real_xcode_invocations':0,'target_execution':0,'device_operations':0,'product_pass':False},indent=2))
