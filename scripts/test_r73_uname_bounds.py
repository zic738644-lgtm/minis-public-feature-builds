#!/usr/bin/env python3
"""Exact do_uname host model; synthetic names only, never execute iSH."""
import argparse,hashlib,json,pathlib,re,shutil,subprocess,tempfile
BEFORE='775895304b53a71b3898cabe0482c24d4cc3bc732b350551e2b0469284b211ea'
AFTER='e7192f06ba8dd63d1c0342f2c174040dd86ebcc04784b1867cfbb0aa18f10390'
OLD='    strcpy(uts->hostname, hostname);\n'
NEW='    snprintf(uts->hostname, sizeof(uts->hostname), "%s", hostname);\n'

def require(ok,message):
 if not ok:raise RuntimeError(message)

def main():
 p=argparse.ArgumentParser();p.add_argument('--source',type=pathlib.Path,required=True);p.add_argument('--header',type=pathlib.Path,required=True);p.add_argument('--cc',default='clang');a=p.parse_args()
 data=a.source.read_bytes();require(hashlib.sha256(data).hexdigest()==AFTER,'fixed uname source identity')
 text=data.decode('utf-8');require(text.count(NEW)==1,'fixed copy anchor')
 original=text.replace(NEW,OLD,1);require(hashlib.sha256(original.encode()).hexdigest()==BEFORE,'negative original identity')
 header=a.header.read_text();m=re.search(r'#define UNAME_LENGTH 65\nstruct uname \{.*?\n\};',header,re.S);require(m is not None,'uname ABI definition')
 decl=m.group(0)
 def extract(s):
  start=s.index('const char *uname_version =');end=s.index('\ndword_t sys_uname',start)
  return s[start:end]
 prefix=r'''#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
struct utsname {char nodename[1024];};
static char host_name[1024];
static int mock_uname(struct utsname *out){memcpy(out->nodename,host_name,sizeof host_name);return 0;}
#define uname(p) mock_uname(p)
'''
 suffix=r'''
_Static_assert(sizeof(struct uname)==390,"guest uname ABI size");
_Static_assert(offsetof(struct uname,hostname)==65,"hostname ABI offset");
_Static_assert(offsetof(struct uname,domain)==325,"domain ABI offset");
int main(int argc,char **argv){
 if(argc!=3)return 90;
 size_t n=(size_t)strtoul(argv[1],NULL,10);int override=atoi(argv[2]);if(n>=sizeof host_name)return 91;
 memset(host_name,'h',n);host_name[n]=0;
 uname_hostname_override=override?host_name:NULL;
 struct {unsigned char pre[32];struct uname uts;unsigned char post[32];} box;
 memset(&box,0xa5,sizeof box);do_uname(&box.uts);
 for(size_t i=0;i<32;i++)if(box.pre[i]!=0xa5||box.post[i]!=0xa5)return 2;
 struct uname want={0};
 strcpy(want.system,"Linux");size_t take=n<64?n:64;memset(want.hostname,'h',take);
 strcpy(want.release,"4.20.69-ish");snprintf(want.version,sizeof want.version,"%s %s %s",uname_version,__DATE__,__TIME__);
#if defined(GUEST_ARM64)
 strcpy(want.arch,"aarch64");
#else
 strcpy(want.arch,"i686");
#endif
 strcpy(want.domain,"(none)");
 return memcmp(&want,&box.uts,sizeof want)?1:0;
}
'''
 cc=shutil.which(a.cc);require(cc is not None,'C compiler missing: '+a.cc)
 passed=negative=0
 with tempfile.TemporaryDirectory(prefix='r73-uname-bounds-') as td:
  root=pathlib.Path(td)
  for arch,flags in (('arm64',['-DGUEST_ARM64']),('x86',[])):
   for kind,body in (('fixed',extract(text)),('original',extract(original))):
    c=root/(arch+'-'+kind+'.c');exe=c.with_suffix('');c.write_text(prefix+decl+'\n'+body+suffix)
    # The original negative is bounded to 255 chars: it stays inside the 390-byte
    # uts object, while failing hostname/adjacent-field equality. No host overflow.
    cmd=[cc,'-std=c11','-O2','-Wall','-Wextra','-Werror','-fno-builtin-strcpy',*flags,str(c),'-o',str(exe)]
    subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=90)
    if kind=='fixed':
     for size in (0,1,63,64,65,128,255,1023):
      for override in (0,1):
       r=subprocess.run([str(exe),str(size),str(override)],capture_output=True,timeout=10)
       require(r.returncode==0,f'{arch}/{size}/{override}: fixed rc={r.returncode}');passed+=1
    else:
     for size in (65,66,100,128,200,255):
      r=subprocess.run([str(exe),str(size),'1'],capture_output=True,timeout=10)
      require(r.returncode==1,f'{arch}/{size}: old negative rc={r.returncode}');negative+=1
 require(passed==32 and negative==12,'coverage count')
 print(json.dumps({'status':'PASS_HOST_MODEL_ONLY','fixed_cases':passed,'old_code_negatives_detected':negative,'source_sha256':AFTER,'struct_size':390,'compiler':pathlib.Path(cc).name,'apple_runtime':False,'ish_executed':False,'device_calls':0},sort_keys=True))

if __name__=='__main__':main()
