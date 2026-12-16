#ifndef IR_R5_NATIVE_LPM_CONSUMER_H
#define IR_R5_NATIVE_LPM_CONSUMER_H
#include <CommonCrypto/CommonDigest.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach/vm_region.h>
#include <libkern/OSCacheControl.h>
#include <atomic>
#include "IRNativeAuth.hpp"
#include "IRPatchTransaction.hpp"
#include "NativeLPMPolicy.h"
#include "NativeLPMProfile.h"
using IRR5PatchMemoryFn=void(*)(void*,void*,uint64_t);
extern "C" void *IRLPMFrameContinue;
extern "C" void IRLPMNativeLPMBridge(void);
static IRNativeAuth gR5Auth;
static std::atomic<bool> gR5Ready{false},gR5Fault{false},gR5Requested{false};
static std::atomic<bool> gR5ActualLPM{false};
static std::atomic<int> gR5Thermal{-1};
static dispatch_queue_t gR5Queue=nullptr;
static dispatch_source_t gR5Timer=nullptr;
static void *gR5Site=nullptr,*gR5Cave=nullptr;
static uint32_t gR5Branch=0;
static IRR5PatchMemoryFn gR5Patch=nullptr;
static void IR5Revoke(void){gR5Auth.revoke();gR5Requested.store(false,std::memory_order_release);}
static void IR5Tick(void);
static void IR5TimerTask(void *) {
 if(gR5Ready.load(std::memory_order_acquire))IR5Tick();
}

extern "C" __attribute__((visibility("hidden"),noinline)) uint32_t IRLPMMergeDecision(uint32_t flags) {
 const uint64_t now=mach_absolute_time();
 const IRNativeAuth::Snapshot s=gR5Auth.snapshot(now);
 const bool allow=s.live && s.revision==gPublishedRevision.load(std::memory_order_acquire) &&
  s.revision==gRevision.load(std::memory_order_acquire) &&
  gR5Ready.load(std::memory_order_acquire) && gReady.load(std::memory_order_acquire) &&
  gR5Requested.load(std::memory_order_acquire) && gR5ActualLPM.load(std::memory_order_acquire) &&
  (gR5Thermal.load(std::memory_order_acquire)==0 || gR5Thermal.load(std::memory_order_acquire)==1) &&
  !gR5Fault.load(std::memory_order_acquire) && !gConflict.load(std::memory_order_acquire);
 return IRR5Merge((uint16_t)flags,0,allow);
}
static bool IR5HeaderGap(const mach_header_64 *h,void **out) {
 if(!h||!out||h->magic!=MH_MAGIC_64||h->ncmds>512||h->sizeofcmds>1024*1024)return false;
 static const uint8_t header_sha[32]={0xe2,0xd5,0x9f,0x25,0x8a,0x31,0xb5,0x42,0x9f,0x0f,0x49,0xa6,0x87,0x04,0x2e,0xa7,0xd1,0x8b,0xb0,0x5e,0x90,0xf2,0xda,0xe0,0x3b,0xfb,0x2a,0x5c,0xdc,0xf0,0x37,0x13};
 uint8_t digest[32];CC_SHA256(h,(CC_LONG)(sizeof(*h)+h->sizeofcmds),digest);if(memcmp(digest,header_sha,32))return false;
 const uint8_t *p=(const uint8_t*)(h+1),*end=p+h->sizeofcmds;uint64_t text_vm=0,first=UINT64_MAX;
 for(uint32_t i=0;i<h->ncmds;i++){if(size_t(end-p)<sizeof(load_command))return false;const auto *lc=(const load_command*)p;if(lc->cmdsize<sizeof(load_command)||lc->cmdsize>size_t(end-p))return false;
  if(lc->cmd==LC_SEGMENT_64&&lc->cmdsize>=sizeof(segment_command_64)){const auto *seg=(const segment_command_64*)p;if(!strncmp(seg->segname,"__TEXT",16)){if(!(seg->initprot&VM_PROT_EXECUTE)||lc->cmdsize<sizeof(segment_command_64)+seg->nsects*sizeof(section_64))return false;text_vm=seg->vmaddr;const auto *sec=(const section_64*)(p+sizeof(segment_command_64));for(uint32_t j=0;j<seg->nsects;j++)if(sec[j].size&&sec[j].addr<first)first=sec[j].addr;}}
  p+=lc->cmdsize;
 }
 if(p!=end||!text_vm||first==UINT64_MAX||first<text_vm)return false;
 const uintptr_t cmd_end=(uintptr_t)h+sizeof(*h)+h->sizeofcmds,first_runtime=(uintptr_t)h+(first-text_vm);
 if(first_runtime<cmd_end||first_runtime-cmd_end!=1940)return false;
 const uint8_t *gap=(const uint8_t*)cmd_end;uint8_t gap_sha[32];CC_SHA256(gap,1940,gap_sha);
 static const uint8_t expected_gap[32]={0x2a,0xdc,0xd8,0x98,0x62,0x36,0x7a,0x90,0x24,0x5b,0x5e,0x53,0xcd,0x81,0x30,0xfe,0xe8,0x2a,0x10,0x2a,0x49,0x64,0xaf,0x1b,0x47,0x58,0x7d,0x4a,0x9d,0x52,0xa7,0x15};
 if(memcmp(gap_sha,expected_gap,32))return false;for(size_t j=0;j<1940;j++)if(gap[j])return false;
 uintptr_t cave=(cmd_end+15)&~uintptr_t(15);if(cave+16>first_runtime)return false;*out=(void*)cave;return true;
}
static bool IR5RX(void *ptr,size_t bytes){
 vm_address_t address=(vm_address_t)(uintptr_t)ptr;vm_size_t size=0;vm_region_basic_info_data_64_t info{};mach_msg_type_number_t count=VM_REGION_BASIC_INFO_COUNT_64;mach_port_t object=MACH_PORT_NULL;
 kern_return_t k=vm_region_64(mach_task_self(),&address,&size,VM_REGION_BASIC_INFO_64,(vm_region_info_t)&info,&count,&object);if(object!=MACH_PORT_NULL)mach_port_deallocate(mach_task_self(),object);uintptr_t p=(uintptr_t)ptr;
 return k==KERN_SUCCESS&&address<=p&&p-address<=size&&bytes<=size-(p-address)&&(info.protection&(VM_PROT_READ|VM_PROT_EXECUTE))==(VM_PROT_READ|VM_PROT_EXECUTE)&&!(info.protection&VM_PROT_WRITE);
}
static irpatch::Transaction gR5Transaction;
static bool IR5Read(void *,uintptr_t a,void *out,size_t n) { memcpy(out,(const void*)a,n); return true; }
static bool IR5Write(void *,uintptr_t a,const void *b,size_t n) { gR5Patch((void*)a,const_cast<void*>(b),n); return true; }
static bool IR5Flush(void *,uintptr_t a,size_t n) { sys_icache_invalidate((void*)a,n); return true; }
static bool IR5Region(void *,uintptr_t a,size_t n) { return IR5RX((void*)a,n); }
// B02 INTERNAL transaction inhibition, NOT an external policy cancellation.
// Never revoke auth here: UpdatePolicy captured its generation before install.
// External IR5Revoke (notification/conflict/watchdog) keeps its original priority.
// IRLPMFrameContinue is required for the assembly continuation; never clear it.
static void IR5PassThrough(void *) {
 gR5Ready.store(false,std::memory_order_release);
 gR5Requested.store(false,std::memory_order_release);
}
static bool IR5PassThroughClosed(void *) {
 return !gR5Ready.load(std::memory_order_acquire) && !gR5Requested.load(std::memory_order_acquire);
}
static bool IR5Install(const mach_header_64 *h,const void *image,FindSymbolFn find,IRR5PatchMemoryFn patch){
 if(!h||!image||!find||!patch||!MatchImage(h)||gR5Ready.load(std::memory_order_acquire)||gR5Auth.snapshot(mach_absolute_time()).live)return false;
 const uint8_t *base=(const uint8_t*)h;void *entry=(void*)(base+kIRFrameInfoOffset);gR5Site=(void*)(base+kIRLPMConsumerSiteOffset);void *dirty=(void*)(base+kIRDirtyGateOffset);
 if(!ResolveExact(find,image,kIRFrameInfoSymbol,entry)||memcmp(entry,kIRFrameInfoPrologue,sizeof kIRFrameInfoPrologue)||memcmp(gR5Site,kIRLPMOriginal,4)||memcmp(dirty,kIRLPMDirtyOriginal,4))return false;
 if(!IR5HeaderGap(h,&gR5Cave))return false;const uintptr_t from=(uintptr_t)gR5Site,to=(uintptr_t)gR5Cave;const int64_t delta=(int64_t)to-(int64_t)from;
 if((delta&3)||delta< -0x08000000LL||delta>0x07fffffcLL)return false;gR5Branch=0x14000000u|((uint32_t)(delta/4)&0x03ffffffu);gR5Patch=patch;
 gR5Queue=dispatch_queue_create("com.doimty.insulation.native-lpm",DISPATCH_QUEUE_SERIAL);if(!gR5Queue)return false;gR5Timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,gR5Queue);if(!gR5Timer)return false;
 dispatch_source_set_timer(gR5Timer,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC),100*NSEC_PER_MSEC,10*NSEC_PER_MSEC);dispatch_source_set_event_handler_f(gR5Timer,&IR5TimerTask);
 dispatch_resume(gR5Timer);
 IRLPMFrameContinue=ptrauth_sign_unauthenticated((void*)(base+kIRLPMContinueOffset),ptrauth_key_function_pointer,0);
 struct{uint32_t ldr,br;uint64_t target;} veneer={0x58000050u,0xd61f0a1fu,(uint64_t)ptrauth_sign_unauthenticated(ptrauth_strip((void*)&IRLPMNativeLPMBridge,ptrauth_key_function_pointer),ptrauth_key_function_pointer,0)};
 irpatch::Plan plan{};plan.cave=(uintptr_t)gR5Cave;plan.dirty=(uintptr_t)dirty;plan.site=(uintptr_t)gR5Site;
 memcpy(plan.cave_after,&veneer,16);
 if(!IR5Read(nullptr,plan.cave,plan.cave_before,16)||!IR5Read(nullptr,plan.dirty,plan.dirty_before,4)||!IR5Read(nullptr,plan.site,plan.site_before,4)){gR5Fault.store(true,std::memory_order_release);dispatch_source_cancel(gR5Timer);return false;}
 memcpy(plan.dirty_before,kIRLPMDirtyOriginal,4);memcpy(plan.dirty_after,kIRNop,4);
 memcpy(plan.site_before,kIRLPMOriginal,4);memcpy(plan.site_after,&gR5Branch,4);
 const irpatch::IO io={nullptr,&IR5Read,&IR5Write,&IR5Flush,&IR5Region,&IR5PassThrough,&IR5PassThroughClosed};
 const irpatch::Result result=gR5Transaction.run(plan,io);
 if(!result.ready()){gR5Fault.store(true,std::memory_order_release);dispatch_source_cancel(gR5Timer);return false;}
 gR5Ready.store(true,std::memory_order_release);return true;
}
static void IR5Tick(void){@autoreleasepool{int thermal=-1;bool actual=false;@try{NSInteger v=NSProcessInfo.processInfo.thermalState;if(v==0||v==1)thermal=(int)v;actual=NSProcessInfo.processInfo.lowPowerModeEnabled;}@catch(NSException*){}gR5Thermal.store(thermal,std::memory_order_release);gR5ActualLPM.store(actual,std::memory_order_release);auto snap=gR5Auth.snapshot(mach_absolute_time());if(snap.live&&(!actual||(thermal!=0&&thermal!=1)||gConflict.load()))gR5Auth.revokeIf(snap.state);}}
static bool IR5Publish(uint64_t expected,bool enabled,uint64_t revision,uint64_t expiry,bool actual,int thermal,bool snapshot_ok){
 if(!enabled||!actual||!snapshot_ok||(thermal!=0&&thermal!=1)||gConflict.load()||!gR5Ready.load()||!gReady.load()){gR5Auth.revokeIf(expected);gR5Requested.store(false);return false;}
 gR5Requested.store(true,std::memory_order_release);
 // B02: revoke wins, never recapture/retry a stale generation.
 if(!gR5Auth.publish(expected,revision,expiry,mach_absolute_time())){IR5Revoke();return false;}
 return true;
}
#endif
