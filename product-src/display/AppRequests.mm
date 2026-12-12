#import "AppRequests.h"
#import "RequestLifecycle.h"
#include <initializer_list>
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <QuartzCore/CADisplayLink.h>
#import <UIKit/UIScreen.h>
#import <objc/runtime.h>
#include <atomic>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#if !defined(__arm64e__) || !__has_feature(ptrauth_calls) || !__has_feature(ptrauth_returns)
#error ARM64e authenticated calls/returns required.
#endif
using FactoryFn=id(*)(id,SEL,id,SEL);
using RangeFn=void(*)(id,SEL,CAFrameRateRange);
using FPSFn=void(*)(id,SEL,NSInteger);
using AddFn=void(*)(id,SEL,id,id);
using VoidFn=void(*)(id,SEL);
using PauseFn=void(*)(id,SEL,BOOL);
using HookFn=void(*)(Class,SEL,IMP,IMP*);
static std::atomic<bool> installed{false}, enabled{false};
static bool attempted=false;
static IMP oldRange=nullptr,oldFPS=nullptr,oldAdd=nullptr,oldRemove=nullptr,oldInvalidate=nullptr,oldPause=nullptr;
static IMP beforeRange=nullptr,beforeFPS=nullptr,beforeAdd=nullptr,beforeRemove=nullptr,beforeInvalidate=nullptr,beforePause=nullptr;
static IMP oldFactory=nullptr,beforeFactory=nullptr;
static char associationKey;
@interface IRLinkRequest : NSObject {
@public
 IRLifecycle life; // all access under this identity's lock, including on main
 BOOL applying; // main only; prevents same-link Apply recursion
}
@end
@implementation IRLinkRequest
- (instancetype)init { if((self=[super init])) { life={};applying=NO; }return self; }
@end
// <=128 weak main keys, including unresolved debt. No off-main map access.
// Associated identities are NOT globally bounded: one fixed-size identity/live
// observed link, <=8 modes of <=64 UTF-16 units; retirement never erases history.
static NSMapTable<CADisplayLink*,IRLinkRequest*> *records;
static IRLinkRequest *Identity(id link) {
 // Normalize concurrent first observations. Only association operations here;
 // never call UIKit or hold this class lock while taking an identity lock.
 @synchronized(IRLinkRequest.class) {
  IRLinkRequest *r=objc_getAssociatedObject(link,&associationKey);
  if(!r) { r=[IRLinkRequest new];objc_setAssociatedObject(link,&associationKey,r,OBJC_ASSOCIATION_RETAIN); }
  return r;
 }
}
static IMP Original(IMP *slot,IMP fallback) { IMP p=__atomic_load_n(slot,__ATOMIC_ACQUIRE);return p?:fallback; }
static bool Active(void) { return installed.load(std::memory_order_acquire)&&enabled.load(std::memory_order_acquire)&&IRDisplayOverrideActive(); }
struct ForwardFrame { const void *link; int operation; ForwardFrame *previous; };
static thread_local ForwardFrame *forwarding=nullptr;
static bool Forwarded(id link,int operation) { return forwarding&&IRLifeForwardConversion(forwarding->link,(__bridge const void*)link,forwarding->operation,operation); }
static void CallRange(id self,SEL cmd,CAFrameRateRange value) {
 auto f=reinterpret_cast<RangeFn>(Original(&oldRange,beforeRange));
 ForwardFrame frame={(__bridge const void*)self,1,forwarding};forwarding=&frame;
 @try { f(self,cmd,value); } @finally { forwarding=frame.previous; }
}
static void CallFPS(id self,SEL cmd,NSInteger value) {
 auto f=reinterpret_cast<FPSFn>(Original(&oldFPS,beforeFPS));
 ForwardFrame frame={(__bridge const void*)self,2,forwarding};forwarding=&frame;
 @try { f(self,cmd,value); } @finally { forwarding=frame.previous; }
}
static bool ModeKey(id mode,IRMode *key) {
 @try {
  if(![mode isKindOfClass:NSString.class])return false;
  NSUInteger n=[(NSString*)mode length];if(!n||n>IR_MODE_UNITS)return false;
  key->length=(unsigned)n;[(NSString*)mode getCharacters:key->units range:NSMakeRange(0,n)];return true;
 } @catch(id exception) { (void)exception;return false; }
}
static void Apply(id link,IRLinkRequest *r,bool policyAllowed=true) {
 if(!NSThread.isMainThread||!r||r->applying)return;
 r->applying=YES;
 @try {
  // A nested setter can supersede an in-flight plan. At most one compensating
  // restore here; retain any remaining debt for the next legal main event.
  for(unsigned attempt=0;attempt<2;++attempt) {
   bool canForce=false;@synchronized(r) { canForce=IRLifeCanForce(&r->life); }
   BOOL on=NO;
   if(policyAllowed&&Active()&&canForce) {
    @try { on=![(CADisplayLink*)link isPaused]; }
    @catch(id exception) { (void)exception;@synchronized(r) { r->life.tainted=1; } }
   }
   IRPlan plan;@synchronized(r) { plan=IRLifePlan(&r->life,on);if(plan.action)IRLifeStartPlan(&r->life,plan); }
   if(!plan.action)break;
   bool success=false;
   @try {
    if(plan.action==1) { CAFrameRateRange target={120,120,120};CallRange(link,@selector(setPreferredFrameRateRange:),target); }
    else if(plan.action==3)CallFPS(link,@selector(setPreferredFramesPerSecond:),(NSInteger)plan.native.fps);
    else { IRRange v=plan.native.range;CAFrameRateRange value={v.minimum,v.maximum,v.preferred};CallRange(link,@selector(setPreferredFrameRateRange:),value); }
    success=true;
   } @catch(id exception) { (void)exception; /* internal failure is not native caller failure */ }
   @synchronized(r) { IRLifeFinishPlan(&r->life,plan,success); }
   if(!success)break;
  }
 } @finally { r->applying=NO; }
}
static id FactoryHook(id cls,SEL cmd,id target,SEL callback) {
 // The factory's documented new-instance boundary is necessary: observing a
 // first add alone cannot rule out registrations predating hook installation.
 bool complete=installed.load(std::memory_order_acquire);
 auto f=reinterpret_cast<FactoryFn>(Original(&oldFactory,beforeFactory));
 id link=f(cls,cmd,target,callback); // ARC +0 return; no metadata on exception/nil
 if(link) { IRLinkRequest *r=Identity(link);@synchronized(r) { IRLifeBirth(&r->life,complete,NSThread.isMainThread); } }
 return link;
}
static void RangeHook(id self,SEL cmd,CAFrameRateRange value) {
 if(Forwarded(self,1)) { CallRange(self,cmd,value);return; }
 IRLinkRequest *r=Identity(self);IROperation op;
 @synchronized(r) { op=IRLifeBegin(&r->life,!NSThread.isMainThread); }
 bool success=false;
 @try { CallRange(self,cmd,value);success=true; }
 @finally { @synchronized(r) { if(success) { IRRange v={value.minimum,value.maximum,value.preferred};IRLifeRange(&r->life,op,v); }IRLifeEnd(&r->life,op,success); } }
 if(NSThread.isMainThread)Apply(self,r);
}
static void FPSHook(id self,SEL cmd,NSInteger value) {
 if(Forwarded(self,2)) { CallFPS(self,cmd,value);return; }
 IRLinkRequest *r=Identity(self);IROperation op;
 @synchronized(r) { op=IRLifeBegin(&r->life,!NSThread.isMainThread); }
 bool success=false;
 @try { CallFPS(self,cmd,value);success=true; }
 @finally { @synchronized(r) { if(success)IRLifeFPS(&r->life,op,value);IRLifeEnd(&r->life,op,success); } }
 if(NSThread.isMainThread)Apply(self,r);
}
static void AddHook(id self,SEL cmd,id runloop,id mode) {
 IRLinkRequest *r=Identity(self);bool main=NSThread.isMainThread,mainLoop=main&&runloop==NSRunLoop.mainRunLoop;
 IRMode key={};bool known=main&&mainLoop&&ModeKey(mode,&key);IROperation op;
 @synchronized(r) { op=IRLifeBegin(&r->life,!main||!mainLoop); }
 bool success=false;
 auto f=reinterpret_cast<AddFn>(Original(&oldAdd,beforeAdd));
 @try { f(self,cmd,runloop,mode);success=true; }
 @finally { @synchronized(r) { if(success&&main&&mainLoop)IRLifeMainAdd(&r->life,op,known?&key:nullptr);IRLifeEnd(&r->life,op,success); } }
 if(!main||!mainLoop)return;
 bool watch=false;@synchronized(r) { watch=r->life.admitted || (r->life.observedBirth&&!r->life.tainted) || IRRequestHasDebt(&r->life.request); }
 if(!watch)return; // pre-install/unknown creation stays native, not a map slot
 if(![records objectForKey:(CADisplayLink*)self]) {
  if(!IRLifeAdmit(records.count)) { @synchronized(r) { r->life.tainted=1; }return; }
  [records setObject:r forKey:(CADisplayLink*)self];
  @synchronized(r) { r->life.admitted=1; }
 }
 // Only read native UIKit state on main. Pre-add setters already captured their
 // original FPS/range kind; never fold those into the range getter.
 bool seed=false;@synchronized(r) { seed=!r->life.nativeVersion&&!r->life.tainted; }
 if(seed) {
  @try {
   CAFrameRateRange initial=[(CADisplayLink*)self preferredFrameRateRange];
   @synchronized(r) { if(!r->life.nativeVersion&&!r->life.busy&&!r->life.tainted) {
    IROperation initialOp={++r->life.serial,r->life.epoch,0};IRRange v={initial.minimum,initial.maximum,initial.preferred};IRLifeRange(&r->life,initialOp,v);
   } }
  } @catch(id exception) { (void)exception;@synchronized(r) { r->life.tainted=1; } }
 }
 Apply(self,r);
}
static void RemoveHook(id self,SEL cmd,id runloop,id mode) {
 IRLinkRequest *r=Identity(self);bool main=NSThread.isMainThread,mainLoop=main&&runloop==NSRunLoop.mainRunLoop;
 IRMode key={};bool known=main&&mainLoop&&ModeKey(mode,&key);
 // Restore BEFORE potentially relinquishing the last legal main membership.
 // Native remove still runs if that internal restore throws/partially writes.
 if(main&&mainLoop)Apply(self,r,false);
 IROperation op;@synchronized(r) {
  op=IRLifeBegin(&r->life,!main||!mainLoop);
  if(!main)r->life.uncertainOwner=1;
 }
 auto f=reinterpret_cast<AddFn>(Original(&oldRemove,beforeRemove));bool success=false;
 @try { f(self,cmd,runloop,mode);success=true; }
 @finally { @synchronized(r) {
  if(success&&main&&mainLoop)IRLifeMainRemove(&r->life,op,known?&key:nullptr);
  if(!success)r->life.uncertainOwner=1;
  IRLifeEnd(&r->life,op,success);
 } }
 if(main)Apply(self,r);
}
static void InvalidateHook(id self,SEL cmd) {
 IRLinkRequest *r=Identity(self);bool main=NSThread.isMainThread;if(main)Apply(self,r,false);
 IROperation op;@synchronized(r) { op=IRLifeBegin(&r->life,!main); }
 auto f=reinterpret_cast<VoidFn>(Original(&oldInvalidate,beforeInvalidate));bool success=false;
 @try { f(self,cmd);success=true; }
 @finally { @synchronized(r) {
  if(success) { r->life.invalidated=1;r->life.modeCount=0; }
  else r->life.uncertainOwner=1;
  IRLifeEnd(&r->life,op,success);
 } }
}
static void PauseHook(id self,SEL cmd,BOOL pause) {
 IRLinkRequest *r=Identity(self);IROperation op;
 @synchronized(r) { op=IRLifeBegin(&r->life,!NSThread.isMainThread); }
 auto f=reinterpret_cast<PauseFn>(Original(&oldPause,beforePause));bool success=false;
 @try { f(self,cmd,pause);success=true; }
 @finally { @synchronized(r) { IRLifeEnd(&r->life,op,success); } }
 if(NSThread.isMainThread)Apply(self,r);
}
static bool Shape(Method m,const char *result,std::initializer_list<const char*> args) {
 if(!m||method_getNumberOfArguments(m)!=args.size())return false;
 char *v=method_copyReturnType(m);bool ok=v&&!strcmp(v,result);free(v);
 unsigned i=0;for(const char *a:args){char *t=method_copyArgumentType(m,i++);ok=ok&&t&&!strcmp(a,t);free(t);}return ok;
}
void IRAppInstall(void) {
 if(!NSThread.isMainThread||attempted)return;
 Class cls=NSClassFromString(@"CADisplayLink"),screenClass=NSClassFromString(@"UIScreen");
 if(!cls||!screenClass)return; // backboardd does not load UIKit for this module
 UIScreen *screen=[screenClass mainScreen];if(!screen||screen.maximumFramesPerSecond<120)return;
 Method factory=class_getClassMethod(cls,@selector(displayLinkWithTarget:selector:));
 Method a=class_getInstanceMethod(cls,@selector(setPreferredFrameRateRange:));
 Method b=class_getInstanceMethod(cls,@selector(setPreferredFramesPerSecond:));
 Method c=class_getInstanceMethod(cls,@selector(addToRunLoop:forMode:));
 Method d=class_getInstanceMethod(cls,@selector(invalidate));
 Method e=class_getInstanceMethod(cls,@selector(setPaused:));
 Method g=class_getInstanceMethod(cls,@selector(removeFromRunLoop:forMode:));
 if(!Shape(factory,"@",{"@",":","@",":"})||!Shape(a,"v",{"@",":",@encode(CAFrameRateRange)})||!Shape(b,"v",{"@",":",@encode(NSInteger)})||
    !Shape(c,"v",{"@",":","@","@"})||!Shape(d,"v",{"@",":"})||!Shape(e,"v",{"@",":",@encode(BOOL)})||!Shape(g,"v",{"@",":","@","@"})) { attempted=true;return; }
 auto hook=reinterpret_cast<HookFn>(dlsym(RTLD_DEFAULT,"MSHookMessageEx"));if(!hook)return;
 // Capture each genuine IMP before any redirection. Reentrant callbacks during
 // engine publication use it, not a trap or fabricated return value.
 beforeRange=method_getImplementation(a);beforeFPS=method_getImplementation(b);beforeAdd=method_getImplementation(c);
 beforeInvalidate=method_getImplementation(d);beforePause=method_getImplementation(e);beforeRemove=method_getImplementation(g);
 beforeFactory=method_getImplementation(factory);
 attempted=true;records=[[NSMapTable alloc] initWithKeyOptions:NSPointerFunctionsWeakMemory|NSPointerFunctionsObjectPointerPersonality valueOptions:NSPointerFunctionsStrongMemory capacity:IR_RECORD_LIMIT];
 hook(cls,@selector(setPreferredFrameRateRange:),reinterpret_cast<IMP>(RangeHook),&oldRange);
 hook(cls,@selector(setPreferredFramesPerSecond:),reinterpret_cast<IMP>(FPSHook),&oldFPS);
 hook(cls,@selector(addToRunLoop:forMode:),reinterpret_cast<IMP>(AddHook),&oldAdd);
 hook(cls,@selector(removeFromRunLoop:forMode:),reinterpret_cast<IMP>(RemoveHook),&oldRemove);
 hook(cls,@selector(invalidate),reinterpret_cast<IMP>(InvalidateHook),&oldInvalidate);
 hook(cls,@selector(setPaused:),reinterpret_cast<IMP>(PauseHook),&oldPause);
 hook(object_getClass(cls),@selector(displayLinkWithTarget:selector:),reinterpret_cast<IMP>(FactoryHook),&oldFactory);
 installed.store(oldFactory&&oldRange&&oldFPS&&oldAdd&&oldRemove&&oldInvalidate&&oldPause,std::memory_order_release);
}
void IRAppSetEnabled(int value) {
 if(!NSThread.isMainThread)return;
 if(value&&IRDisplayBasePolicyReady())IRAppInstall();
 enabled.store(value!=0&&IRDisplayBasePolicyReady(),std::memory_order_release);
 // Snapshot weak keys before calling native code: synchronous reentry may add
 // or remove records. Recheck identity/debt AFTER every call; no stale retire list.
 for(CADisplayLink *link in records.keyEnumerator.allObjects) {
  IRLinkRequest *r=[records objectForKey:link];if(!r)continue;
  Apply(link,r);
  bool retire=false;@synchronized(r) { retire=IRLifeRetire(&r->life);if(retire)r->life.admitted=0; }
  if(retire&&[records objectForKey:link]==r)[records removeObjectForKey:link];
 }
}
