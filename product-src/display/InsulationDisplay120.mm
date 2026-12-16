#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <atomic>
#include <dispatch/dispatch.h>
#include <ptrauth.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach_time.h>
#include <strings.h>
#include "DisplayPolicy.h"
#include "Profile.h"
#include "AppRequests.h"
#include "IRNativeAuth.hpp"
#include "NativeLPMPolicy.h"
#include "NativeLPMProfile.h"
extern "C" void *IRLPMFrameContinue=nullptr;
#if !defined(__arm64e__) || !__has_feature(ptrauth_calls) || !__has_feature(ptrauth_returns)
#error ARM64e authenticated calls/returns are required; do not weaken PAC to build.
#endif

using DurationFn = uint32_t (*)(void *);
using GetImageFn = const void *(*)(const char *);
using FindSymbolFn = void *(*)(const void *, const char *);
using HookFn = void (*)(void *, void *, void **);
static std::atomic<uint64_t> gExpiry{0};
static std::atomic<uint64_t> gRevision{0}, gPublishedRevision{0};
static std::atomic<bool> gConflict{false};
static std::atomic<bool> gReady{false}, gBasePolicy{false};
static void IR5Revoke(void);
/* ARM64e Substrate ABI output slot: engine must publish a normally signed
 * original before redirecting execution. A void* cast preserves its signature;
 * the typed call authenticates it. No PAC stripping or untyped raw branch. */
static void *gOriginalRaw = nullptr;
static DurationFn gHardware = nullptr;
static bool gPreferredAttempted = false; // ordinary range/duration hook is one-shot
static bool gNativeAttempted = false; // independent one-shot native patch transaction
// B02: admission inhibition only; policy snapshot mutations remain main-only.
static std::atomic<bool> gPolicyPending{false};
static dispatch_source_t gTimer;
static uint64_t gLeaseTicks;

static bool ConflictName(const char *name) {
    return name && (strcasestr(name, "0hello120hz") || strcasestr(name, "Dynamic120hz"));
}
static void ImageAdded(const struct mach_header *header, intptr_t) {
    for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
        if (_dyld_get_image_header(i) == header && ConflictName(_dyld_get_image_name(i))) {
    gConflict.store(true, std::memory_order_release);
            gExpiry.store(0, std::memory_order_release);
            IR5Revoke();
            return; // latched until process exit; no unloading or patching other writers
        }
    }
}
static uint32_t PreferredDuration(void *self) {
    void *raw = __atomic_load_n(&gOriginalRaw, __ATOMIC_ACQUIRE);
    /* No invented native result if the hook engine violates its original-output
     * contract. No safe transactional rollback is provided by this void API. */
    if (!raw) __builtin_trap();
    DurationFn original = reinterpret_cast<DurationFn>(raw);
    const uint32_t native = original(self); // always call the real original first
    const uint64_t expiry = gExpiry.load(std::memory_order_acquire);
    const uint64_t revision = gPublishedRevision.load(std::memory_order_acquire);
    if (gPolicyPending.load(std::memory_order_acquire) ||
        revision != gRevision.load(std::memory_order_acquire) ||
        !IRSnapshotEnabled(expiry, mach_absolute_time()) || native < 2 ||
        gConflict.load(std::memory_order_acquire)) return native;
    const uint32_t minimum = gHardware(self); // native lower bound, NEVER hooked
    const bool current = !gPolicyPending.load(std::memory_order_acquire) &&
                         revision == gRevision.load(std::memory_order_acquire) &&
                         gExpiry.load(std::memory_order_acquire) == expiry &&
                         IRSnapshotEnabled(expiry, mach_absolute_time()) &&
                         !gConflict.load(std::memory_order_acquire);
    return IRApplyDuration(current, native, minimum);
}

static bool MatchImage(const struct mach_header_64 *h, bool requireNativeLPMPatch = true) {
    if (!h || h->magic != MH_MAGIC_64 || h->cputype != CPU_TYPE_ARM64 ||
        (h->cpusubtype & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E ||
        h->ncmds > 512 || h->sizeofcmds > 1024 * 1024) return false;
    bool uuid = false, text = false, nativeText = false;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(h + 1);
    const uint8_t *end = p + h->sizeofcmds;
    for (uint32_t i = 0; i < h->ncmds; ++i) {
        if (size_t(end - p) < sizeof(load_command)) return false;
        const auto *lc = reinterpret_cast<const load_command *>(p);
        if (lc->cmdsize < sizeof(load_command) || lc->cmdsize > size_t(end - p)) return false;
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(uuid_command)) {
            uuid = memcmp(reinterpret_cast<const uuid_command *>(p)->uuid, kQCUUID, 16) == 0;
        }
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(segment_command_64)) {
            const auto *seg = reinterpret_cast<const segment_command_64 *>(p);
            if (!strncmp(seg->segname, "__TEXT", 16)) {
                text = (seg->initprot & VM_PROT_EXECUTE) &&
                       seg->vmsize >= kPreferredOffset + sizeof(kPreferredPrologue) &&
                       seg->vmsize >= kHardwareOffset + sizeof(kHardwarePrologue);
                nativeText = (seg->initprot & VM_PROT_EXECUTE) &&
                       seg->vmsize >= kIRFrameInfoOffset + sizeof(kIRFrameInfoPrologue) &&
                       seg->vmsize >= kIRLPMGateOffset + sizeof(kIRLPMOriginal) &&
                       seg->vmsize >= kIRDirtyGateOffset + sizeof(kIRLPMDirtyOriginal);
            }
        }
        p += lc->cmdsize;
    }
    return p == end && uuid && text && (!requireNativeLPMPatch || nativeText);
}
static void *ResolveExact(FindSymbolFn find, const void *image, const char *name,
                          void *expected) {
    // MSFindSymbol implementations differ in the extra Mach-O leading '_'.
    // Accept either spelling ONLY when the actual result equals the profiled VA.
    void *a = find(image, name);
    void *b = find(image, name + 1);
    if ((a && a != expected) || (b && b != expected)) return nullptr;
    return (a == expected || b == expected) ? expected : nullptr;
}
#include "NativeLPMFrameOnly.h"
static void TryInstall(bool nativeLPM) {
    // nativeLPM is earned by the caller's real OS-LPM + nominal/fair snapshot.
    // An attempted ordinary hook with no published original is terminal: never
    // retry a possibly partial redirect or install the dependent memory patch.
    if (gConflict.load(std::memory_order_acquire) ||
        (gPreferredAttempted && (!gReady.load(std::memory_order_acquire) ||
                                !nativeLPM || gNativeAttempted))) return;
    auto imageFn = reinterpret_cast<GetImageFn>(dlsym(RTLD_DEFAULT, "MSGetImageByName"));
    auto find = reinterpret_cast<FindSymbolFn>(dlsym(RTLD_DEFAULT, "MSFindSymbol"));
    auto hook = reinterpret_cast<HookFn>(dlsym(RTLD_DEFAULT, "MSHookFunction"));
    if (!imageFn || !find || !hook) return; // unbound: no write/attempt consumed
    const mach_header_64 *header = nullptr;
    for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
        const char *name = _dyld_get_image_name(i);
        if (name && !strcmp(name, kQCPath)) {
            header = reinterpret_cast<const mach_header_64 *>(_dyld_get_image_header(i));
            break;
        }
    }
    if (!header) return;
    if (!MatchImage(header, false)) {
        gPreferredAttempted = true;
        return;
    }
    const void *image = imageFn(kQCPath);
    if (!image) return;

    // Original entry bytes are checked BEFORE the first redirect only. An
    // OFF->ON OS-LPM transition must not reject our own installed trampoline.
    // gHardware is also published once; never rewrite a pointer used by callers.
    if (!gPreferredAttempted) {
        gPreferredAttempted = true;
        auto base = reinterpret_cast<const uint8_t *>(header);
        void *preferred = const_cast<uint8_t *>(base + kPreferredOffset);
        void *hardware = const_cast<uint8_t *>(base + kHardwareOffset);
        if (!ResolveExact(find, image, kPreferredSymbol, preferred) ||
            !ResolveExact(find, image, kHardwareSymbol, hardware) ||
            memcmp(preferred, kPreferredPrologue, sizeof(kPreferredPrologue)) ||
            memcmp(hardware, kHardwarePrologue, sizeof(kHardwarePrologue))) return;
        gHardware = reinterpret_cast<DurationFn>(ptrauth_sign_unauthenticated(
            hardware, ptrauth_key_function_pointer, 0));
        const bool ordinaryAllowed = IRDisplayOrdinaryHookAllowed(true,
            gConflict.load(std::memory_order_acquire));
        if (!ordinaryAllowed) return;
        hook(preferred, reinterpret_cast<void *>(&PreferredDuration), &gOriginalRaw);
        if (__atomic_load_n(&gOriginalRaw, __ATOMIC_ACQUIRE))
            gReady.store(true, std::memory_order_release);
    }

    // The native-only profile and transaction remain independent and one-shot.
    // Failure keeps actual-LPM leases closed without disabling an OFF-state lease.
    const bool nativePatchAllowed = IRDisplayNativeLPMPatchAllowed(true, nativeLPM,
        gConflict.load(std::memory_order_acquire));
    if (nativePatchAllowed && !gNativeAttempted) {
        gNativeAttempted = true;
        if (!gReady.load(std::memory_order_acquire) || !MatchImage(header, true) ||
            gConflict.load(std::memory_order_acquire)) {
            gR5Fault.store(true,std::memory_order_release); return;
        }
        auto patchMemory = reinterpret_cast<IRR5PatchMemoryFn>(dlsym(RTLD_DEFAULT,"MSHookMemory"));
        if (!patchMemory || !IR5Install(header,image,find,patchMemory)) {
            gR5Fault.store(true,std::memory_order_release); return;
        }
        if (gConflict.load(std::memory_order_acquire)) { gR5Auth.revoke(); return; }
    }
}

static bool ReadDisplaySwitch(void) {
    // CF Copy ownership: exactly one release, including invalid-value paths.
    // Never reads/writes original Insulation preferences or supplies a YES default.
    const Boolean synchronized = CFPreferencesSynchronize(CFSTR(IR_DISPLAY_SETTINGS_DOMAIN),
        CFSTR(IR_DISPLAY_SETTINGS_USER), kCFPreferencesAnyHost);
    if (!synchronized) return false;
    CFPropertyListRef value = CFPreferencesCopyValue(CFSTR(IR_DISPLAY_SETTINGS_KEY),
        CFSTR(IR_DISPLAY_SETTINGS_DOMAIN), CFSTR(IR_DISPLAY_SETTINGS_USER), kCFPreferencesAnyHost);
    const bool present = value != nullptr;
    const bool boolean = present && CFGetTypeID(value) == CFBooleanGetTypeID();
    const bool enabled = boolean && CFBooleanGetValue(static_cast<CFBooleanRef>(value));
    if (value) CFRelease(value);
    return IRDisplaySwitchEnabled(synchronized, present, boolean, enabled);
}
static void UpdatePolicy(void) {
    // main-queue serial: delayed notifications carry NO old mode/generation data.
    const uint64_t authExpected=gR5Auth.begin();
    const uint64_t revision = gRevision.fetch_add(1, std::memory_order_acq_rel) + 1;
    gExpiry.store(0, std::memory_order_release);
    gBasePolicy.store(false, std::memory_order_release);
    bool nativeWant=false,nativeSystemLPM=false,snapshotValid=false;int nativeThermal=-1;
    @autoreleasepool {
        @try {
            const bool switchEnabled = ReadDisplaySwitch();
            if (!switchEnabled || revision != gRevision.load(std::memory_order_acquire)) {
                IR5Publish(authExpected,false,revision,0,false,-1,false);
                IRAppSetEnabled(0); // restore only already-owned legal requests; no install
                return;
            }
            // Read the real OS LPM state before installation; do not change it.
            NSProcessInfo *process = NSProcessInfo.processInfo;
            if (!process) @throw [NSException exceptionWithName:NSInternalInconsistencyException
                reason:@"Missing process state" userInfo:nil];
            const bool systemLowPower = process.lowPowerModeEnabled;
            const NSInteger state = process.thermalState;
            nativeSystemLPM=systemLowPower;
            const int thermal = (state == NSProcessInfoThermalStateNominal ||
                                 state == NSProcessInfoThermalStateFair) ? int(state) : -1;
            // Ordinary hook is eligible for either native-LPM state. The
            // separate memory patch is eligible only for actual LPM and a
            // known nominal/fair thermal snapshot.
            const bool nativePatchEligible = systemLowPower && (thermal == 0 || thermal == 1);
            TryInstall(nativePatchEligible);
            nativeThermal=thermal;
            snapshotValid=true; // both reads completed; never a preference fallback
            const bool basePolicy = IRDisplayPolicyEnabled(switchEnabled, snapshotValid, thermal,
                gReady.load(std::memory_order_acquire), gConflict.load(std::memory_order_acquire));
            gBasePolicy.store(basePolicy, std::memory_order_release);
            if (IRDisplayLeaseAllowed(basePolicy, systemLowPower,
                    gR5Ready.load(std::memory_order_acquire), gR5Fault.load(std::memory_order_acquire))) {
                uint64_t now = mach_absolute_time();
                if (!gPolicyPending.load(std::memory_order_acquire) &&
                    gLeaseTicks && now <= UINT64_MAX - gLeaseTicks &&
                    revision == gRevision.load(std::memory_order_acquire)) {
                    gPublishedRevision.store(revision, std::memory_order_release);
                    const uint64_t deadline=now+gLeaseTicks;
                    gExpiry.store(deadline,std::memory_order_release);
                    nativeWant=IRDisplayNativeLPMWanted(basePolicy, systemLowPower,
                        gR5Ready.load(std::memory_order_acquire),gR5Fault.load(std::memory_order_acquire));
                }
            }
        } @catch (NSException *) {
            gExpiry.store(0, std::memory_order_release);
            gBasePolicy.store(false, std::memory_order_release);nativeWant=false;
        }
        // B02: failed native publication is a failed admission, not a live lease.
        if (!IR5Publish(authExpected,nativeWant,revision,gExpiry.load(std::memory_order_acquire),nativeSystemLPM,nativeThermal,snapshotValid) && nativeWant) {
            gExpiry.store(0,std::memory_order_release);
            gBasePolicy.store(false,std::memory_order_release);
        }
        IRAppSetEnabled(IRDisplayBasePolicyReady());
    }
}
static void UpdatePolicyTask(void *) {
    // Function callback ABI; no compiler-generated Block crosses libdispatch.
    UpdatePolicy();
}
static void RestoreAndUpdatePolicyTask(void *) {
    // B02: all policy snapshot writes are main-queue owned; no captured mode.
    gRevision.fetch_add(1, std::memory_order_acq_rel);
    gExpiry.store(0, std::memory_order_release);
    gBasePolicy.store(false, std::memory_order_release);
    gPolicyPending.store(false, std::memory_order_release);
    IRAppSetEnabled(0);
    UpdatePolicy();
}
static void RevokeAndSchedulePolicy(void) {
    // B02: off-main callbacks touch only atomic inhibition and auth revocation.
    // Main task rereads current state. External revoke must defeat in-flight CAS.
    gPolicyPending.store(true, std::memory_order_release);
    IR5Revoke();
    dispatch_async_f(dispatch_get_main_queue(), nullptr, &RestoreAndUpdatePolicyTask);
}
static void DisplaySettingsChanged(CFNotificationCenterRef, void *, CFStringRef,
                                   const void *, CFDictionaryRef) {
    RevokeAndSchedulePolicy();
}

@interface IRDisplayPolicyObserver : NSObject
- (void)powerOrThermalChanged:(NSNotification *)notification;
@end
@implementation IRDisplayPolicyObserver
- (void)powerOrThermalChanged:(NSNotification *)notification {
    (void)notification;
    RevokeAndSchedulePolicy();
}
@end
static IRDisplayPolicyObserver *gPolicyObserver;
static void InitializeDisplayOnMain(void *) {
    @autoreleasepool {
        mach_timebase_info_data_t tb{};
        if (mach_timebase_info(&tb) != KERN_SUCCESS || !tb.numer || !tb.denom) return;
        gLeaseTicks = (3000000000ULL * tb.denom) / tb.numer;
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), nullptr,
            DisplaySettingsChanged, CFSTR(IR_DISPLAY_SETTINGS_NOTIFICATION), nullptr,
            CFNotificationSuspensionBehaviorDeliverImmediately);
        // Strong process-lifetime observer; selector delivery may be off-main,
        // so the method above revokes atomically and hands policy work to main.
        gPolicyObserver = [IRDisplayPolicyObserver new];
        NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
        [center addObserver:gPolicyObserver selector:@selector(powerOrThermalChanged:)
            name:NSProcessInfoThermalStateDidChangeNotification object:nil];
        [center addObserver:gPolicyObserver selector:@selector(powerOrThermalChanged:)
            name:NSProcessInfoPowerStateDidChangeNotification object:NSProcessInfo.processInfo];
        gTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        if (gTimer) {
            dispatch_source_set_timer(gTimer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                                      NSEC_PER_SEC, NSEC_PER_SEC / 10);
            dispatch_source_set_event_handler_f(gTimer, &UpdatePolicyTask);
            dispatch_resume(gTimer);
        }
        UpdatePolicy();
    }
}
__attribute__((constructor)) static void InitializeDisplayModule(void) {
    // dyld immediately replays existing images, then reports later conflicting loads.
    _dyld_register_func_for_add_image(ImageAdded);
    dispatch_async_f(dispatch_get_main_queue(), nullptr, &InitializeDisplayOnMain);
}
/* AppRequests.mm is installed through the guarded policy update when UIKit,
 * a 120-Hz-capable screen, exact CADisplayLink signatures and the hook API are
 * present. It only changes tracked main-runloop requests and keeps the last
 * successfully committed native request for restoration when the lease closes.
 * This remains a request path, not proof of scan-out rate or all-app coverage. */

/* Atomic display-policy snapshots shared with the app-request layer. */
extern "C" int IRDisplayOverrideActive(void) {
    uint64_t expiry = gExpiry.load(std::memory_order_acquire);
    uint64_t revision = gPublishedRevision.load(std::memory_order_acquire);
    return !gPolicyPending.load(std::memory_order_acquire) &&
           gReady.load(std::memory_order_acquire) &&
           revision == gRevision.load(std::memory_order_acquire) &&
           IRSnapshotEnabled(expiry, mach_absolute_time()) &&
           !gConflict.load(std::memory_order_acquire);
}
extern "C" int IRDisplayBasePolicyReady(void) {
    return IRDisplayOverrideActive() &&
           gBasePolicy.load(std::memory_order_acquire);
}
