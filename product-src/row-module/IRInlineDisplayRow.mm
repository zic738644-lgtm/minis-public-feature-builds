#import "IRInlineDisplayRow.h"
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <cmath>
#include <cstdlib>
#include <cstring>

#if !__has_feature(objc_arc)
#error IRInlineDisplayRow_requires_ARC
#endif
static_assert(sizeof(CGFloat) == 8 && sizeof(CGRect) == 32, "64-bit CGRect ABI required");

// Declarations document selectors; implementations remain in the loaded original image.
@protocol IRInlineOriginalABI20261212 <NSObject>
- (void)setupContent;
- (void)reloadFromModel;
- (void)layoutCardContent:(CGRect)rect;
- (UIView *)card;
- (UILabel *)headingLabel;
- (NSArray *)rows;
- (UIView *)icon;
- (UILabel *)title;
- (UISwitch *)toggle;
- (UIView *)divider;
- (void)setSymbol:(NSString *)symbol color:(UIColor *)color size:(CGFloat)size traits:(UITraitCollection *)traits;
- (void)irInlineDisplayChanged20261212:(UISwitch *)sender;
@end

static Class gOriginal;
static Class gRegistered;
static Class gTile;
static Class gRow;
static char kStateKey;
static const char *const kClassName = "IRInlineDisplayTogglesCell20261212";
static CFStringRef const kDomain = CFSTR("com.doimty.insulation-display");
static CFStringRef const kKey = CFSTR("enabled");
static CFStringRef const kMobile = CFSTR("mobile");
static CFStringRef const kChanged = CFSTR("com.doimty.insulation-display.changed");

@interface IRInlineDisplayRowState20261212 : NSObject
@property(nonatomic, weak) UIView *card;
@property(nonatomic, strong) UIView *icon;
@property(nonatomic, strong) UILabel *title;
@property(nonatomic, strong) UISwitch *toggle;
@property(nonatomic, strong) UIView *divider;
@property(nonatomic) BOOL busy;
@property(nonatomic) BOOL building;
@property(nonatomic) BOOL attemptedRead;
@property(nonatomic) BOOL laidOut;
@property(nonatomic) BOOL lastKnown;
@property(nonatomic) BOOL hasKnown;
@end
@implementation IRInlineDisplayRowState20261212
@end

// Runtime extracts each slot, removing frame offsets; no stripping digits from structs.
// Only standard ObjC qualifiers and quoted object-class names are compatible.
static const char *IRUnqualified(const char *s) {
    if (!s) return "";
    while (*s && std::strchr("rnNoORV", *s)) ++s;
    return s;
}
static bool IRTypeEqual(const char *actual, const char *expected) {
    actual = IRUnqualified(actual); expected = IRUnqualified(expected);
    if (!std::strcmp(expected, "@")) {
        if (!std::strcmp(actual, "@")) return true;
        size_t n = std::strlen(actual);
        return n >= 3 && actual[0] == '@' && actual[1] == '"' &&
            std::strchr(actual + 2, '"') == actual + n - 1;
    }
    return !std::strcmp(actual, expected);
}
static bool IRMethod(Class cls, SEL sel, const char *result,
                     unsigned extraCount = 0, const char *a = nullptr,
                     const char *b = nullptr, const char *c = nullptr,
                     const char *d = nullptr) {
    if (!cls || !class_respondsToSelector(cls, sel)) return false;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getNumberOfArguments(m) != 2 + extraCount) return false;
    const char *args[] = {"@", ":", a, b, c, d};
    char *t = method_copyReturnType(m);
    bool ok = IRTypeEqual(t, result); std::free(t);
    for (unsigned i = 0; ok && i < extraCount + 2; ++i) {
        t = method_copyArgumentType(m, i);
        ok = IRTypeEqual(t, args[i]); std::free(t);
    }
    return ok;
}
static id IRGet(id obj, SEL sel) {
    if (!obj || ![obj respondsToSelector:sel] || !IRMethod(object_getClass(obj), sel, "@"))
        return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}
static IRInlineDisplayRowState20261212 *IRState(id cell) {
    id state = objc_getAssociatedObject(cell, &kStateKey);
    return [state isKindOfClass:[IRInlineDisplayRowState20261212 class]] ? state : nil;
}

// Missing is a valid default NO. Sync failure and non-CFBoolean are UNKNOWN, not false.
static bool IRRead(BOOL *value, bool *present = nullptr) {
    if (present) *present = false;
    if (!CFPreferencesSynchronize(kDomain, kMobile, kCFPreferencesAnyHost)) return false;
    CFPropertyListRef raw = CFPreferencesCopyValue(kKey, kDomain, kMobile, kCFPreferencesAnyHost);
    bool ok = !raw || CFGetTypeID(raw) == CFBooleanGetTypeID();
    if (ok) *value = raw ? CFBooleanGetValue((CFBooleanRef)raw) : NO;
    if (present) *present = raw && ok;
    if (raw) CFRelease(raw);
    return ok;
}
struct IRPreferenceResult { bool readable; bool confirmed; BOOL value; };
static IRPreferenceResult IRSave(BOOL requested) {
    // SetValue is void: failure afterwards may still leave a partial write.
    CFPreferencesSetValue(kKey, requested ? kCFBooleanTrue : kCFBooleanFalse,
                          kDomain, kMobile, kCFPreferencesAnyHost);
    const bool saved = CFPreferencesSynchronize(kDomain, kMobile, kCFPreferencesAnyHost);
    BOOL actual = NO; bool present = false;
    const bool read = IRRead(&actual, &present); // Reconcile even when save sync failed.
    const bool confirmed = saved && read && present && actual == requested;
    if (confirmed)
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
                                             kChanged, nullptr, nullptr, true);
    return {read, confirmed, actual};
}
static void IRSetStatus(IRInlineDisplayRowState20261212 *s, BOOL known, BOOL value,
                        NSString *message) {
    s.toggle.enabled = known;
    // An unknown read must not present the user's attempted value as confirmed.
    [s.toggle setOn:(known ? value : (s.hasKnown ? s.lastKnown : NO)) animated:NO];
    if (known) { s.hasKnown = YES; s.lastKnown = value; }
    s.toggle.accessibilityValue = known ? (value ? @"读回：开" : @"读回：关") : @"状态未知";
    s.toggle.accessibilityHint = message;
}
static void IRHide(IRInlineDisplayRowState20261212 *s) {
    s.laidOut = NO;
    s.icon.hidden = YES; s.title.hidden = YES;
    s.toggle.hidden = YES; s.divider.hidden = YES;
}

// All getters are checked before typed messages; only read original objects.
static bool IRContext(id cell, UIView **cardOut, UILabel **headingOut, id *lastOut) {
    id card = IRGet(cell, @selector(card));
    id heading = IRGet(cell, @selector(headingLabel));
    id rows = IRGet(cell, @selector(rows));
    if (![card isKindOfClass:[UIView class]] || ![heading isKindOfClass:[UILabel class]] ||
        ![rows isKindOfClass:[NSArray class]] || [rows count] != 4) return false;
    for (id row in (NSArray *)rows) {
        if (![row isKindOfClass:gRow] ||
            ![IRGet(row, @selector(icon)) isKindOfClass:gTile] ||
            ![IRGet(row, @selector(title)) isKindOfClass:[UILabel class]] ||
            ![IRGet(row, @selector(toggle)) isKindOfClass:[UISwitch class]] ||
            ![IRGet(row, @selector(divider)) isKindOfClass:[UIView class]]) return false;
    }
    if (((UILabel *)heading).superview != card) return false;
    id last = [(NSArray *)rows objectAtIndex:3];
    if (((UIView *)IRGet(last, @selector(icon))).superview != card ||
        ((UIView *)IRGet(last, @selector(title))).superview != card ||
        ((UIView *)IRGet(last, @selector(toggle))).superview != card ||
        ((UIView *)IRGet(last, @selector(divider))).superview != card) return false;
    if (cardOut) *cardOut = card;
    if (headingOut) *headingOut = heading;
    if (lastOut) *lastOut = last;
    return true;
}
static bool IRBound(id cell, IRInlineDisplayRowState20261212 *s) {
    UIView *card = nil;
    return IRState(cell) == s && IRContext(cell, &card, nullptr, nullptr) && s.card == card &&
        s.icon.superview == card && s.title.superview == card &&
        s.toggle.superview == card && s.divider.superview == card;
}
static void IRDecorate(IRInlineDisplayRowState20261212 *s, id last, id cell) {
    UILabel *originalTitle = IRGet(last, @selector(title));
    UISwitch *originalSwitch = IRGet(last, @selector(toggle));
    UIView *originalDivider = IRGet(last, @selector(divider));
    s.title.font = originalTitle.font ?: [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    s.title.textColor = originalTitle.textColor ?: UIColor.labelColor;
    s.toggle.onTintColor = originalSwitch.onTintColor ?: UIColor.systemOrangeColor;
    s.divider.backgroundColor = originalDivider.backgroundColor;
    ((void (*)(id, SEL, NSString *, UIColor *, CGFloat, UITraitCollection *))objc_msgSend)
        (s.icon, @selector(setSymbol:color:size:traits:), @"display", UIColor.systemOrangeColor,
         (CGFloat)15, [(UIView *)cell traitCollection]);
}
static IRInlineDisplayRowState20261212 *IREnsure(id cell) {
    UIView *card = nil; id last = nil;
    IRInlineDisplayRowState20261212 *s = IRState(cell);
    if (!IRContext(cell, &card, nullptr, &last)) { if (s) IRHide(s); return nil; }
    if (!s) {
        s = [IRInlineDisplayRowState20261212 new];
        objc_setAssociatedObject(cell, &kStateKey, s, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (s.building) return nil;
    s.building = YES;
    @try {
        if (s.card != card || !s.icon || !s.title || !s.toggle || !s.divider) {
            [s.icon removeFromSuperview]; [s.title removeFromSuperview];
            [s.toggle removeFromSuperview]; [s.divider removeFromSuperview];
            s.card = card;
            s.attemptedRead = NO; s.laidOut = NO;
            s.icon = [[gTile alloc] initWithFrame:CGRectZero];
            s.title = [[UILabel alloc] initWithFrame:CGRectZero];
            s.title.text = @"低频 120 高刷";
            s.toggle = [[UISwitch alloc] initWithFrame:CGRectZero];
            s.toggle.accessibilityLabel = @"低频 120 高刷";
            s.toggle.enabled = NO;
            [s.toggle addTarget:cell action:@selector(irInlineDisplayChanged20261212:)
              forControlEvents:UIControlEventValueChanged];
            s.divider = [[UIView alloc] initWithFrame:CGRectZero];
        }
        if (![s.icon isKindOfClass:gTile] || ![s.title isKindOfClass:[UILabel class]] ||
            ![s.toggle isKindOfClass:[UISwitch class]] || ![s.divider isKindOfClass:[UIView class]]) {
            IRHide(s); return nil;
        }
        // Repeated setup/reload/layout never duplicates our four views or the original rows.
        if (s.icon.superview != card) [card addSubview:s.icon];
        if (s.title.superview != card) [card addSubview:s.title];
        if (s.toggle.superview != card) [card addSubview:s.toggle];
        if (s.divider.superview != card) [card addSubview:s.divider];
        IRDecorate(s, last, cell);
        if (!IRBound(cell, s)) { IRHide(s); return nil; }
        s.icon.hidden = !s.laidOut; s.title.hidden = !s.laidOut;
        s.toggle.hidden = !s.laidOut; s.divider.hidden = !s.laidOut;
    } @catch (NSException *exception) {
        (void)exception; IRHide(s); return nil;
    } @finally { s.building = NO; }
    return s;
}
static void IRRefresh(id cell, IRInlineDisplayRowState20261212 *s) {
    if (!s || s.busy) return;
    __attribute__((objc_precise_lifetime)) id keepAlive = cell;
    (void)keepAlive;
    s.busy = YES; s.attemptedRead = YES;
    @try {
        BOOL value = NO;
        bool ok = IRRead(&value);
        if (IRBound(cell, s))
            IRSetStatus(s, ok, value, ok ? @"独立显示偏好；不代表硬件帧率已生效" : @"读取失败；状态未知，刷新后重试");
    } @finally { s.busy = NO; }
}

static void IRSetup(id self, SEL cmd) {
    struct objc_super sup = { self, gOriginal };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, cmd);
    if (![NSThread isMainThread]) return; // Original remains same-thread; never dispatch it.
    IRInlineDisplayRowState20261212 *s = IRState(self);
    if (s.busy || s.building) return;
    IRRefresh(self, IREnsure(self));
}
static void IRReload(id self, SEL cmd) {
    struct objc_super sup = { self, gOriginal };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, cmd);
    if (![NSThread isMainThread]) return;
    IRInlineDisplayRowState20261212 *s = IRState(self);
    if (s.busy || s.building) return;
    IRRefresh(self, IREnsure(self));
}
static void IRLayout(id self, SEL cmd, CGRect content) {
    struct objc_super sup = { self, gOriginal };
    ((void (*)(struct objc_super *, SEL, CGRect))objc_msgSendSuper)(&sup, cmd, content);
    if (![NSThread isMainThread]) return;
    IRInlineDisplayRowState20261212 *s = IRState(self);
    if (s.busy || s.building) return;
    s = IREnsure(self);
    if (!s) return;
    // Recovery from an initially unbound setup: exactly one initial read, not a layout poll.
    if (!s.attemptedRead) IRRefresh(self, s);
    if (!IRBound(self, s)) { IRHide(s); return; }
    UILabel *heading = nil; id last = nil;
    if (!IRContext(self, nullptr, &heading, &last)) { IRHide(s); return; }
    const CGFloat w = content.size.width;
    const CGFloat y = std::ceil(heading.font.lineHeight) + 20 + 4 * 52;
    CGSize size = [s.toggle sizeThatFits:CGSizeZero];
    CGFloat titleHeight = std::ceil(s.title.font.lineHeight);
    UIView *originalDivider = IRGet(last, @selector(divider));
    CGFloat dividerHeight = originalDivider.frame.size.height;
    if (!std::isfinite(w) || w < 90 || !std::isfinite(y) ||
        !std::isfinite(content.size.height) || content.size.height < y + 52 ||
        !std::isfinite(size.width) || !std::isfinite(size.height) ||
        size.width <= 0 || size.height <= 0 || !std::isfinite(titleHeight) ||
        !std::isfinite(dividerHeight) || dividerHeight < 0) { IRHide(s); return; }
    // Original layout ignores rect.origin; divisor/pixel height comes from its final divider.
    s.icon.frame = CGRectMake(16, y + 11, 30, 30);
    s.toggle.frame = CGRectMake(w - 16 - size.width, y + std::floor((52-size.height)*0.5),
                                size.width, size.height);
    s.title.frame = CGRectMake(58, y + std::floor((52-titleHeight)*0.5),
                               std::fmax(0, w-82-size.width), titleHeight);
    s.divider.frame = CGRectMake(58, y, w-58, dividerHeight);
    s.laidOut = YES;
    s.icon.hidden = NO; s.title.hidden = NO; s.toggle.hidden = NO; s.divider.hidden = NO;
}
static void IRChanged(id self, SEL, UISwitch *sender) {
    if (![NSThread isMainThread]) return;
    IRInlineDisplayRowState20261212 *s = IRState(self);
    if (!s || s.busy || s.building || sender != s.toggle || !IRBound(self, s)) return;
    __attribute__((objc_precise_lifetime)) id keepAlive = self;
    (void)keepAlive;
    s.busy = YES;
    const IRPreferenceResult result = IRSave(sender.on);
    if (IRBound(self, s)) {
        IRSetStatus(s, result.readable, result.value, result.confirmed ? @"已保存并发送显示刷新通知；实际帧率由系统决定" :
                    @"保存未确认，未发送通知；当前仅为读回值，可能已有部分写入");
    }
    s.busy = NO;
}

static Class IRFail(NSError **error, NSInteger code, NSString *reason) {
    if (error) *error = [NSError errorWithDomain:@"IRInlineDisplayRow20261212" code:code
                                      userInfo:@{NSLocalizedDescriptionKey:reason}];
    return Nil;
}
Class IRRegisterInlineDisplayCell(Class originalToggles, NSError **error) {
    if (error) *error = nil;
    if (![NSThread isMainThread]) return IRFail(error, 1, @"Registration requires main thread");
    if (!originalToggles || originalToggles != objc_lookUpClass("InsulationTogglesCell") ||
        ![originalToggles isSubclassOfClass:[UIView class]])
        return IRFail(error, 2, @"Original loaded InsulationTogglesCell required");
    Class existing = objc_lookUpClass(kClassName);
    if (existing) {
        if (existing == gRegistered && originalToggles == gOriginal &&
            class_getSuperclass(existing) == originalToggles &&
            method_getImplementation(class_getInstanceMethod(existing, @selector(setupContent))) == (IMP)IRSetup &&
            method_getImplementation(class_getInstanceMethod(existing, @selector(reloadFromModel))) == (IMP)IRReload &&
            method_getImplementation(class_getInstanceMethod(existing, @selector(layoutCardContent:))) == (IMP)IRLayout &&
            method_getImplementation(class_getInstanceMethod(existing, @selector(irInlineDisplayChanged20261212:))) == (IMP)IRChanged)
            return existing;
        return IRFail(error, 3, @"Fixed class name belongs to another registration or was modified");
    }
    if (gRegistered) return IRFail(error, 4, @"Registration identity no longer matches runtime");
    if (!IRMethod(originalToggles, @selector(setupContent), "v") ||
        !IRMethod(originalToggles, @selector(reloadFromModel), "v") ||
        !IRMethod(originalToggles, @selector(layoutCardContent:), "v", 1, @encode(CGRect)) ||
        !IRMethod(originalToggles, @selector(card), "@") ||
        !IRMethod(originalToggles, @selector(headingLabel), "@") ||
        !IRMethod(originalToggles, @selector(rows), "@"))
        return IRFail(error, 5, @"Original cell selectors or ABI mismatch");
    Class row = objc_lookUpClass("InsToggleRow");
    Class tile = objc_lookUpClass("InsIconTile");
    if (!row || !tile || ![tile isSubclassOfClass:[UIView class]] ||
        !IRMethod(tile, @selector(initWithFrame:), "@", 1, @encode(CGRect)) ||
        !IRMethod(tile, @selector(setSymbol:color:size:traits:), "v", 4, "@", "@", @encode(CGFloat), "@") ||
        !IRMethod(row, @selector(icon), "@") || !IRMethod(row, @selector(title), "@") ||
        !IRMethod(row, @selector(toggle), "@") || !IRMethod(row, @selector(divider), "@"))
        return IRFail(error, 6, @"Original row or icon typed interface unavailable; no guessed fallback");
    SEL action = @selector(irInlineDisplayChanged20261212:);
    if (class_getInstanceMethod(originalToggles, action))
        return IRFail(error, 7, @"Independent action selector already exists in original hierarchy");
    Class cls = objc_allocateClassPair(originalToggles, kClassName, 0);
    if (!cls) return IRFail(error, 8, @"Could not allocate independent subclass");
    // Runtime-validated original encodings preserve exact by-value CGRect signature and offsets.
    bool added = class_addMethod(cls, @selector(setupContent), (IMP)IRSetup,
        method_getTypeEncoding(class_getInstanceMethod(originalToggles, @selector(setupContent)))) &&
        class_addMethod(cls, @selector(reloadFromModel), (IMP)IRReload,
        method_getTypeEncoding(class_getInstanceMethod(originalToggles, @selector(reloadFromModel)))) &&
        class_addMethod(cls, @selector(layoutCardContent:), (IMP)IRLayout,
        method_getTypeEncoding(class_getInstanceMethod(originalToggles, @selector(layoutCardContent:)))) &&
        class_addMethod(cls, action, (IMP)IRChanged, "v@:@");
    if (!added) {
        objc_disposeClassPair(cls);
        return IRFail(error, 9, @"Could not add complete method set; unregistered allocation disposed");
    }
    gOriginal = originalToggles; gTile = tile; gRow = row;
    objc_registerClassPair(cls);
    gRegistered = cls;
    return cls;
}
