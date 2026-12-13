#import "IRInline120Controller.h"
#import "../row-module/IRInlineDisplayRow.h"
#import <objc/runtime.h>
#import <objc/message.h>
#import <CommonCrypto/CommonDigest.h>
#import "IREntryIdentity.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <math.h>
#include <string.h>

@protocol IRInlineRootAPI <NSObject>
- (NSArray *)specifiers;
- (id)specifierAtIndexPath:(NSIndexPath *)path;
- (NSDictionary *)properties;
@end

static NSBundle *gVendorBundle; // Strong under ARC; assigned only after successful registration.
static dev_t gVendorDevice;
static ino_t gVendorInode;
static bool gPreparing;
static Class gVendorRoot;
static Class gInlineRoot;
static char IRRootBundleKey;

static BOOL IRInlineError(NSError **error, NSInteger code, NSString *description) {
    NSString *stage = [NSString stringWithFormat:@"inline.%ld", (long)code];
    NSString *text = [NSString stringWithFormat:@"%@ [stage=%@ errno=0]", description, stage];
    if (error) *error = [NSError errorWithDomain:@"com.doimty.insulation.inline-ui" code:code
       userInfo:@{NSLocalizedDescriptionKey:text, @"stage":stage, @"errno":@0}];
    return NO;
}

static BOOL IREntryError(NSError **error, const IREntryFailure &failure) {
    NSString *stage = [NSString stringWithUTF8String:failure.stage];
    NSString *text = [NSString stringWithFormat:@"设置入口校验停止 [stage=%@ errno=%d]；未尝试其他路径。", stage, failure.posix];
    if (error) *error = [NSError errorWithDomain:@"com.doimty.insulation.inline-ui" code:failure.code
        userInfo:@{NSLocalizedDescriptionKey:text, @"stage":stage, @"errno":@(failure.posix)}];
    return NO;
}

static char IRLoadedImageAnchor; // Data address: no function-pointer/PAC stripping.
static BOOL IRResolveVendorPath(char *path, size_t capacity, NSError **error) {
    Class entry = IRInline120Controller.class;
    NSBundle *owner = [NSBundle bundleForClass:entry];
    if (entry != objc_getClass("IRInline120Controller") || class_getSuperclass(entry) != PSViewController.class ||
        ![entry isSubclassOfClass:PSViewController.class] || !owner.isLoaded ||
        ![owner.bundleIdentifier isEqual:@"com.doimty.insulation.inline-ui"] ||
        ![owner.infoDictionary[@"CFBundleExecutable"] isEqual:@"InsulationInline120Prefs"] ||
        ![owner.infoDictionary[@"NSPrincipalClass"] isEqual:@"IRInline120Controller"] ||
        ![owner.bundlePath.lastPathComponent isEqual:@"InsulationInline120Prefs.bundle"]) {
        IREntryFailure f; IRFail(&f,130,"anchor.bundle.metadata-or-type"); return IREntryError(error,f);
    }
    NSString *executable = owner.executablePath;
    if (!executable || ![[executable stringByDeletingLastPathComponent].stringByResolvingSymlinksInPath
                         isEqual:owner.bundlePath.stringByResolvingSymlinksInPath]) {
        IREntryFailure f; IRFail(&f,130,"anchor.bundle.executable"); return IREntryError(error,f);
    }
    Dl_info local = {};
    if (!dladdr(&IRLoadedImageAnchor,&local) || !local.dli_fname) {
        IREntryFailure f; IRFail(&f,130,"anchor.dladdr"); return IREntryError(error,f);
    }
    NSString *canonical = executable.stringByResolvingSymlinksInPath;
    IREntryFailure f;
    if (!IRResolveSibling(executable.fileSystemRepresentation,class_getImageName(entry),local.dli_fname,
                          canonical.fileSystemRepresentation,path,capacity,&f))
        return IREntryError(error,f);
    return YES;
}

static void IRCommonCryptoHash(const unsigned char *bytes, size_t length, unsigned char *digest, unsigned type) {
    if (type == 1) CC_SHA1(bytes,(CC_LONG)length,digest);
    else CC_SHA256(bytes,(CC_LONG)length,digest);
}
static BOOL IRVerifyVendorExecutable(const IRVendorFile &file, NSError **error) {
    IREntryFailure f;
    return IRReadVerifyVendor(file,IRCommonCryptoHash,&f) ? YES : IREntryError(error,f);
}
static BOOL IRClassBelongsToVendor(Class cls, const IRVendorFile &file, NSError **error) {
    IREntryFailure f;
    return IRImageMatchesVendor(file,cls ? class_getImageName(cls) : nullptr,&f) ? YES : IREntryError(error,f);
}
static BOOL IRBundleMatchesVendor(NSBundle *bundle, const IRVendorFile &file, NSError **error) {
    // NSBundle may intern prior instances: refuse an alias to a different frozen path.
    if (!bundle || ![bundle.bundleIdentifier isEqual:@"com.doimty.insulation-prefs"] ||
        ![bundle.bundlePath isEqual:[NSString stringWithUTF8String:file.bundle]] ||
        ![bundle.executablePath isEqual:[NSString stringWithUTF8String:file.executable]] ||
        ![bundle.infoDictionary[@"CFBundleExecutable"] isEqual:@"InsulationPrefs"]) {
        IREntryFailure f; IRFail(&f,121,"vendor.bundle.identity"); return IREntryError(error,f);
    }
    IREntryFailure f;
    return IRImageMatchesVendor(file,bundle.executablePath.fileSystemRepresentation,&f) ? YES : IREntryError(error,f);
}

struct IRPrepareScope {
    bool &flag;
    explicit IRPrepareScope(bool &f) : flag(f) { flag = true; }
    ~IRPrepareScope() { flag = false; }
};

static id IRInlineRootBundle(id self, SEL command) {
    (void)command;
    return objc_getAssociatedObject(self, &IRRootBundleKey) ?: gVendorBundle;
}

static CGFloat IRInlineRootHeight(id self, SEL command, UITableView *table, NSIndexPath *indexPath) {
    struct objc_super base = { self, gVendorRoot };
    const CGFloat original = ((CGFloat (*)(struct objc_super *, SEL, id, id))objc_msgSendSuper)
        (&base, command, table, indexPath);
    if (![NSThread isMainThread] || !isfinite(original) || original <= 0) return original;
    id<IRInlineRootAPI> root = (id<IRInlineRootAPI>)self;
    id<IRInlineRootAPI> specifier = [root specifierAtIndexPath:indexPath];
    NSDictionary *properties = [specifier properties];
    id identifier = [properties isKindOfClass:NSDictionary.class] ? properties[@"id"] : nil;
    return [identifier isKindOfClass:NSString.class] && [identifier isEqual:@"toggles"] ? original + 52.0 : original;
}

static Class IRRegisterInlineRoot(Class original, NSError **error) {
    if (gInlineRoot) {
        if (class_getSuperclass(gInlineRoot) == original && objc_getClass("IRInline120Root20261212") == gInlineRoot)
            return gInlineRoot;
        IRInlineError(error, 110, @"本地设置控制器注册身份冲突。"); return Nil;
    }
    Method height = class_getInstanceMethod(original, @selector(tableView:heightForRowAtIndexPath:));
    Method bundle = class_getInstanceMethod(original, @selector(bundle));
    if (!height || strcmp(method_getTypeEncoding(height), "d32@0:8@16@24") || !bundle ||
        !class_getInstanceMethod(original, @selector(specifierAtIndexPath:))) {
        IRInlineError(error, 111, @"原设置的资源或行高方法合同不匹配。"); return Nil;
    }
    if (objc_getClass("IRInline120Root20261212")) {
        IRInlineError(error, 112, @"发现非本模块注册的同名控制器，未替换。"); return Nil;
    }
    Class cls = objc_allocateClassPair(original, "IRInline120Root20261212", 0);
    if (!cls) { IRInlineError(error, 113, @"无法创建本地设置控制器。"); return Nil; }
    if (!class_addMethod(cls, @selector(bundle), (IMP)IRInlineRootBundle, method_getTypeEncoding(bundle)) ||
        !class_addMethod(cls, @selector(tableView:heightForRowAtIndexPath:), (IMP)IRInlineRootHeight, method_getTypeEncoding(height))) {
        objc_disposeClassPair(cls); IRInlineError(error, 114, @"本地设置方法注册失败。"); return Nil;
    }
    gVendorRoot = original;
    objc_registerClassPair(cls);
    gInlineRoot = cls;
    return cls;
}

static Class IRPrepareInlineClasses(NSError **error) {
    if (![NSThread isMainThread]) { IRInlineError(error, 120, @"设置界面必须在主线程打开。"); return Nil; }
    if (gPreparing) { IREntryFailure f; IRFail(&f,134,"prepare.reentrant"); IREntryError(error,f); return Nil; }
    IRPrepareScope preparing(gPreparing);
    char resolved[PATH_MAX];
    if (!IRResolveVendorPath(resolved,sizeof(resolved),error)) return Nil;
    IRVendorFile file; IREntryFailure failure;
    if (!IROpenVendor(resolved,file,&failure)) { IREntryError(error,failure); return Nil; }
    if (!IRVerifyVendorExecutable(file,error)) return Nil;
    if (gVendorBundle && (![gVendorBundle.bundlePath isEqual:[NSString stringWithUTF8String:file.bundle]] ||
        gVendorDevice != file.identity.st_dev || gVendorInode != file.identity.st_ino)) {
        IRFail(&failure,135,"vendor.prior-success.identity"); IREntryError(error,failure); return Nil;
    }
    NSBundle *bundle = [NSBundle bundleWithPath:[NSString stringWithUTF8String:file.bundle]];
    if (!IRBundleMatchesVendor(bundle,file,error)) return Nil;
    // Refuse pre-existing conflicting classes before invoking any loader side effects.
    for (NSString *name in @[@"RootListController", @"InsulationTogglesCell"]) {
        Class existing = NSClassFromString(name);
        if (existing && !IRClassBelongsToVendor(existing,file,error)) return Nil;
    }
    if (!IRVendorStillCurrent(file,&failure)) { IREntryError(error,failure); return Nil; }
    NSError *loadError = nil;
    if (!bundle.isLoaded && ![bundle loadAndReturnError:&loadError]) {
        // A failed load can have effects: do not unload, undo registration, or try another path.
        int captured = [loadError.domain isEqual:NSPOSIXErrorDomain] ? (int)loadError.code : 0;
        NSString *description = [NSString stringWithFormat:@"原设置bundle加载失败 [stage=vendor.bundle.load errno=%d]：%@；未尝试其他路径。",
            captured, loadError.localizedDescription ?: @"未提供底层原因"];
        if (error) *error = [NSError errorWithDomain:@"com.doimty.insulation.inline-ui" code:121
            userInfo:@{NSLocalizedDescriptionKey:description, @"stage":@"vendor.bundle.load", @"errno":@(captured),
                       NSUnderlyingErrorKey:loadError ?: [NSError errorWithDomain:NSCocoaErrorDomain code:0 userInfo:nil]}];
        return Nil;
    }
    if (!IRBundleMatchesVendor(bundle,file,error) || !IRVerifyVendorExecutable(file,error)) return Nil;
    Class root = NSClassFromString(@"RootListController");
    Class toggles = NSClassFromString(@"InsulationTogglesCell");
    if (!IRClassBelongsToVendor(root,file,error) || !IRClassBelongsToVendor(toggles,file,error)) return Nil;
    if (![root isSubclassOfClass:NSClassFromString(@"PSListController")] ||
        ![toggles isSubclassOfClass:NSClassFromString(@"PSTableCell")]) {
        IRFail(&failure,122,"vendor.class.superclass"); IREntryError(error,failure); return Nil;
    }
    // Check the real file used by the original Root before parsing any specifiers.
    NSURL *rootURL = [bundle URLForResource:@"Root" withExtension:@"plist"];
    NSData *rootData = rootURL ? [NSData dataWithContentsOfURL:rootURL] : nil;
    NSDictionary *plist = rootData ? [NSPropertyListSerialization propertyListWithData:rootData options:NSPropertyListImmutable format:NULL error:NULL] : nil;
    if (![plist isKindOfClass:NSDictionary.class]) {
        IRInlineError(error, 123, @"主页面配置缺失或无效。"); return Nil;
    }
    NSArray *items = plist[@"items"];
    NSArray *identifiers = @[@"status-group", @"status", @"mode-group", @"mode", @"toggles-group", @"toggles"];
    if (![items isKindOfClass:NSArray.class] || items.count != identifiers.count) {
        IRInlineError(error, 124, @"主页面配置仍含旧子页或署名区；请核对本版文件。"); return Nil;
    }
    for (NSUInteger i = 0; i < identifiers.count; ++i) {
        if (![items[i] isKindOfClass:NSDictionary.class] || ![items[i][@"id"] isEqual:identifiers[i]]) {
            IRInlineError(error, 125, @"主页面配置顺序不匹配。"); return Nil;
        }
    }
    if (![items.lastObject[@"cellClass"] isEqual:@"IRInlineDisplayTogglesCell20261212"]) {
        IRInlineError(error, 126, @"主页面第五行控件类型不匹配。"); return Nil;
    }
    // Register the cell before original Root can resolve its cellClass string.
    Class cell = IRRegisterInlineDisplayCell(toggles, error);
    if (!cell) return Nil;
    if (!IRVendorStillCurrent(file,&failure)) { IREntryError(error,failure); return Nil; }
    Class inlineRoot = IRRegisterInlineRoot(root, error);
    if (!inlineRoot) return Nil;
    gVendorDevice = file.identity.st_dev; gVendorInode = file.identity.st_ino;
    gVendorBundle = bundle; // Strong success-only ownership; errors are never cached.
    return inlineRoot;
}

@interface IRInline120Controller ()
@property(nonatomic,strong) UIViewController *vendorController;
@property(nonatomic,strong) UILabel *errorLabel;
@property(nonatomic,strong) UIButton *retryButton;
- (void)installOriginalPage;
@end

@implementation IRInline120Controller
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Insulation";
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    [self installOriginalPage];
    [self irRefreshRecordingMenu];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self irRefreshRecordingMenu];
}
- (BOOL)irRecorderPresent {
    NSString *base = [[NSBundle bundleForClass:IRInline120Controller.class].bundlePath stringByDeletingLastPathComponent];
    NSString *path = [base stringByAppendingPathComponent:@"ReplayKitMax.bundle"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
    if (![info[@"CFBundleIdentifier"] isEqual:@"com.ps.replaykitmax"] || ![info[@"CFBundleShortVersionString"] isEqual:@"1.1.0"]) return NO;
    NSString *lib = [base stringByDeletingLastPathComponent];
    return [NSFileManager.defaultManager isReadableFileAtPath:[lib stringByAppendingPathComponent:@"MobileSubstrate/DynamicLibraries/ReplayKitMax.dylib"]] || [NSFileManager.defaultManager isReadableFileAtPath:[[lib stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"usr/lib/TweakInject/ReplayKitMax.dylib"]];
}
- (void)irRefreshRecordingMenu {
    NSArray<NSString *> *keys = @[@"RPEnabled", @"RPHighFPSCapture", @"RPHEVCCapture"];
    NSArray<NSString *> *labels = @[@"原画录屏", @"最高 120 FPS", @"HEVC 编码"];
    NSUserDefaults *prefs = [self irRecorderPresent] ? [[NSUserDefaults alloc] initWithSuiteName:@"com.apple.replayd"] : nil;
    BOOL ready = [prefs synchronize];
    NSDictionary *values = ready ? [prefs persistentDomainForName:@"com.apple.replayd"] : nil;
    for (NSString *key in keys) if (values[key] && CFGetTypeID((__bridge CFTypeRef)values[key]) != CFBooleanGetTypeID()) ready = NO;
    BOOL master = [values[keys[0]] ?: @YES boolValue];
    NSMutableArray *items = [NSMutableArray array];
    __weak IRInline120Controller *owner = self;
    for (NSUInteger i=0; i<keys.count; ++i) {
        NSString *key = keys[i];
        BOOL on = values[key] ? [values[key] boolValue] : i==0;
        UIAction *action = [UIAction actionWithTitle:labels[i] image:nil identifier:nil handler:^(UIAction *sender) {
            (void)sender;
            IRInline120Controller *page = owner;
            if (![page irRecorderPresent] || ![prefs synchronize]) { [page irRefreshRecordingMenu]; return; }
            NSDictionary *now = [prefs persistentDomainForName:@"com.apple.replayd"];
            if (![(now ?: @{}) isEqual:(values ?: @{})]) { [page irRefreshRecordingMenu]; return; }
            [prefs setBool:!on forKey:key];
            BOOL saved = [prefs synchronize] && [[[prefs persistentDomainForName:@"com.apple.replayd"] objectForKey:key] isEqual:@(!on)];
            [page irRefreshRecordingMenu];
            if (!saved) {
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"未能确认录屏设置" message:@"请在 ReplayKit Max 中核对。" preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
                [page presentViewController:alert animated:YES completion:nil];
            }
        }];
        if (!ready || (i && !master)) action.attributes = UIMenuElementAttributesDisabled;
        action.state = ready && on ? UIMenuElementStateOn : UIMenuElementStateOff;
        [items addObject:action];
    }
    NSString *title = ready ? @"ReplayKit Max 偏好 · 下次录屏，以照片原片为准" : @"未检测到可配置的 ReplayKit Max 1.1.0";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"录屏" menu:[UIMenu menuWithTitle:title children:items]];
}
- (void)showError:(NSString *)text {
    if (!self.errorLabel) {
        UILabel *label = [UILabel new];
        label.numberOfLines = 0;
        label.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
        label.adjustsFontForContentSizeCategory = YES;
        label.textColor = UIColor.systemRedColor;
        label.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:label]; self.errorLabel = label;
        UIButton *retry = [UIButton buttonWithType:UIButtonTypeSystem];
        [retry setTitle:@"重试加载" forState:UIControlStateNormal];
        [retry addTarget:self action:@selector(installOriginalPage) forControlEvents:UIControlEventTouchUpInside];
        retry.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:retry]; self.retryButton = retry;
        UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
        [NSLayoutConstraint activateConstraints:@[
            [label.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20],
            [label.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20],
            [label.topAnchor constraintEqualToAnchor:safe.topAnchor constant:24],
            [retry.topAnchor constraintEqualToAnchor:label.bottomAnchor constant:16],
            [retry.centerXAnchor constraintEqualToAnchor:safe.centerXAnchor]
        ]];
    }
    self.errorLabel.text = [@"设置界面接入未完成：\n" stringByAppendingString:text ?: @"未知加载错误"];
    self.errorLabel.hidden = NO; self.retryButton.hidden = NO;
}
- (void)installOriginalPage {
    if (self.vendorController) return; // No duplicate child or controls on repeat.
    if (![NSThread isMainThread]) return;
    UIViewController *child = nil;
    @try {
        NSError *error = nil;
        Class root = IRPrepareInlineClasses(&error);
        if (!root) { [self showError:error.localizedDescription]; return; }
        id allocated = [root alloc];
        if (![allocated respondsToSelector:@selector(initForContentSize:)] ||
            ![allocated respondsToSelector:@selector(setRootController:)] ||
            ![allocated respondsToSelector:@selector(setParentController:)] ||
            ![allocated respondsToSelector:@selector(setSpecifier:)]) {
            [self showError:@"原主控制器初始化合同不匹配。"]; return;
        }
        // Matches the device libprefs creator (0x6698..0x6718): typed CGSize init,
        // then root/parent/specifier, before the first request for child.view.
        child = [(PSViewController *)allocated initForContentSize:self.view.bounds.size];
        if (!child) { [self showError:@"原主控制器初始化失败。"]; return; }
        objc_setAssociatedObject(child, &IRRootBundleKey, gVendorBundle, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [(PSViewController *)child setRootController:self.rootController];
        [(PSViewController *)child setParentController:self];
        [(PSViewController *)child setSpecifier:self.specifier];
        NSArray *parsed = [(id<IRInlineRootAPI>)child specifiers];
        NSArray *ids = @[@"status-group", @"status", @"mode-group", @"mode", @"toggles-group", @"toggles"];
        BOOL correct = [parsed isKindOfClass:NSArray.class] && parsed.count == ids.count;
        for (NSUInteger i = 0; correct && i < ids.count; ++i) {
            id item = parsed[i];
            correct = [item respondsToSelector:@selector(properties)] &&
                [[(id<IRInlineRootAPI>)item properties][@"id"] isEqual:ids[i]];
        }
        if (!correct) {
            [self showError:@"原主页面未解析出本版六项布局；未展示旧缓存界面。"]; return;
        }
        [self addChildViewController:child];
        UIView *content = child.view;
        content.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:content];
        [NSLayoutConstraint activateConstraints:@[
            [content.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
            [content.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
            [content.topAnchor constraintEqualToAnchor:self.view.topAnchor],
            [content.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]
        ]];
        [child didMoveToParentViewController:self];
        self.vendorController = child;
        self.errorLabel.hidden = YES; self.retryButton.hidden = YES;
    } @catch (NSException *exception) {
        // Balance containment even when view construction fails. No late callbacks.
        if (child.parentViewController == self) {
            [child willMoveToParentViewController:nil];
            if (child.isViewLoaded) [child.view removeFromSuperview];
            [child removeFromParentViewController];
        }
        [self showError:[NSString stringWithFormat:@"%@：%@", exception.name, exception.reason ?: @"未提供原因"]];
    }
}
@end
