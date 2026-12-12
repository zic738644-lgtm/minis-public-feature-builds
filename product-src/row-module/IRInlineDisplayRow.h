#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Call on main thread after the original Prefs image is loaded, before resolving cellClass.
/// Returns Nil + NSError on ABI/name conflict; never swizzles or changes an existing instance.
/// Compile IRInlineDisplayRow.mm with ARC, Objective-C++, and an iOS UIKit/CoreFoundation SDK.
FOUNDATION_EXPORT Class _Nullable IRRegisterInlineDisplayCell(Class originalToggles,
                                                             NSError * _Nullable * _Nullable error);
NS_ASSUME_NONNULL_END
