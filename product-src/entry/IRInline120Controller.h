#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>

// Declaration only. The real Preferences framework owns this class and its ABI.
@interface PSViewController : UIViewController
- (instancetype)initForContentSize:(CGSize)size;
- (id)rootController;
- (void)setRootController:(id)controller;
- (void)setParentController:(id)controller;
- (id)specifier;
- (void)setSpecifier:(id)specifier;
@end

@interface IRInline120Controller : PSViewController
@end
