#import <Foundation/Foundation.h>

// Fresh, generic compiler fixture. No initializer, hook, swizzle or app logic.
@interface MetadataProbeBase : NSObject
- (NSUInteger)metadataProbeValue;
@end
@implementation MetadataProbeBase
- (NSUInteger)metadataProbeValue { return 17; }
@end

@interface MetadataProbeChild : MetadataProbeBase
@end
@implementation MetadataProbeChild
- (NSUInteger)metadataProbeValue { return [super metadataProbeValue] + 1; }
@end
