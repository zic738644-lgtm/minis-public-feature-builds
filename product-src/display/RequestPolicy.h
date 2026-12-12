#ifndef INSULATION_REQUEST_POLICY_H
#define INSULATION_REQUEST_POLICY_H
#include <stdint.h>
#include <math.h>
typedef struct { float minimum, maximum, preferred; } IRRange;
static inline int IRRangeValid(IRRange r) {
    return isfinite(r.minimum) && isfinite(r.maximum) && isfinite(r.preferred) &&
           r.minimum >= 0 && r.minimum <= r.maximum && r.maximum <= 1000 &&
           r.preferred >= 0 && (r.preferred == 0 ||
               (r.preferred >= r.minimum && r.preferred <= r.maximum));
}
static inline int IRRequestEligible(int policy, int owned, int foreign,
                                    int invalidated, int paused, int maximum) {
    return policy && owned && !foreign && !invalidated && !paused && maximum >= 120;
}
/* Never expand an unsupported display capability. This is a request, not a
 * physical-rate measurement, and does not alter the framebuffer or CPU policy. */
static inline IRRange IRRequestRange(int enabled, IRRange native, int maximum) {
    if (!enabled || maximum < 120 || !IRRangeValid(native)) return native;
    IRRange target = {120.0f,120.0f,120.0f};
    return target;
}
static inline int IRAppModePolicy(int basePolicy, int globalLease, int thermal,
                                  int maximum, int mode) {
    if (basePolicy && globalLease && thermal >= 0 && thermal < 2 && maximum >= 120 && mode >= 0 && mode <= 2) return 1;
    return 0;
}
#endif
