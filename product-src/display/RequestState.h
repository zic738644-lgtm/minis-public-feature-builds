#ifndef INSULATION_REQUEST_STATE_H
#define INSULATION_REQUEST_STATE_H
#include "RequestPolicy.h"
/* Pure-C state shared by the real request hooks and HOST regression tests.
 * Commit only AFTER the corresponding native setter returns successfully.
 * No thread ownership is implied: the Objective-C caller owns that contract. */
typedef struct {
    IRRange range;
    int64_t fps;
    int kind; /* 0: range, 1: FPS */
    int valid;
    int forced;
    int uncertain; /* possible partial internal write; still owes restoration */
} IRRequestState;
static inline int IRFPSValid(int64_t fps) { return fps >= 0 && fps <= 1000; }
static inline void IRCommitRange(IRRequestState *s, IRRange range) {
    s->range = range; s->kind = 0; s->valid = IRRangeValid(range); s->forced = 0; s->uncertain = 0;
}
static inline void IRCommitFPS(IRRequestState *s, int64_t fps) {
    s->fps = fps; s->kind = 1; s->valid = IRFPSValid(fps); s->forced = 0; s->uncertain = 0;
}
/* None=0, force=1, restore-range=2, restore-FPS=3.
 * Planning never changes state; a throwing native call cannot lose restore debt. */
static inline int IRRequestHasDebt(const IRRequestState *s) { return s->forced || s->uncertain; }
static inline int IRRequestAction(const IRRequestState *s, int eligible) {
    if (s->uncertain) return s->kind == 1 ? 3 : 2;
    if (eligible && s->valid && !s->forced) return 1;
    if (!eligible && s->forced) return s->kind == 1 ? 3 : 2;
    return 0;
}
static inline void IRRequestActionSucceeded(IRRequestState *s, int action) {
    if (action == 1) { s->forced = 1; s->uncertain = 0; }
    if (action == 2 || action == 3) { s->forced = 0; s->uncertain = 0; }
}
#endif
