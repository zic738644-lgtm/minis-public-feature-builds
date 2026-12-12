#ifndef INSULATION_REQUEST_LIFECYCLE_H
#define INSULATION_REQUEST_LIFECYCLE_H
#include "RequestState.h"
#include <stddef.h>
#include <string.h>
/* Caller serializes ONLY this metadata; never hold its lock over native calls.
 * Modes are a set (repeated add of one mode is not a reference count).
 * Unsupported/overflow modes poison admission, not the native operation. */
#define IR_MODE_LIMIT 8
#define IR_MODE_UNITS 64
#define IR_RECORD_LIMIT 128
typedef struct { uint16_t units[IR_MODE_UNITS]; unsigned length; } IRMode;
typedef struct {
    IRRequestState request;
    uint64_t serial, nativeVersion, epoch;
    unsigned busy, foreignBusy, modeCount, plans;
    int tainted, uncertainOwner, invalidated, observedBirth, admitted;
    IRMode modes[IR_MODE_LIMIT];
} IRLifecycle;
typedef struct { uint64_t serial, epoch; int foreign; } IROperation;
typedef struct { uint64_t version, epoch; int action; IRRequestState native; } IRPlan;
static inline int IRModeEqual(const IRMode *a, const IRMode *b) {
    return a->length<=IR_MODE_UNITS && b->length<=IR_MODE_UNITS &&
           a->length == b->length && !memcmp(a->units,b->units,a->length*sizeof(uint16_t));
}
static inline void IRLifeBirth(IRLifecycle *s, int completeObservation, int main) {
    if(completeObservation && main)s->observedBirth=1;
    else s->tainted=1;
}
static inline IROperation IRLifeBegin(IRLifecycle *s, int foreign) {
    IROperation op = {++s->serial, ++s->epoch, foreign};
    ++s->busy; if (foreign) { ++s->foreignBusy; s->tainted=1; }
    return op;
}
static inline void IRLifeEnd(IRLifecycle *s, IROperation op, int success) {
    --s->busy; if(op.foreign) --s->foreignBusy;
    if(!success) { s->tainted=1;if(s->request.valid)s->request.uncertain=1; } /* partial side effects */
}
static inline void IRLifeRange(IRLifecycle *s, IROperation op, IRRange value) {
    if(op.serial >= s->nativeVersion) { IRCommitRange(&s->request,value); s->nativeVersion=op.serial; }
    else { s->tainted=1; s->request.uncertain=1; }
}
static inline void IRLifeFPS(IRLifecycle *s, IROperation op, int64_t value) {
    if(op.serial >= s->nativeVersion) { IRCommitFPS(&s->request,value); s->nativeVersion=op.serial; }
    else { s->tainted=1; s->request.uncertain=1; }
}
static inline int IRLifeModeIndex(const IRLifecycle *s, const IRMode *mode) {
    for(unsigned i=0;i<s->modeCount;++i)if(IRModeEqual(&s->modes[i],mode))return (int)i;
    return -1;
}
static inline void IRLifeAdd(IRLifecycle *s, const IRMode *mode) {
    if(!mode || mode->length>IR_MODE_UNITS) { s->tainted=1;return; }
    if(IRLifeModeIndex(s,mode)>=0)return;
    if(s->modeCount==IR_MODE_LIMIT) { s->tainted=1;return; }
    s->modes[s->modeCount++]=*mode;
}
static inline void IRLifeRemove(IRLifecycle *s, const IRMode *mode) {
    if(!mode || mode->length>IR_MODE_UNITS) { s->tainted=1;s->uncertainOwner=1;return; }
    int i=IRLifeModeIndex(s,mode);if(i<0)return;
    s->modes[i]=s->modes[--s->modeCount];
}
static inline void IRLifeMainAdd(IRLifecycle *s, IROperation op, const IRMode *mode) {
    if(s->epoch!=op.epoch || s->busy!=1 || s->plans) {
        s->tainted=1;s->uncertainOwner=1;return;
    }
    IRLifeAdd(s,mode);
    /* A successful serialized main add reacquires this known membership. It
     * never clears foreign history or resurrects an invalidated identity. */
    if(mode && mode->length && mode->length<=IR_MODE_UNITS && IRLifeModeIndex(s,mode)>=0)
        s->uncertainOwner=0;
}
static inline void IRLifeMainRemove(IRLifecycle *s, IROperation op, const IRMode *mode) {
    if(s->epoch!=op.epoch || s->busy!=1 || s->plans) {
        s->tainted=1;s->uncertainOwner=1;return;
    }
    IRLifeRemove(s,mode);
    /* Common-mode aliasing and native duplicate-registration semantics are not
     * independently proven. After any remove, retain the set for debt/history,
     * but do not newly force this identity; main add can reacquire rollback
     * authority only. This deliberately narrows support rather than inventing
     * native reference counts. */
    s->tainted=1;if(s->modeCount)s->uncertainOwner=1;
}
static inline int IRLifeOwner(const IRLifecycle *s) {
    return s->modeCount && !s->uncertainOwner && !s->invalidated && !s->busy && !s->plans;
}
static inline int IRLifeCanForce(const IRLifecycle *s) {
    return IRLifeOwner(s) && !s->tainted && s->observedBirth && s->admitted;
}
static inline int IRLifeAdmit(size_t count) { return count<IR_RECORD_LIMIT; }
static inline int IRLifeRetire(const IRLifecycle *s) {
    return !s->busy && !s->plans && !IRRequestHasDebt(&s->request) &&
           (s->invalidated || !s->modeCount);
}
static inline IRPlan IRLifePlan(const IRLifecycle *s, int policy) {
    IRPlan p = {s->nativeVersion,s->epoch,0,s->request};
    if(IRLifeOwner(s))p.action=IRRequestAction(&s->request,policy&&IRLifeCanForce(s));
    return p;
}
/* Reserve a possible rollback obligation BEFORE an internal write. This is not
 * a successful-native commit: even a throwing force can have written partially. */
static inline void IRLifeStartPlan(IRLifecycle *s, IRPlan p) {
    ++s->plans;
    if(p.action==1)s->request.uncertain=1;
}
static inline void IRLifeFinishPlan(IRLifecycle *s, IRPlan p, int success) {
    --s->plans;
    if(!success) { s->tainted=1;s->request.uncertain=1;return; }
    if(s->nativeVersion!=p.version || s->epoch!=p.epoch) {
        /* A late old force/restore may have overwritten a nested newer setter. */
        s->request.uncertain=1;s->tainted=1;return;
    }
    IRRequestActionSucceeded(&s->request,p.action);
}
/* Forward only the SAME link's setter-family conversion. A different link's
 * native setter must always be captured, even on the same thread. */
static inline int IRLifeForwardSame(const void *callingLink, const void *enteredLink) {
    return callingLink && callingLink==enteredLink;
}
static inline int IRLifeForwardConversion(const void *callingLink, const void *enteredLink,
                                         int callingOperation, int enteredOperation) {
    return IRLifeForwardSame(callingLink,enteredLink) && callingOperation!=enteredOperation;
}
#endif
