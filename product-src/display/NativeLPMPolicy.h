#ifndef IR_R5_NATIVE_POLICY_H
#define IR_R5_NATIVE_POLICY_H
#include <stdint.h>
#include <limits.h>
static inline uint32_t IRR5Merge(uint16_t flags,int priorVeto,int allowLPM) {
 return (uint32_t)(priorVeto || ((flags&(1u<<11))!=0) || ((flags&(1u<<6))&&!allowLPM));
}
static inline uint64_t IRR5NextRevoked(uint64_t s) {
 return s>UINT64_MAX-3 ? UINT64_MAX-1 : (s&~1ULL)+2ULL;
}
#endif
