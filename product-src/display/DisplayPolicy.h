#ifndef INSULATION_STANDALONE_DISPLAY_POLICY_H
#define INSULATION_STANDALONE_DISPLAY_POLICY_H
#include <stdint.h>
#include <string.h>
/* Independent UI/reader contract; not the original Insulation preferences. */
#define IR_DISPLAY_SETTINGS_DOMAIN "com.doimty.insulation-display"
#define IR_DISPLAY_SETTINGS_KEY "enabled"
#define IR_DISPLAY_SETTINGS_USER "mobile"
#define IR_DISPLAY_SETTINGS_NOTIFICATION "com.doimty.insulation-display.changed"
/* Missing, wrong-type and failed-sync values all default OFF. */
static inline int IRDisplaySwitchEnabled(int synchronized, int present,
                                        int isBoolean, int value) {
    return synchronized && present && isBoolean && value;
}
/* The existing Insulation CPU/GPU lowPower mode is independent and untouched.
 * The ordinary duration hook is valid in either OS-LPM state; the narrowly
 * scoped native patch is eligible only while real OS LPM is enabled. */
static inline int IRDisplayOrdinaryHookAllowed(int exactProfile, int conflict) {
    return exactProfile && !conflict;
}
static inline int IRDisplayNativeLPMPatchAllowed(int exactProfile, int actualLPM, int conflict) {
    return exactProfile && actualLPM && !conflict;
}
static inline int IRDisplayPolicyEnabled(int switchEnabled, int snapshotValid, int thermal,
                                        int profileReady, int conflict) {
    return switchEnabled && snapshotValid && (thermal == 0 || thermal == 1) && profileReady && !conflict;
}
static inline int IRDisplayLeaseAllowed(int basePolicy, int actualLPM,
                                       int nativeReady, int nativeFault) {
    return basePolicy && (!actualLPM || (nativeReady && !nativeFault));
}
static inline int IRDisplayNativeLPMWanted(int basePolicy, int actualLPM,
                                          int nativeReady, int nativeFault) {
    return basePolicy && actualLPM && nativeReady && !nativeFault;
}
/* Identical lease and native-duration semantics to the verified display input. */
static inline int IRSnapshotEnabled(uint64_t expiry, uint64_t now) {
    return expiry != 0 && now < expiry;
}
static inline uint32_t IRApplyDuration(int enabled, uint32_t original,
                                     uint32_t hardwareMinimum) {
    return enabled && original >= 2 && hardwareMinimum >= 1 && hardwareMinimum <= 2
           ? 2 : original;
}
#endif
