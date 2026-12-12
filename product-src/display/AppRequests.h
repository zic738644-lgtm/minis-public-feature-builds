#ifndef INSULATION_APP_REQUESTS_H
#define INSULATION_APP_REQUESTS_H
#ifdef __cplusplus
extern "C" {
#endif
/* Main-queue-only, idempotent setup; missing classes/APIs stay pass-through. */
void IRAppInstall(void);
/* Publish base feature eligibility; system LPM is resolved per app below. */
void IRAppSetEnabled(int enabled);
/* Global WindowServer lease and pre-LPM base eligibility, respectively. */
int IRDisplayOverrideActive(void);
int IRDisplayBasePolicyReady(void);
#ifdef __cplusplus
}
#endif
#endif
