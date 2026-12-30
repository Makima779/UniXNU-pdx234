#pragma once
#include "gate.h"
#ifdef __cplusplus
extern "C" {
#endif
int pdx_request(int,unsigned long,void *);
int pdx_disconnect(int);
int pdx_shutdown(void);
void pdx_session_fault(void);
int pdx_session_allowed(unsigned);
int pdx_diagnose(unsigned level, uint32_t result[6]);
int pdx_vpu_is_unhealthy(void);
int pdx_vpu_is_powered(void);
uint32_t pdx_vpu_caps_cache_hits(void);
void pdx_vpu_on_display_sleep(void);
void pdx_vpu_on_display_wake(void);
#ifdef __cplusplus
}
#endif
