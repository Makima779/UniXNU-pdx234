#pragma once
#include <stdint.h>
#include <stddef.h>
#include "PdxCamBoard.h" /* c16 ABI, read-only include path */
#define REAR_N(a) (sizeof(a)/sizeof((a)[0]))
typedef struct { uint16_t addr; uint8_t value,end; } PdxRearReg;
typedef struct { const PdxRearReg *reg; unsigned n; uint32_t hash; } PdxRearTable;
typedef struct {
    const char *resource;
    uint32_t value; /* mV, Hz or logic level by resource. GPIO supply value 0 means enable, no voltage request */
    uint16_t on_us,off_us;
    uint8_t sid,pin; /* sid 0 for TLMM, never a raw SPMI address */
} PdxRearStep;
typedef struct {uint8_t slave,reg,n,lo,hi; uint16_t wait_us;} PdxRearAct;
enum { REAR_GLOBAL, REAR_PREVIEW, REAR_STILL, REAR_START, REAR_STOP, REAR_BARS, REAR_NORMAL, REAR_TABLES };
/* No caller-supplied bus, regulator, address or step is forwarded to an I/O callback. */
static inline int rearBoardGuard(const PdxCamModuleDesc *m,unsigned flags) {
    if(!m || m->cci_bus>=2 || m->cci_master>1 || m->id>=PDX_CAM_MOD_COUNT ||
       m!=&kPdxCamModules[m->id] || !m->is_cphy || m->num_lanes!=3 ||
       m->lane_assign!=0x210 || m->csiphy_idx>2) return -PDX_CAM_EPERM;
    if(m->id==PDX_CAM_MOD_IMX888_BACK_WIDE && !(flags&1u)) return -PDX_CAM_EPERM;
    return 0;
}
enum { REAR_ALLOW_GPIO72=1u };
