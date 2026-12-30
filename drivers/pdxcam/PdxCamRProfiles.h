#define PDXR_WITH_888 1
#pragma once
#include "PdxCamRearTypes.h"
#include "PdxCamImx888Regs.h"
#include "PdxCamImx650Regs.h"

typedef struct {
 unsigned sensor;
 const PdxCamModuleDesc *m;
 const PdxRearStep *power;
 unsigned n,gate,timer,timerGate,phyGate,rx;
 unsigned width[2],height[2];
 uint64_t rate[2];
 const PdxRearTable *tables;
} PdxRProfile;
/* camcc-kalama.ko verified by extract.py. Sony template and mode offsets in link.csv. */
static const PdxRProfile pdxRProfiles[]={
 {888,kPdxCamModules+0,imx888Power,8,72,0x15ab8,0x15be4,0x15be8,0x01202102,{4000,8704},{3000,6016},{7131433333,7131433333},imx888Tables},
 {650,kPdxCamModules+1,imx650Power,11,73,0x15980,0x15aac,0x15ab0,0x01102102,{2112,4224},{1512,3024},{7076566666,7241133333},imx650Tables},
};
static inline const PdxRProfile *pdxRFind(unsigned id){
 for(unsigned j=0;j<REAR_N(pdxRProfiles);j++) if(pdxRProfiles[j].sensor==id)return pdxRProfiles+j;
 return NULL;
}
