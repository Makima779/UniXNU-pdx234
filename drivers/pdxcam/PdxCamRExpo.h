#pragma once
/* c24. Exposure and gain of the three rear preview modes. The modes as extracted run at their highest frame rate (563: 2.2 ms, 650: 5.6 ms,
 * 888: 8.3 ms a frame) with 2.1, 2.7 and 8.1 ms of light and hardly any gain, which is why the first pictures were almost black.
 * libcammw.so: registers and order are onSetExposureSetting (IMX563 @12ddc0, IMX650 @12ac80, IMX888 @132fa4) between the two halves of
 * onSetGroupHold @122270; the coding is convertExposureSetting @1209b0: gain register x = M-M/gain, digital gain 8.8, lines rounded down to an
 * even number, frame length = max(lines+margin, the mode's own). M, the step and the longest frame are DEFAULT_SENSOR_INFO, margin, line time and
 * largest gain DEFAULT_PARAMS of the mode. onPrepareStreaming @bc5bc calls it after the mode table and before the test pattern.
 * The vendor also moves the IMX888 line length from 1b50 to 1c4e there; this does not, and counts with the line time of 1b50 (modes 8, 9, 14).
 * The command picks one of four steps. No value of it reaches the bus. */
#include "PdxCamRearTypes.h"
enum { PDXR_X_GAIN4=1,PDXR_X_LONG,PDXR_X_LONG4,PDXR_X_LONGMAX,PDXR_X_END };
#define PDXR_X_NS10 300000000u              /* 30 ms, three periods of the light of a 50 Hz lamp, in 0.1 ns */
#define PDXR_X_REGS 17u
typedef struct { unsigned sensor,margin,ns10,fll,longest,m,most; } PdxRExpoMode;   /* most: gain as a factor */
static const PdxRExpoMode pdxRExpoModes[]={
    {563, 96,14085,0x0634,0x00ffffu, 1024, 8},
    {650, 64,27372,0x07ec,0xffffffu,  256, 8},
    {888, 80,25706,0x0ca8,0x00ffffu,16384,32}};   /* 128 in the preview modes, 32 in the full-size one: the lower of the two */
typedef struct { unsigned sensor,lines,fll,x; } PdxRExpo;
static inline const PdxRExpoMode *pdxRExpoMode(unsigned sensor){
    for(unsigned i=0;i<REAR_N(pdxRExpoModes);i++)if(pdxRExpoModes[i].sensor==sensor)return pdxRExpoModes+i;
    return NULL;
}
static inline int pdxRExpoMake(unsigned sensor,unsigned step,PdxRExpo *e){
    const PdxRExpoMode *m=pdxRExpoMode(sensor);
    if(!m||!e||!step||step>=PDXR_X_END)return -PDX_CAM_EINVAL;
    const unsigned gain=step==PDXR_X_LONG?1u:step==PDXR_X_LONGMAX?m->most:4u;
    e->sensor=sensor;
    e->lines=(step==PDXR_X_GAIN4?m->fll-m->margin:PDXR_X_NS10/m->ns10)&~1u;
    e->fll=e->lines+m->margin>m->fll?e->lines+m->margin:m->fll;
    e->x=m->m-m->m/gain;
    return 0;
}
/* The limits once more, on the numbers themselves, then the writes in the vendor's order. Returns their count. */
static inline int pdxRExpoRegs(const PdxRExpo *e,PdxRearReg out[PDXR_X_REGS]){
    const PdxRExpoMode *m=e?pdxRExpoMode(e->sensor):NULL;
    if(!m||!out||e->lines<2u||(e->lines&1u)||e->lines>PDXR_X_NS10/m->ns10||e->fll<m->fll||e->fll>m->longest||
       e->lines>e->fll-m->margin||e->x>m->m-m->m/m->most)return -PDX_CAM_EPERM;
    unsigned n=0;
#define PUT(a,v) out[n++]=(PdxRearReg){(uint16_t)(a),(uint8_t)(v),0}
    if(e->sensor==650){
        PUT(0x0b04,1);
        PUT(0x014d,e->lines>>16);PUT(0x014e,e->lines>>8);PUT(0x014f,e->lines);
        PUT(0x0149,e->x);
        PUT(0x0155,e->fll>>16);PUT(0x0156,e->fll>>8);PUT(0x0157,e->fll);
        PUT(0x014a,1);PUT(0x014b,0);
        PUT(0x0b04,0);
        return (int)n;
    }
    PUT(0x0104,1);
    PUT(0x0202,e->lines>>8);PUT(0x0203,e->lines);PUT(0x0204,e->x>>8);PUT(0x0205,e->x);
    PUT(0x0224,e->lines>>8);PUT(0x0225,e->lines);
    PUT(0x0340,e->fll>>8);PUT(0x0341,e->fll);
    if(e->sensor==888){PUT(0x3150,0);PUT(0x3151,0);}else PUT(0x3100,0);      /* the long-exposure shift */
    PUT(0x020e,1);PUT(0x020f,0);PUT(0x0218,1);PUT(0x0219,0);
    if(e->sensor==888)PUT(0x3827,0);
    PUT(0x0104,0);
#undef PUT
    return (int)n;
}
/* What a register of the mode table holds after that. */
static inline uint8_t pdxRExpoWant(unsigned sensor,unsigned step,uint16_t addr,uint8_t table){
    PdxRExpo e;
    PdxRearReg r[PDXR_X_REGS];
    if(!step||pdxRExpoMake(sensor,step,&e))return table;
    const int n=pdxRExpoRegs(&e,r);
    for(int i=0;i<n;i++)if(r[i].addr==addr)table=r[i].value;
    return table;
}
