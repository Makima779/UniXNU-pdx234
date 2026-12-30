#pragma once
#define PDXR_WITH_563 1
#include "PdxCamRRun.h"
#if PDXR_WITH_563
#include "PdxCam563Run.h"
#endif
typedef struct {
    PdxRSession bus;
#if PDXR_WITH_563
    Pdx563 uw;
#endif
    unsigned slot,valid,bytes;
    int cleanup;
} PdxRController;
static inline int pdxRBusy(const PdxRController *c){
#if PDXR_WITH_563
    if(c->uw.prepared||c->uw.cleanup)return 1;
#endif
    return c->bus.current.prepared||c->bus.current.cleanup;
}
/* Only decimal sensor flags level still bars actuator. c23, 888: actuator 11 reads the module calibration (level 4); on the still mode
 * 12 clears 3206, 13 clears 3205 and 3206, 14 sends the calibration read before.
 * c24: 21 and 22 on the 888 still mode send the Aux table alone, and Aux, LRC and QSC as the vendor does; 31..34 on the preview of any
 * rear sensor pick an exposure step (PdxCamRExpo.h), level 5 to 7. */
static inline int pdxRDispatch(PdxRController *c,PdxCamHw *h,const char *p,const PdxRCal *cal){
    if(!c||!h||!p)return -PDX_CAM_EINVAL;
    unsigned a[6]={0};
    c->valid=c->bytes=c->slot=0;
    for(unsigned i=0;i<6;i++){
        while(*p==' ')p++;
        if(*p<'0'||*p>'9')return -PDX_CAM_EINVAL;
        do{
            a[i]=10u*a[i]+(unsigned)(*p++-'0');
            if(a[i]>999)return -PDX_CAM_EINVAL;
        }while(*p>='0'&&*p<='9');
        if(i<5&&*p!=' ')return -PDX_CAM_EINVAL;
    }
    while(*p==' '||*p=='\r'||*p=='\n')p++;
    if(*p)return -PDX_CAM_EINVAL;
    if(pdxRBusy(c)&&a[2])return -PDX_CAM_EBUSY;
#if PDXR_WITH_563
    if(a[0]==563){
        const unsigned expo=a[5]>=31u&&a[5]<=34u?a[5]-30u:0u;
        if(expo){
            if(a[2]<PDX563_MODE||a[2]>PDX563_FRAME||a[3]||a[4])return -PDX_CAM_EINVAL;
            a[5]=0;
        }
        if(c->bus.current.prepared||c->bus.current.cleanup||a[5]>4u||(a[5]&&a[2]!=7u))return -PDX_CAM_EPERM;
        c->uw.variant=a[5]; /* c20: the actuator field is free for this fixed-focus module. c21: pdx563Value */
        c->uw.expo=expo;
        int rc=pdx563Command(&c->uw,h,563,a[1],a[2],a[3],a[4]);
        c->cleanup=c->uw.cleanup;
        if(!rc&&a[2]==7&&h->st.frame_valid){c->bytes=pdx563Layout(a[3]).bytes;c->valid=1;}
        return rc;
    }
    if(c->uw.prepared||c->uw.cleanup)return -PDX_CAM_EBUSY;
#endif
#if PDXR_WITH_888
    /* Only this exact non-streaming command may open the extra SPI windows. */
    if(a[0]==888&&a[5]==15u){
        if(a[1]!=REAR_ALLOW_GPIO72||a[2]!=PDXR_ID||a[3]||a[4])return -PDX_CAM_EPERM;
        c->bus.variant=PDXR_V_INSPECT;a[5]=0;
    }
#endif
    if(a[0]==888&&a[5]>=11u&&a[5]<=14u){c->bus.variant=a[5]-10u;a[5]=0;}
    if(a[0]==888&&(a[5]==21u||a[5]==22u)){c->bus.variant=a[5]-16u;a[5]=0;}
    if(a[5]>=31u&&a[5]<=34u){c->bus.expo=a[5]-30u;a[5]=0;}
#ifdef PDX_LENS_PARK
    if(a[5])return -PDX_CAM_EPERM; // no direct actuator bypass of live EN
#endif
    int rc=pdxRCommand(&c->bus,h,a[0],a[1],a[2],a[3],a[4],a[5],cal);
    const PdxR *b=&c->bus.current;
    c->cleanup=b->cleanup;
    if(!rc&&a[2]==7&&h->st.frame_valid){
        c->bytes=pdxRLayout(b->p,b->still).bytes;c->slot=b->slot;c->valid=1;
    }
    return rc;
}
