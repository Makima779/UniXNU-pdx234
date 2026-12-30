#pragma once
#include "PdxCamRCommand.h"

static inline int pdxQuadWrite(void *ctx,const PdxRExpo *e){
    PdxRController *c=(PdxRController*)ctx;
    const int uw=e->sensor==563;
    PdxR *b=&c->bus.current;
    PdxCamHw *h=uw?c->uw.h:b->h;
    if(!h||!h->quad||!h->live||!h->st.sensor_on||!h->cci_open||!h->titan_ready||
       (uw?(h->chip_id!=0x563||h->cci.bus!=1):(!b->p||b->p->sensor!=e->sensor)))return -PDX_CAM_EPERM;
    PdxRearReg r[PDXR_X_REGS];
    const int n=pdxRExpoRegs(e,r);
    if(n<0)return n;
    int rc=0;
    for(int i=0;i<n;i++){
        // Always attempt release of group hold, then end the session on any failure.
        if(rc&&i!=n-1)continue;
        int err;
        if(uw){
            err=pdx_cci_write8(&h->cci,0,0x10,r[i].addr,r[i].value);
            if(c->uw.io_error)err=c->uw.io_error;
        }else{
            uint32_t w=PDX_CCI_CMD_WRITE|(3u<<4)|((uint32_t)(r[i].addr>>8)<<8)|
                       ((uint32_t)(r[i].addr&255u)<<16)|((uint32_t)r[i].value<<24);
            err=pdxRPacket(b,b->p->m->i2c_addr_7bit,&w,1);
        }
        pdx_st_keep(&rc,err);
    }
    return rc;
}

static inline int pdxRouteValid(unsigned route){
    return !(route&~(PDX_ALLOW_IMX888|PDX_MAINS60|3u))&&
           (!!(route&PDX_ALLOW_IMX888)==((route&3u)==PDX_MAIN888));
}
// Caller owns the same HW lock as the diagnostic entry point. Never seed pass bits.
static inline int pdxQuadRun(PdxRController *c,PdxCamHw *h,const PdxCamLiveOps *ops,unsigned route){
    unsigned lens=route&3u;
    if(!pdxRouteValid(route))return -PDX_CAM_EPERM;
    if(!h||!ops||!ops->stop||!ops->ready||!ops->pick)return -PDX_CAM_EINVAL;
    if(!pdx_cam_hw_all_off(h)||h->st.streams_on||(c&&(pdxRBusy(c)||c->cleanup)))return -PDX_CAM_EBUSY;
    if(!lens)return pdx_cam_live_run(h,ops);
    if(!c||!h->ops.now_us)return -PDX_CAM_EINVAL;
    unsigned id=lens==1?563:lens==2?888:650,flags=(route&PDX_ALLOW_IMX888)?1u:0u;
    const unsigned front=PDX_CAM_MOD_IMX663_FRONT,uw=PDX_CAM_MOD_IMX563_BACK_UWIDE;
    const unsigned module=id==563?uw:(id==888?PDX_CAM_MOD_IMX888_BACK_WIDE:PDX_CAM_MOD_IMX650_BACK_TELE);
    const unsigned *pass=&h->passed[front];
    if(ops->stop(ops->ctx))return 0;
    // hw_ro returns the front result but records the rear RPMh checks independently.
    // Re-probe a missing rear bit even if a front session has already run.
    int rc=0;
    if(!(*pass&PDX_CAM_HW_PASS_RO)||!(h->passed[uw]&PDX_CAM_HW_PASS_RO))rc=pdx_cam_hw_ro(h);
    if(rc)return rc;
    if(!(h->passed[uw]&PDX_CAM_HW_PASS_RO))return -PDX_CAM_EAGAIN;
    if(ops->stop(ops->ctx))return 0;
    if(!(h->passed[module]&PDX_CAM_HW_PASS_RO_CAMCC))rc=pdx_cam_hw_bus(h);
    if(rc)return rc;
    if(!(h->passed[module]&PDX_CAM_HW_PASS_RO_CAMCC))return -PDX_CAM_EAGAIN;
    if(!(*pass&PDX_CAM_PASS_SMRO))rc=pdx_cam_stream_ro(h);
    if(!rc&&!(*pass&PDX_CAM_PASS_SMBANK))rc=pdx_cam_stream_bank(h,-1);
    if(!rc&&!(*pass&PDX_CAM_PASS_SMSTEP)){
        do {
            if(ops->stop(ops->ctx)){
                if(h->st.stepping)rc=pdx_cam_stream_off(h);
                return rc;
            }
            rc=pdx_cam_stream_step(h);
        }while(!rc&&h->st.stepping);
        // A lock refusal between steps leaves the previous mapping owned.
        if(rc&&h->st.stepping)(void)pdx_cam_stream_off(h);
    }
    if(rc)return rc;
    const unsigned sm=PDX_CAM_PASS_SMRO|PDX_CAM_PASS_SMBANK|PDX_CAM_PASS_SMSTEP;
    if((*pass&sm)!=sm)return -PDX_CAM_EAGAIN;
    if(lens==PDX_MAIN888){
        // c25 preview has its own C-PHY ring, teardown and grouped CCI path.
        if(ops->stop(ops->ctx))return 0;
        h->main60=!!(route&PDX_MAINS60);
        rc=pdxRLiveRun(&c->bus,h,ops,flags);
        h->main60=0;
        c->cleanup=c->bus.current.cleanup;
        if(!rc&&(c->cleanup||!pdx_cam_hw_all_off(h)||h->st.streams_on))rc=-PDX_CAM_EIO;
        return rc;
    }
    PdxQuad q;
    memset(&q,0,sizeof q);
    q.g=pdxGeometry(lens);q.hz=route&PDX_MAINS60?60:50;
    q.driver=c;q.apply=pdxQuadWrite;
    if(!rc)rc=pdxRExpoMake(id,PDXR_X_LONG,&q.current);
    // c24 level 1..6 have independent complete teardown. Reuse only successful checks.
    for(unsigned level=1;!rc&&level<=7;level++){
        if(ops->stop(ops->ctx))break;
        if(pdxRBusy(c)||!pdx_cam_hw_all_off(h)||h->st.streams_on)return -PDX_CAM_EBUSY;
        unsigned passed=id==563?c->uw.passed:c->bus.passed[id==650];
        if(level<7&&(passed&(1u<<(level-1))))continue;
        if(level==7){
            h->live=ops;h->quad=&q;
            if(id==563)c->uw.expo=PDXR_X_LONG;
            else c->bus.expo=PDXR_X_LONG;
        }
        rc=id==563?pdx563Command(&c->uw,h,id,flags,level,0,0):
                    pdxRCommand(&c->bus,h,id,flags,level,0,0,0,NULL);
        c->cleanup=id==563?c->uw.cleanup:c->bus.current.cleanup;
        h->live=NULL;h->quad=NULL;
        if(!rc&&(c->cleanup||!pdx_cam_hw_all_off(h)||h->st.streams_on))rc=-PDX_CAM_EIO;
    }
    return rc;
}
