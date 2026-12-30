#pragma once
#include "PdxCamRLink.h"
static inline int pdxRQuiesce(PdxR *b){
    PdxCamHw *h=b->h;
    PdxCamStream *s=&h->st;
    int first=0;
    PDX_HW_STEP(h,".halt",s->rdi_on);
    if(s->rdi_on){
        uint32_t ctrl=0;
        int rc=h->ops.rd(h->ops.ctx,PDX_CSID(0x504),&ctrl);
        if(!rc) rc=pdx_hw_wr(h,PDX_CSID(0x504),ctrl&~3u);
        pdx_st_keep(&first,rc);
    }
    if(s->sensor_on){
        PDX_HW_STEP(h,".stop",0);
        int rc=pdxRTable(b,REAR_STOP);
        /* A failed stop is recorded and reset low is forced. */
        if(rc) pdx_st_keep(&first,pdx_hw_set_gpio(h,b->p->m->reset_gpio,0));
        pdx_st_keep(&first,rc);
        pdx_hw_delay(h,70000); s->sensor_on=0;
    }
    PDX_HW_STEP(h,"wm-off",s->wm_on);
    if(s->wm_on){
        int rc=pdx_hw_wr(h,PDX_CSID(0x1400),0);
        if(!rc&&pdx_hw_rd(h,PDX_CSID(0x1400))!=0) rc=-PDX_CAM_EIO;
        if(rc){ s->stuck=1;return rc; }
    }
    PDX_HW_STEP(h,"noc-off",s->noc_on);
    if(pdx_noc_off(h)){ s->stuck=1;return -PDX_CAM_EBUSY; }
    s->wm_on=0;
    s->stuck=0;
    PDX_HW_STEP(h,"rx-off",s->rx_on);
    if(s->rdi_on||s->rx_on){
        static const uint32_t off[]={0x500,0xf0,0x90,0x1218,0xa0,0x204,0x200};
        for(unsigned i=0;i<REAR_N(off);i++) pdx_st_keep(&first,pdx_hw_wr(h,PDX_CSID(off[i]),0));
        pdx_st_keep(&first,pdx_csid_reset(h));
        s->rdi_on=s->rx_on=0;
    }
    PDX_HW_STEP(h,"phy-off",s->phy_on);
    if(s->phy_on){
        int rc=pdxRPhyWrite(b,0x1014,0);
        pdx_st_keep(&rc,pdxRPhyWrite(b,0x1000,1));
        if(rc) return rc;
        s->phy_on=0;
    }
    PDX_HW_STEP(h,"detach",s->attached);
    if(s->attached){
        if(pdx_smmu_fault(h,"rear end")) pdx_st_keep(&first,-PDX_CAM_EIO);
        int rc=pdx_smmu_detach(h);
        if(rc||s->streams_on||s->attached){s->stuck=1;return rc?rc:-PDX_CAM_EBUSY;}
        pdx_st_keep(&first,pdx_smmu_healthy(h));
    }
    return first;
}
static inline int pdxRDown(PdxR *b){
    if(!b||!b->h||!b->prepared) return -PDX_CAM_EINVAL;
    PdxCamHw *h=b->h;
    int first=pdxRQuiesce(b);
    if(h->st.stuck||h->st.attached||h->st.streams_on||h->st.phy_on) return first?first:-PDX_CAM_EBUSY;
    PDX_HW_STEP(h,"clk-off",b->clocks);
    for(unsigned i=4;i-->1;){
        int rc=pdxRClock(b,i,0);
        if(rc) return rc;
    }
    PDX_HW_STEP(h,"ife-off",b->ife);
    if(b->ife){
        int rc=pdx_ife_off_path(h,1);
        if(rc) return rc;
        b->ife=0;
    }
    PDX_HW_STEP(h,"cci-off",h->cci_open);
    if(h->cci_open){
        b->io_error=0;
        pdx_cci_shutdown(&h->cci);
        pdx_st_keep(&first,b->io_error);
        h->cci_open=0;
    }
    if(b->cciClock){
        int rc=pdxRCciClock(b,0);
        if(rc) return rc;
    }
    PDX_HW_STEP(h,"reset",0);
    if(b->reset){
        int rc=pdx_hw_set_gpio(h,b->p->m->reset_gpio,0);if(rc)return rc;
        pdx_hw_delay(h,b->p->power[b->p->n+1].off_us);
        b->reset=0;
    }
    if(b->clocks&1){
        int rc=pdxRClock(b,0,0);
        if(rc) return rc;
        pdx_hw_delay(h,b->p->power[b->p->n].off_us);
    }
    PDX_HW_STEP(h,"titan",0);
    if(h->titan_ready||h->bus_on||h->clocks_on||h->gdsc_raised) {int rc=pdx_hw_titan_off(h);if(rc)return rc;}
    while(b->rails){
        unsigned n=b->rails-1;
        PDX_HW_STEP(h,b->p->power[n].resource,0);
        int rc=pdxRRail(b,n,0);
        if(rc) return rc;
        pdx_hw_delay(h,b->p->power[n].off_us);
        b->rails=n;
    }
    if(b->hub){int rc=pdx_hw_hub_off(h);if(rc)return rc;b->hub=0;}
    PDX_HW_STEP(h,"pins",b->gateCfg);
    {int rc=pdxRGateRestore(b);if(rc)return rc;} /* rails are off; stays pending and blocks the next run until it works */
    pdx_st_keep(&first,pdx_hw_pins_restore(h));
    if(h->power.undo_error_count!=b->power_errors||!pdx_cam_hw_all_off(h)) pdx_st_keep(&first,-PDX_CAM_EIO);
    if(!first) b->prepared=0;
    return first;
}
