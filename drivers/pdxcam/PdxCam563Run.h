#pragma once
#include "PdxCam563Backend.h"
/* Service holds the camera mutex until pdx563Run returns. Preserve b and h on
 * stuck/cleanup errors. Never let a command payload provide rates or pointers. */
/* getStreamingModeInfo @12f8dc, ResourceMgr::startSensorCsi @15662c.
 * Both selected modes use floor(2036570000 * 10 / 3) and 17 * 200000000. */
#define PDX563_RATE 6788566666ull
#define PDX563_SETTLE 3400000000ull

static const unsigned pdx563Rails[]={
    PDX_CAM_VREG_PMIC0_VIN7,PDX_CAM_VREG_PMIC0_CS,PDX_CAM_VREG_SLG51000_LDO7,
    PDX_CAM_VREG_PM8010M_L6,PDX_CAM_VREG_PM8010M_L7,
    PDX_CAM_VREG_SLG51000_LDO6,PDX_CAM_VREG_SLG51000_LDO4
};
static inline int pdx563Up(Pdx563 *b){
    PdxCamHw *h=b->h;
    b->prepared=1;
    int rc=pdx_hw_set_gpio(h,118,0);
    for(unsigned n=0;!rc&&n<REAR_N(pdx563Rails);n++){
        PDX_HW_STEP(h,imx563Power[n].resource,1);
        rc=pdx_hw_set_vreg(h,pdx563Rails[n],imx563Power[n].value,1);
        if(!rc){
            b->rails=n+1;
            pdx_hw_delay(h,imx563Power[n].on_us);
        }
    }
    if(rc||b->level<PDX563_CLK) return rc;
    PDX_HW_STEP(h,"titan",1);
    rc=pdx_hw_titan_on(h);
    PDX_HW_STEP(h,"mclk",rc);
    if(!rc) rc=pdx563Clock(b,0,1);
    if(!rc) pdx_hw_delay(h,imx563Power[7].on_us);
    if(!rc&&b->level>=PDX563_ID){
        PDX_HW_STEP(h,"reset",1);
        b->reset=1;
        rc=pdx_hw_set_gpio(h,118,1);
        pdx_hw_delay(h,imx563Power[8].on_us);
    }
    PDX_HW_STEP(h,"cci",rc);
    if(!rc&&b->level>=PDX563_CCI) rc=pdx563Cci(b);
    PDX_HW_STEP(h,"id",rc);
    if(!rc&&b->level>=PDX563_ID) rc=pdx563ReadID(b);
    if(!rc&&b->level>=PDX563_MODE){
        PDX_HW_STEP(h,"global",0);
        rc=pdx563Table(b,REAR_GLOBAL);
        PDX_HW_STEP(h,"mode",rc);
        if(!rc) rc=pdx563Table(b,b->still?REAR_STILL:REAR_PREVIEW);
        if(!rc&&b->expo){PDX_HW_STEP(h,"expo",b->expo);rc=pdx563Expo(b);}
        if(!rc) rc=pdx563Table(b,b->bars?REAR_BARS:REAR_NORMAL);
        PDX_HW_STEP(h,"verify",rc);
        if(!rc&&b->level==PDX563_FRAME) rc=pdx563Verify(b,b->still?REAR_STILL:REAR_PREVIEW);
    }
    PDX_HW_STEP(h,"link",rc);
    if(!rc&&b->level>=PDX563_LINK) rc=pdx563Link(b);
    if(!rc&&b->level==PDX563_FRAME){
        PDX_HW_STEP(h,"start",0);
        h->st.sensor_on=1;
        rc=pdx563Table(b,REAR_START);
        PDX_HW_STEP(h,".wait",rc);
        if(!rc) rc=pdx563Wait(b);
        PDX_HW_STEP(h,".waited",rc);
    }
    return rc;
}
static inline int pdx563Quiesce(Pdx563 *b){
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
        int rc=pdx563Table(b,REAR_STOP);
        /* A failed stop is recorded and reset low is forced. */
        if(rc) pdx_st_keep(&first,pdx_hw_set_gpio(h,118,0));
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
        int rc=pdx563PhyWrite(b,0x1014,0);
        pdx_st_keep(&rc,pdx563PhyWrite(b,0x1000,1));
        if(rc) return rc;
        s->phy_on=0;
    }
    PDX_HW_STEP(h,"detach",s->attached);
    if(s->attached){
        if(pdx_smmu_fault(h,"rear563 end")) pdx_st_keep(&first,-PDX_CAM_EIO);
        int rc=pdx_smmu_detach(h);
        if(rc||s->streams_on||s->attached){s->stuck=1;return rc?rc:-PDX_CAM_EBUSY;}
        pdx_st_keep(&first,pdx_smmu_healthy(h));
    }
    return first;
}
static inline int pdx563Down(Pdx563 *b){
    if(!b||!b->h||!b->prepared) return -PDX_CAM_EINVAL;
    PdxCamHw *h=b->h;
    int first=pdx563Quiesce(b);
    if(h->st.stuck||h->st.attached||h->st.streams_on||h->st.phy_on) return first?first:-PDX_CAM_EBUSY;
    PDX_HW_STEP(h,"clk-off",b->clocks);
    for(unsigned i=4;i-->1;){
        int rc=pdx563Clock(b,i,0);
        if(rc) return rc;
    }
    PDX_HW_STEP(h,"ife-off",b->ife);
    if(b->ife){
        int rc=pdx_ife_off(h);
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
    PDX_HW_STEP(h,"reset",0);
    if(b->reset){
        pdx_st_keep(&first,pdx_hw_set_gpio(h,118,0));
        pdx_hw_delay(h,imx563Power[8].off_us);
        b->reset=0;
    }
    if(b->clocks&1){
        int rc=pdx563Clock(b,0,0);
        if(rc) return rc;
        pdx_hw_delay(h,imx563Power[7].off_us);
    }
    PDX_HW_STEP(h,"titan",0);
    if(h->titan_ready||h->bus_on||h->clocks_on||h->gdsc_raised) pdx_st_keep(&first,pdx_hw_titan_off(h));
    while(b->rails){
        unsigned n=b->rails-1;
        PDX_HW_STEP(h,imx563Power[n].resource,0);
        int rc=pdx_hw_set_vreg(h,pdx563Rails[n],imx563Power[n].value,0);
        if(rc) return rc;
        pdx_hw_delay(h,imx563Power[n].off_us);
        b->rails=n;
    }
    PDX_HW_STEP(h,"pins",0);
    pdx_st_keep(&first,pdx_hw_pins_restore(h));
    if(h->power.undo_error_count!=b->power_errors||!pdx_cam_hw_all_off(h)) pdx_st_keep(&first,-PDX_CAM_EIO);
    if(!first) b->prepared=0;
    return first;
}
/* Only named levels and mode/TPG selectors may be user-controlled. Caller must
 * prequalify the c16 read-only and SMMU tests; no persistent streaming here. */
static inline int pdx563Run(Pdx563 *b,PdxCamHw *h,
                            unsigned level,unsigned still,unsigned bars){
    const unsigned expo=b?b->expo:0;
    if(b) b->expo=0;
    if(!b||!h||!level||level>PDX563_FRAME||still>1||bars>1) return -PDX_CAM_EINVAL;
    if(expo&&(expo>=PDXR_X_END||level<PDX563_MODE||still||bars||b->variant)) return -PDX_CAM_EINVAL;
    if(b->prepared||b->cleanup||!pdx_cam_hw_all_off(h)||h->st.streams_on) return -PDX_CAM_EBUSY;
    if(b->h&&b->h!=h) return -PDX_CAM_EBUSY;
    const unsigned ro=PDX_CAM_HW_PASS_RO|PDX_CAM_HW_PASS_RO_CAMCC;
    const unsigned sm=PDX_CAM_PASS_SMRO|PDX_CAM_PASS_SMBANK|PDX_CAM_PASS_SMSTEP;
    const unsigned shift=4u+3u*still;
    const unsigned passed=b->passed,variant=b->variant;
    const unsigned need=level<=4?(1u<<(level-1))-1u:15u|(((1u<<(level-5))-1u)<<shift);
    if((h->passed[PDX_CAM_MOD_IMX563_BACK_UWIDE]&ro)!=ro||(passed&need)!=need)
        return -PDX_CAM_EAGAIN;
    /* c16 stores the shared SMMU diagnostics under the front slot. */
    if(level==PDX563_FRAME&&(h->passed[PDX_CAM_MOD_IMX663_FRONT]&sm)!=sm) return -PDX_CAM_EAGAIN;
    const PdxCamModuleDesc *m=pdx563Module();
    if(rearBoardGuard(m,0)||m->cci_bus!=1||m->cci_master!=0||m->i2c_addr_7bit!=0x10||
       m->csiphy_idx!=2||m->reset_gpio!=118||m->mclk_gpio!=102||m->mclk_camcc_idx!=0x63)
        return -PDX_CAM_EPERM;
    const RearLink l={PDX563_RATE,PDX563_SETTLE,0,0};
    if(level>=PDX563_LINK&&!rearLinkValid(&l)) return -PDX_CAM_EAGAIN;
    const PdxCamHwOps *o=&h->ops;
    if(!o->rd||!o->wr||!o->delay_us||!o->log||!o->vrm_vote||!o->rpmh_peek||
       !o->spmi_find||!o->spmi_rd||!o->spmi_wr||!o->i2c_open||!o->i2c_close||
       !o->i2c_rd||!o->i2c_wr||!o->bcm_vote||!o->gcc_update||!o->arc_raise||
       !o->rail_state||!o->arc_voted||!o->vote_room||!o->cmd_db) return -PDX_CAM_EINVAL;
    if(level==PDX563_FRAME&&(!o->mem||!o->mem_pa||!o->mem_sync||!o->smmu_rd||
                            !o->smmu_wr||!o->smmu_lock)) return -PDX_CAM_EINVAL;
    if(level>=PDX563_LINK){
        int rc=pdx_phy_rails_on(h); /* read-only, no L1E/L3E vote */
        if(rc) return rc;
    }
    memset(b,0,sizeof(*b));
    b->passed=passed;b->variant=variant;b->expo=expo;
    b->h=h;b->level=level;b->still=still;b->bars=bars;b->link=l;
    b->power_errors=h->power.undo_error_count;
    if(level==PDX563_FRAME){
        uint8_t *t=NULL;
        int rc=pdx563Mem(b,&t);
        if(rc){b->fault=rc;b->expo=0;return rc;}
    }
    memset(&h->st,0,sizeof(h->st));
    h->st.want_qos=variant==4u;
    h->chip_id=0;
    int rc=pdx563Up(b);
    if(h->st.phy_on&&b->clocks==15){
        /* Snapshot before the PHY is reset. No W1C writes to status words. */
        for(unsigned i=0;i<REAR_N(b->phy_status);i++){
            uint32_t st=0,clr=0;
            int err=rearPhyStatus(i,&st,&clr);
            if(!err) err=h->ops.rd(h->ops.ctx,PDX_CAM_CSIPHY2_PHYS+st,&b->phy_status[i]);
            if(err){pdx_st_keep(&rc,err);break;}
            b->phy_words=i+1;
        }
    }
#ifdef PDX_LENS_PARK
    if(h->live)pdx_st_keep(&rc,PDX_LENS_PARK());
#endif
    b->cleanup=pdx563Down(b);
    PDX_HW_STEP(h,"check",b->cleanup);
    if(!rc) rc=b->cleanup;
    if(!h->quad&&!b->cleanup&&level==PDX563_FRAME&&h->st.root){  /* c18: a failed frame is still counted, for RDUMP */
        const int c=pdx563Check(b);
        if(!rc) rc=c;
        if(!rc) h->st.frame_valid=1;
    }
    b->expo=0;
    if(rc){
        b->frame=NULL;
        if(!expo) b->passed&=need;        /* c24: a chosen exposure neither passes a level nor takes one away */
    } else if(!expo) b->passed|=1u<<(level<=4?level-1:shift+level-5);
    b->fault=rc;
    return rc;
}

/* Five scalar fields of the existing offline command. Caller holds the
 * service mutex, owns h and a permanent zero-initialized b. No auto-retry.
 * A nonzero cleanup stays latched even after a successful drain retry. */
static inline int pdx563Command(Pdx563 *b,PdxCamHw *h,unsigned sensor,unsigned flags,
                                unsigned level,unsigned still,unsigned bars){
    if(b&&(sensor!=563||flags||!level||!h||still>1||bars>1)) b->expo=0;
    if(sensor!=563||flags) return -PDX_CAM_EPERM;
    if(!b||!h||still>1||bars>1) return -PDX_CAM_EINVAL;
    if(level) return pdx563Run(b,h,level,still,bars);
    if(b->h&&b->h!=h) return -PDX_CAM_EBUSY;
    if(b->prepared){
        int rc=pdx563Down(b);
        if(rc) return rc;
    }
    if(!pdx_cam_hw_all_off(h)||h->st.streams_on) return -PDX_CAM_EBUSY;
    b->frame=NULL;
    return b->cleanup;
}
