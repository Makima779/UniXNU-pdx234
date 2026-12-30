#pragma once
#include "PdxCamRBus.h"
#include "PdxCamRMap.h"
static inline int pdxRPhyOffset(uint32_t off){
    const struct { const PdxCphyReg *v; unsigned n; } sets[]={
        {csiphy_common_reg_2_1_2,4},{csiphy_lane_en_reg_2_1_2,1},
        {csiphy_reset_enter_reg_2_1_2,1},{csiphy_irq_reg_2_1_2,11},
        {csiphy_3ph_v2_1_2_reg,69}};
    for(unsigned i=0;i<REAR_N(sets);i++)
        for(unsigned k=0;k<sets[i].n;k++) if(off==sets[i].v[k].off) return 1;
    for(unsigned i=0;i<REAR_N(pdxRates);i++)
        for(unsigned k=0;k<36;k++) if(off==pdxRates[i].regs[k].off) return 1;
    return 0;
}
static inline int pdxRPhyWrite(PdxR *b,uint32_t off,uint32_t value){
    PdxCamHw *h=b->h;
    if(b->clocks!=15||!b->ife||!h->titan_ready||off>=PDX_CAM_CSIPHY_SIZE||
       (off&3u)||!pdxRPhyOffset(off)||value>255u) return -PDX_CAM_EPERM;
    /* The existing global c17 guard allows PHY3 only. This independent,
     * scoped path can only address the selected PHY, through the same platform wr. */
    return h->ops.wr(h->ops.ctx,b->p->m->csiphy_phys+off,value);
}
static inline int pdxREmit(void *ctx,unsigned block,uint32_t off,uint32_t value,unsigned wait){
    PdxR *b=(PdxR*)ctx;
    PdxCamHw *h=b->h;
    if(!b->ife||b->clocks!=15||!h->titan_ready||h->chip_id!=b->p->m->chip_id_expected) return -PDX_CAM_EPERM;
    int rc;
    if(block==REAR_PHY){
        h->st.phy_on=1;
        /* Polling only. cam_csiphy_cphy_irq_disable @2592c4..2592f0
         * writes zero to all eleven PHY mask words. No platform ISR here. */
        for(unsigned i=0;i<REAR_N(csiphy_irq_reg_2_1_2);i++)
            if(off==csiphy_irq_reg_2_1_2[i].off) value=0;
        rc=pdxRPhyWrite(b,off,value);
    } else if(block==REAR_CSID){
        if(!h->st.phy_on) return -PDX_CAM_EPERM;
        switch(off){
        case 0x200: if(value!=b->p->rx) return -PDX_CAM_EPERM; h->st.rx_on=1; break;
        case 0x204:case 0xa0:case 0xa4:case 0x14:break;
        case 0x500:case 0x510:case 0x514:case 0xf0:case 0xf4:
        case 0x90:case 0x94:case 0x504:case 0x18:
            if(b->level!=PDXR_FRAME) return 0; /* RX-only probe, no RDI/WM */
            if(!h->st.rdi_on){
                if(off!=0x500||pdx_hw_rd(h,PDX_CSID(0x200))!=b->p->rx) return -PDX_CAM_EIO;
                rc=pdxRWm(b);
                if(rc) return rc;
                h->st.rdi_on=1;
            }
            break;
        default:return -PDX_CAM_EPERM;
        }
        rc=pdx_hw_wr(h,PDX_CSID(off),value);
    } else return -PDX_CAM_EPERM;
    if(!rc&&wait) pdx_hw_delay(h,wait);
    return rc;
}
static inline int pdxRLink(PdxR *b){
    PdxCamHw *h=b->h;
    if(!rearLinkValid(&b->link)||!h->titan_ready||h->chip_id!=b->p->m->chip_id_expected) return -PDX_CAM_EPERM;
    if((pdx_hw_rd(h,PDX_CAMCC(b->p->timerGate))|pdx_hw_rd(h,PDX_CAMCC(b->p->phyGate)))&1u)
        return -PDX_CAM_EBUSY;
    PDX_HW_STEP(h,"ife",0);
    b->ife=1;
    int rc=pdx_ife_on_path(h,1);
    PDX_HW_STEP(h,"phyclk",rc);
    for(unsigned i=1;!rc&&i<4;i++) rc=pdxRClock(b,i,1);
    if(rc) return rc;
    h->st.csid_version=pdx_hw_rd(h,PDX_CSID(0));
    h->st.bus_version=pdx_hw_rd(h,PDX_CSID(0x1200));
    if(!h->st.csid_version||h->st.csid_version==~0u||h->st.bus_version==~0u) return -PDX_CAM_ENODEV;
    PDX_HW_STEP(h,"csid",h->st.csid_version);
    rc=pdx_csid_reset(h);
    PDX_HW_STEP(h,"attach",rc);
    if(!rc&&b->level==PDXR_FRAME) rc=b->live?pdxRLiveAttach(b):pdxRAttach(b);
    if(!rc&&b->level==PDXR_FRAME) rc=pdx_noc_on(h);
    PDX_HW_STEP(h,"phy",rc);
    if(!rc) rc=rearPhy(b->p->m,b->flags,&b->link,pdxREmit,b);
    if(!rc&&(pdx_hw_rd(h,b->p->m->csiphy_phys+0x1014)&255u)!=rearLanes()) rc=-PDX_CAM_EIO;
    for(unsigned i=0;!rc&&i<3;i++){
        /* datarate_212_3p3Gsps @5ab38/48, stride 4 rows per trio. */
        uint32_t low=0,high=0;
        uint64_t base=b->p->m->csiphy_phys+i*0x400u;
        rc=h->ops.rd(h->ops.ctx,base+0x20c,&low);
        if(!rc) rc=h->ops.rd(h->ops.ctx,base+0x208,&high);
        if(!rc&&((low&255u)!=17u||(high&255u))) rc=-PDX_CAM_EIO;
    }
    if(!rc) rc=h->ops.rd(h->ops.ctx,PDX_CSID(0x510),&b->link.cfg1);
    if(!rc) rc=h->ops.rd(h->ops.ctx,PDX_CSID(0x504),&b->link.ctrl);
    PDX_HW_STEP(h,"rx",rc);
    if(!rc) rc=rearCsid(b->p->m,b->flags,&b->link,pdxREmit,b);
    if(!rc&&pdx_hw_rd(h,PDX_CSID(0x200))!=b->p->rx) rc=-PDX_CAM_EIO;
    if(!rc&&b->level==PDXR_FRAME&&pdx_hw_rd(h,PDX_CSID(0x500))!=0x802bf240) rc=-PDX_CAM_EIO;
    return rc;
}
