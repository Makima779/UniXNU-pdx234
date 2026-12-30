#pragma once
#include "PdxCam563Dma.h"
#include "PdxCamRExpo.h"
/* No generic write command. Bind to the c16 device under the same front/rear mutex.
 * Probe, reset and CCI operate only on 1/m0, SID 0x10. */
static inline const PdxCamModuleDesc *pdx563Module(void){
    return &kPdxCamModules[PDX_CAM_MOD_IMX563_BACK_UWIDE];
}
static inline int pdx563Clock(Pdx563 *b,unsigned n,int on){
    /* camcc-kalama.ko file offsets and parent maps in evidence/camcc.txt */
    if(n>=4) return -PDX_CAM_EPERM;
    unsigned bit=1u<<n;
    if(!!(b->clocks&bit)==!!on) return 0;
    PdxCamHw *h=b->h;
    if(!h->titan_ready) return -PDX_CAM_EPERM;
    if(on&&(!n||n==1)){
        /* A live branch can belong to another consumer. Never retune under it. */
        if(!n&&(pdx_hw_rd(h,PDX_CAMCC(0x1538c))&1)) return -PDX_CAM_EBUSY;
        if(n&&((pdx_hw_rd(h,PDX_CAMCC(0x15d18))|pdx_hw_rd(h,PDX_CAMCC(0x15d1c)))&1))
            return -PDX_CAM_EBUSY;
    }
    if(on) b->clocks|=bit; /* undo a partial update too */
    int rc;
    if(n==0){
        /* c16 takes its nominal XO argument. want24 selects PLL2 at 960/10/4. */
        h->st.want24=1;
        rc=pdx_hw_set_mclk(h,0x63,102,PDX_CAM_PROBE_MCLK_HZ,on);
        if(!on&&!rc) h->st.want24=0;
    } else if(n==1){
        rc=on?pdx_hw_rcg_set(h,0x15bec,0x202):pdx_hw_rcg_to_xo(h,0x15bec);
    } else rc=pdx_hw_branch(h,n==2?0x15d1c:0x15d18,on,on);
    if(!on&&!rc) b->clocks&=~bit;
    return rc;
}
static inline uint32_t pdx563CciRead(void *ctx,uint32_t off){
    Pdx563 *b=(Pdx563*)ctx;
    uint32_t v=0;
    if(!b->h->titan_ready || (off&3u)||off>=PDX_CAM_CCI_SIZE) b->io_error=-PDX_CAM_EPERM;
    if(!b->io_error) b->io_error=b->h->ops.rd(b->h->ops.ctx,PDX_CAM_CCI1_PHYS+off,&v);
    return b->io_error?0u:v;
}
static inline void pdx563CciWrite(void *ctx,uint32_t off,uint32_t v){
    Pdx563 *b=(Pdx563*)ctx;
    if(!b->h->titan_ready || (off&3u)||off>=PDX_CAM_CCI_SIZE) b->io_error=-PDX_CAM_EPERM;
    if(!b->io_error) b->io_error=pdx_hw_wr(b->h,PDX_CAM_CCI1_PHYS+off,v);
}
static inline void pdx563CciDelay(void *ctx,uint32_t us){
    pdx_hw_delay(((Pdx563*)ctx)->h,us);
}
static inline int pdx563Cci(Pdx563 *b){
    PdxCamHw *h=b->h;
    if(!h->titan_ready||!(b->clocks&1)) return -PDX_CAM_EPERM;
    int rc=pdx_hw_pin(h,114,1,PDX_TLMM_PULL_UP,2,-1,0);
    if(!rc) rc=pdx_hw_pin(h,115,1,PDX_TLMM_PULL_UP,2,-1,0);
    if(rc) return rc;
    const PdxCamCciIo io={b,pdx563CciRead,pdx563CciWrite,pdx563CciDelay};
    b->io_error=0;
    rc=pdx_cci_init(&h->cci,1,&io);
    h->cci_version=h->cci.hw_version;
    if(!rc&&!b->io_error){
        h->cci_open=1;
        rc=pdx_cci_configure_timing(&h->cci,0,PDX_CCI_SPEED_100KHZ);
    }
    return b->io_error?b->io_error:rc;
}
static inline int pdx563ReadID(Pdx563 *b){
    PdxCamHw *h=b->h;
    if(!h->cci_open||!h->titan_ready||!b->reset) return -PDX_CAM_EPERM;
    h->chip_id=0;
    pdx_hw_delay(h,10000);
    int rc=pdx_cci_read_reg16_u16_be(&h->cci,0,0x10,0x16,&h->chip_id);
    if(b->io_error) return b->io_error;
    return rc?rc:h->chip_id==0x563?0:-PDX_CAM_ENODEV;
}
/* c21: on the phone the still mode sent 4 lines a frame. libcammw.so has the same mode twice, 1d1308 (in use) and 1d89e8: of 77 registers only
 * 0x3240 differs, 01 and 00, and the preview that works has 00 too. Still only. 0: 00, 1: 01 as extracted, 2: 01 and 1000 lines of exposure,
 * 3: 00 and 1000 lines, 4: 00 and the vendor's smart priorities. */
static inline uint8_t pdx563Value(const Pdx563 *b,unsigned which,unsigned j){
    const PdxRearReg *r=imx563Tables[which].reg+j;
    if(which==REAR_STILL){
        if(r->addr==0x3240u&&b->variant!=1u&&b->variant!=2u) return 0;
        if(b->variant==2u||b->variant==3u){
            if(r->addr==0x0202u) return 1000u>>8;
            if(r->addr==0x0203u) return 1000u&255u;
        }
    }
    return r->value;
}
/* c21: did the mode arrive? Before stream-on. A difference is reported, not judged; a failed read ends the attempt. */
static inline int pdx563Verify(Pdx563 *b,unsigned which){
    PdxCamHw *h=b->h;
    if(!h->titan_ready||!h->cci_open||h->chip_id!=0x563||which>=REAR_N(imx563Tables)) return -PDX_CAM_EPERM;
    unsigned bad=0;
    const PdxRearTable *t=imx563Tables+which;
    PDX_HW_LOG(h,"mode");
    for(unsigned j=0;j<t->n;j++){
        const uint16_t a=t->reg[j].addr;
        uint16_t v=0;
        int rc=pdx_cci_read_reg16_u16_be(&h->cci,0,0x10,a,&v);
        if(b->io_error) rc=b->io_error;
        if(rc){PDX_HW_LOG(h," read %x rc=%d\n",a,rc);return rc;}
        const uint8_t want=pdxRExpoWant(563,b->expo,a,pdx563Value(b,which,j));   /* c24 */
        if((v>>8)!=want&&bad++<12u) PDX_HW_LOG(h," %x:%x!=%x",a,v>>8,want);
        if(a==0x0340u||a==0x0342u||a==0x034cu||a==0x034eu||a==0x0202u||a==0x0900u) PDX_HW_LOG(h," %x=%x",a,v);
        if(a==0x3240u) PDX_HW_LOG(h," 3240=%x",v>>8);
    }
    PDX_HW_LOG(h," read=%u differ=%u\n",t->n,bad);
    return 0;
}
static inline int pdx563Table(Pdx563 *b,unsigned which){
    PdxCamHw *h=b->h;
    if(!h->titan_ready||!h->cci_open||h->chip_id!=0x563||
       which>=REAR_N(imx563Tables)) return -PDX_CAM_EPERM;
    const PdxRearTable *t=imx563Tables+which;
    if(!t->n||!t->reg[t->n].end) return -PDX_CAM_EINVAL;
    /* c16 queue reports transaction completion, not a byte prefix.
     * A failed/ambiguous write aborts, never replay stream-on. */
    for(unsigned j=0;j<t->n;j++){
        if(t->reg[j].end) return -PDX_CAM_EINVAL;
        int rc=pdx_cci_write8(&h->cci,0,0x10,t->reg[j].addr,pdx563Value(b,which,j));
        if(rc||b->io_error) return b->io_error?b->io_error:rc;
    }
    return 0;
}
/* c24, as pdxRExpoSend */
static inline int pdx563Expo(Pdx563 *b){
    PdxCamHw *h=b->h;
    PdxRExpo e;
    PdxRearReg r[PDXR_X_REGS];
    if(!h->titan_ready||!h->cci_open||h->chip_id!=0x563||b->still||b->bars) return -PDX_CAM_EPERM;
    int rc=pdxRExpoMake(563,b->expo,&e);
    const int n=rc?rc:pdxRExpoRegs(&e,r);
    if(n<0) return n;
    for(int i=0;i<n;i++){
        rc=pdx_cci_write8(&h->cci,0,0x10,r[i].addr,r[i].value);
        if(rc||b->io_error) return b->io_error?b->io_error:rc;
    }
    unsigned bad=0;
    PDX_HW_LOG(h,"expo step=%u lines=%u frame=%u gain=%x",b->expo,e.lines,e.fll,e.x);
    for(int i=1;i<n-1;i++){
        uint16_t v=0;
        rc=pdx_cci_read_reg16_u16_be(&h->cci,0,0x10,r[i].addr,&v);
        if(b->io_error) rc=b->io_error;
        if(rc){PDX_HW_LOG(h," read %x rc=%d\n",r[i].addr,rc);return rc;}
        if((v>>8)!=r[i].value){bad++;PDX_HW_LOG(h," %x:%x!=%x",r[i].addr,v>>8,r[i].value);}
    }
    PDX_HW_LOG(h," read=%d differ=%u\n",n-2,bad);
    return 0;
}
/* Only the offsets of the extracted v2.1.2 sequences, never a whole MMIO aperture. */
static inline int pdx563PhyOffset(uint32_t off){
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
static inline int pdx563PhyWrite(Pdx563 *b,uint32_t off,uint32_t value){
    PdxCamHw *h=b->h;
    if(b->clocks!=15||!b->ife||!h->titan_ready||off>=PDX_CAM_CSIPHY_SIZE||
       (off&3u)||!pdx563PhyOffset(off)||value>255u) return -PDX_CAM_EPERM;
    /* The existing global c16 guard allows PHY3 only. This independent,
     * scoped path can only address PHY2, through the same platform wr. */
    return h->ops.wr(h->ops.ctx,PDX_CAM_CSIPHY2_PHYS+off,value);
}
static inline int pdx563Emit(void *ctx,unsigned block,uint32_t off,uint32_t value,unsigned wait){
    Pdx563 *b=(Pdx563*)ctx;
    PdxCamHw *h=b->h;
    if(!b->ife||b->clocks!=15||!h->titan_ready||h->chip_id!=0x563) return -PDX_CAM_EPERM;
    int rc;
    if(block==REAR_PHY){
        h->st.phy_on=1;
        /* Polling only. cam_csiphy_cphy_irq_disable @2592c4..2592f0
         * writes zero to all eleven PHY mask words. No platform ISR here. */
        for(unsigned i=0;i<REAR_N(csiphy_irq_reg_2_1_2);i++)
            if(off==csiphy_irq_reg_2_1_2[i].off) value=0;
        rc=pdx563PhyWrite(b,off,value);
    } else if(block==REAR_CSID){
        if(!h->st.phy_on) return -PDX_CAM_EPERM;
        switch(off){
        case 0x200: if(value!=0x01302102) return -PDX_CAM_EPERM; h->st.rx_on=1; break;
        case 0x204:case 0xa0:case 0xa4:case 0x14:break;
        case 0x500:case 0x510:case 0x514:case 0xf0:case 0xf4:
        case 0x90:case 0x94:case 0x504:case 0x18:
            if(b->level!=PDX563_FRAME) return 0; /* RX-only probe, no RDI/WM */
            if(!h->st.rdi_on){
                if(off!=0x500||pdx_hw_rd(h,PDX_CSID(0x200))!=0x01302102) return -PDX_CAM_EIO;
                rc=pdx563Wm(b);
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
static inline int pdx563Link(Pdx563 *b){
    PdxCamHw *h=b->h;
    if(!rearLinkValid(&b->link)||!h->titan_ready||h->chip_id!=0x563) return -PDX_CAM_EPERM;
    if((pdx_hw_rd(h,PDX_CAMCC(0x15d18))|pdx_hw_rd(h,PDX_CAMCC(0x15d1c)))&1u)
        return -PDX_CAM_EBUSY;
    PDX_HW_STEP(h,"ife",0);
    b->ife=1;
    int rc=pdx_ife_on_path(h,1);
    PDX_HW_STEP(h,"phyclk",rc);
    for(unsigned i=1;!rc&&i<4;i++) rc=pdx563Clock(b,i,1);
    if(rc) return rc;
    h->st.csid_version=pdx_hw_rd(h,PDX_CSID(0));
    h->st.bus_version=pdx_hw_rd(h,PDX_CSID(0x1200));
    if(!h->st.csid_version||h->st.csid_version==~0u||h->st.bus_version==~0u) return -PDX_CAM_ENODEV;
    PDX_HW_STEP(h,"csid",h->st.csid_version);
    rc=pdx_csid_reset(h);
    PDX_HW_STEP(h,"attach",rc);
    if(!rc&&b->level==PDX563_FRAME) rc=pdx563Attach(b);
    if(!rc&&b->level==PDX563_FRAME) rc=pdx_noc_on(h);
    PDX_HW_STEP(h,"phy",rc);
    if(!rc) rc=rearPhy(pdx563Module(),0,&b->link,pdx563Emit,b);
    if(!rc&&(pdx_hw_rd(h,PDX_CAM_CSIPHY2_PHYS+0x1014)&255u)!=rearLanes()) rc=-PDX_CAM_EIO;
    for(unsigned i=0;!rc&&i<3;i++){
        /* datarate_212_3p0Gsps @5a8f8/908, stride 4 rows per trio. */
        uint32_t low=0,high=0;
        uint64_t base=PDX_CAM_CSIPHY2_PHYS+i*0x400u;
        rc=h->ops.rd(h->ops.ctx,base+0x20c,&low);
        if(!rc) rc=h->ops.rd(h->ops.ctx,base+0x208,&high);
        if(!rc&&((low&255u)!=17u||(high&255u))) rc=-PDX_CAM_EIO;
    }
    if(!rc) rc=h->ops.rd(h->ops.ctx,PDX_CSID(0x510),&b->link.cfg1);
    if(!rc) rc=h->ops.rd(h->ops.ctx,PDX_CSID(0x504),&b->link.ctrl);
    PDX_HW_STEP(h,"rx",rc);
    if(!rc) rc=rearCsid(pdx563Module(),0,&b->link,pdx563Emit,b);
    if(!rc&&pdx_hw_rd(h,PDX_CSID(0x200))!=0x01302102) rc=-PDX_CAM_EIO;
    if(!rc&&b->level==PDX563_FRAME&&pdx_hw_rd(h,PDX_CSID(0x500))!=0x802bf240) rc=-PDX_CAM_EIO;
    return rc;
}
