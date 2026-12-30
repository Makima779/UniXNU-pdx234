#pragma once
#include "PdxCamRDma.h"
/* Never add 72/73 to the generic TLMM write allowlist. A gate must already be a GPIO output driven low, or, 73 only, exactly as the chip
 * resets it: the phone (c18 RORR) reads 73=1/0, a pulled-down input nobody has set up. pdxRGateSetup then does what the vendor's kernel does at
 * boot (live.dts 9181 sm_gpio_73, in somc_pinctrl's pinctrl-1: gpio, 2 mA, no pull, output low). Fail closed on anything else. */
#define PDXR_GATE_OUT 0x200u
#define PDXR_GATE_RESET 1u
static inline int pdxRGateCheck(PdxR *b){
    const PdxRProfile *p=b->p;
    if(!p||pdxRFind(p->sensor)!=p||p->gate!=(p->sensor==888?72u:73u)||
       b->flags!=(p->sensor==888?(unsigned)REAR_ALLOW_GPIO72:0u))return -PDX_CAM_EPERM;
    PdxCamHw *h=b->h;
    uint32_t cfg=0,io=0;
    if(h->ops.rd(h->ops.ctx,PDX_TLMM_CTL(p->gate),&cfg)||
       h->ops.rd(h->ops.ctx,PDX_TLMM_IO(p->gate),&io)||
       (io&2u))return -PDX_CAM_EPERM;
    const unsigned untouched=p->gate==73u&&cfg==PDXR_GATE_RESET&&!io;
    if((cfg&0x3ffu)!=PDXR_GATE_OUT&&!untouched)return -PDX_CAM_EPERM;
    b->gateReset=untouched;
    b->gateChecked=1;
    return 0;
}
/* Back to the word found. The output is already low, and the pull-down of that word keeps it there. */
static inline int pdxRGateRestore(PdxR *b){
    PdxCamHw *h=b->h;
    if(!b->gateCfg)return 0;
    if(b->p->gate!=73u||b->gateOwned)return -PDX_CAM_EBUSY;
    uint32_t cfg=0,io=0;
    int rc=h->ops.wr(h->ops.ctx,PDX_TLMM_CTL(73u),PDXR_GATE_RESET);
    if(!rc)rc=h->ops.rd(h->ops.ctx,PDX_TLMM_CTL(73u),&cfg);
    if(!rc)rc=h->ops.rd(h->ops.ctx,PDX_TLMM_IO(73u),&io);
    if(!rc&&(cfg!=PDXR_GATE_RESET||(io&2u)))rc=-PDX_CAM_EIO;
    if(!rc)b->gateCfg=0;
    PDX_HW_LOG(h,"gate73 restore cfg=%x io=%x rc=%d\n",cfg,io,rc);
    return rc;
}
static inline int pdxRGateSetup(PdxR *b){
    PdxCamHw *h=b->h;
    if(!b->prepared||pdxRGateCheck(b))return -PDX_CAM_EPERM;
    if(!b->gateReset)return 0;
    uint32_t cfg=0,io=0;
    b->gateCfg=1; /* a failed write may have arrived */
    int rc=h->ops.wr(h->ops.ctx,PDX_TLMM_IO(73u),0);          /* the level first, then the driver */
    if(!rc)rc=h->ops.wr(h->ops.ctx,PDX_TLMM_CTL(73u),PDXR_GATE_OUT);
    if(!rc)rc=h->ops.rd(h->ops.ctx,PDX_TLMM_CTL(73u),&cfg);
    if(!rc)rc=h->ops.rd(h->ops.ctx,PDX_TLMM_IO(73u),&io);
    if(!rc&&(cfg!=PDXR_GATE_OUT||(io&2u)))rc=-PDX_CAM_EIO;    /* the pad belongs to someone else */
    PDX_HW_LOG(h,"gate73 setup cfg=%x io=%x rc=%d\n",cfg,io,rc);
    if(rc){(void)pdxRGateRestore(b);return rc;}               /* tried again on the way down if this fails too */
    b->gateReset=0;
    return 0;
}
static inline int pdxRGate(PdxR *b,int on){
    PdxCamHw *h=b->h;
    if(!b->prepared||!b->gateChecked||pdxRFind(b->p->sensor)!=b->p||
       (b->p->gate==72&&b->flags!=REAR_ALLOW_GPIO72))return -PDX_CAM_EPERM;
    if(on){
        if(pdxRGateCheck(b)||b->gateReset)return -PDX_CAM_EPERM;
        b->gateOwned=1;
    } else if(!b->gateOwned)return 0;
    uint64_t io=PDX_TLMM_IO(b->p->gate);
    uint32_t v=on?2u:0u;
    int rc=h->ops.wr(h->ops.ctx,io,v);
    uint32_t got=0;
    if(!rc)rc=h->ops.rd(h->ops.ctx,io,&got);
    if(!rc&&(got==~0u||(got&2u)!=v))rc=-PDX_CAM_EIO;
    if(!rc&&!on)b->gateOwned=0;
    return rc;
}
static inline int pdxRCheck(PdxR *b){
    const PdxRProfile *p=b->p;
    PdxCamHw *h=b->h;
    if(!p||pdxRFind(p->sensor)!=p||rearBoardGuard(p->m,b->flags))return -PDX_CAM_EPERM;
    unsigned k=p->sensor==888;
    const PdxCamModuleDesc *m=p->m;
    if(m->cci_bus||m->cci_master!=k||m->csiphy_idx!=k||m->csiphy_phys!=(k?PDX_CAM_CSIPHY1_PHYS:PDX_CAM_CSIPHY0_PHYS)||
       m->i2c_addr_7bit!=(k?0x1a:0x20)||m->sda_gpio!=110+2*k||m->scl_gpio!=111+2*k||
       m->reset_gpio!=116+k||m->mclk_gpio!=100+k||m->mclk_camcc_idx!=0x5f+2*k||
       m->chip_id_expected!=(k?0x888:0x650)||m->chip_id_reg!=(k?22:0))return -PDX_CAM_EPERM;
    int rc=pdxRGateCheck(b);
    if(rc)return rc;
    for(unsigned i=2;i<p->n;i++){
        const PdxRearStep *s=p->power+i;
        if(s->resource[0]!='l')continue;
        if(pdx_cam_check_rpmh_vote(s->resource,s->value*1000u))return -PDX_CAM_EPERM;
        rc=h->ops.cmd_db(h->ops.ctx,s->resource,b->db+i);
        if(rc||!b->db[i]||b->db[i]==~0u)return -PDX_CAM_ENODEV;
        for(unsigned j=2;j<i;j++)if(b->db[j]==b->db[i])return -PDX_CAM_EPERM;
    }
    return 0;
}
static inline int pdxRRail(PdxR *b,unsigned i,int on){
    if(!b->prepared||pdxRFind(b->p->sensor)!=b->p||i>=b->p->n)return -PDX_CAM_EPERM;
    PdxCamHw *h=b->h;
    const PdxRearStep *s=b->p->power+i;
    if(i<2)return pdx_hw_set_vreg(h,i?PDX_CAM_VREG_PMIC0_CS:PDX_CAM_VREG_PMIC0_VIN7,0,on);
    if(s->resource[0]=='g')return pdxRGate(b,on);
    if(s->resource[0]=='s'){
        unsigned n=(unsigned)(s->resource[3]-'0');
        if(n!=1&&n!=2&&n!=7)return -PDX_CAM_EPERM;
        if(on&&!b->hub){
            int rc=pdx_hw_hub_on(h);
            if(rc)return rc;
            b->hub=1;
        }
        if(!b->hub)return 0;
        int rc=on?pdx_hw_slg_ldo_on(h,n,s->value):pdx_hw_slg_ldo_off(h,n);
        if(!on&&!rc&&i==(b->p->sensor==888?3u:4u)){
            rc=pdx_hw_hub_off(h);
            if(!rc)b->hub=0;
        }
        return rc;
    }
    unsigned uv=s->value*1000u;
    if(!b->db[i]||pdx_cam_check_rpmh_vote(s->resource,uv))return -PDX_CAM_EPERM;
    return h->ops.vrm_vote(h->ops.ctx,s->resource,uv,on);
}
static inline int pdxRClock(PdxR *b,unsigned n,int on){
    if(n>3)return -PDX_CAM_EPERM;
    unsigned bit=1u<<n;
    if(!!(b->clocks&bit)==!!on)return 0;
    PdxCamHw *h=b->h;
    const PdxRProfile *p=b->p;
    if(!h->titan_ready||pdxRFind(p->sensor)!=p)return -PDX_CAM_EPERM;
    if(on&&!n&&(pdx_hw_rd(h,PDX_CAMCC(p->sensor==888?0x1525c:0x1512c))&1))return -PDX_CAM_EBUSY;
    if(on)b->clocks|=bit;
    int rc;
    if(!n){
        h->st.want24=1;
        rc=pdx_hw_set_mclk(h,p->m->mclk_camcc_idx,p->m->mclk_gpio,PDX_CAM_PROBE_MCLK_HZ,on);
        if(!on&&!rc)h->st.want24=0;
    }else if(n==1)rc=on?pdx_hw_rcg_set(h,p->timer,0x202):pdx_hw_rcg_to_xo(h,p->timer);
    else rc=pdx_hw_branch(h,n==2?p->phyGate:p->timerGate,on,on);
    if(!rc&&!on)b->clocks&=~bit;
    return rc;
}
/* cam_cc_cci_0_clk_src @cc8, parent_map_0 @8370, ftbl @84b8,
 * cam_cc_cci_0_clk @c34. PLL0 remains on across IFE teardown until CCI stops. */
static inline int pdxRCciClock(PdxR *b,int on){
    PdxCamHw *h=b->h;
    if(on){
        if(pdx_hw_rd(h,PDX_CAMCC(0x13a2c))&1)return -PDX_CAM_EBUSY;
        int rc=pdx_hw_pll_on(h,0);
        if(rc)return rc;
        b->cciClock=1;
        rc=pdx_hw_rcg_set(h,0x13900,0x21f);
        if(!rc)rc=pdx_hw_branch(h,0x13a2c,1,1);
        return rc;
    }
    int rc=pdx_hw_branch(h,0x13a2c,0,0);
    if(!rc)rc=pdx_hw_rcg_to_xo(h,0x13900);
    if(!rc)rc=pdx_hw_pll_off(h,0);
    if(!rc)b->cciClock=0;
    return rc;
}
static inline uint32_t pdxRCciRead(void *ctx,uint32_t off){
    PdxR *b=(PdxR*)ctx;
    uint32_t v=0;
    if(!b->cciClock||!b->h->titan_ready||(off&3)||off>=PDX_CAM_CCI_SIZE)b->io_error=-PDX_CAM_EPERM;
    if(!b->io_error)b->io_error=b->h->ops.rd(b->h->ops.ctx,PDX_CAM_CCI0_PHYS+off,&v);
    return b->io_error?0:v;
}
static inline void pdxRCciWrite(void *ctx,uint32_t off,uint32_t v){
    PdxR *b=(PdxR*)ctx;
    if(!b->cciClock||!b->h->titan_ready||(off&3)||off>=PDX_CAM_CCI_SIZE)b->io_error=-PDX_CAM_EPERM;
    if(!b->io_error)b->io_error=pdx_hw_wr(b->h,PDX_CAM_CCI0_PHYS+off,v);
}
static inline void pdxRCciDelay(void *ctx,uint32_t us){pdx_hw_delay(((PdxR*)ctx)->h,us);}
static inline int pdxRCci(PdxR *b){
    const PdxCamModuleDesc *m=b->p->m;
    PdxCamHw *h=b->h;
    if(!h->titan_ready||!(b->clocks&1)||m->cci_bus)return -PDX_CAM_EPERM;
    int rc=pdxRCciClock(b,1);
    if(!rc)rc=pdx_hw_pin(h,m->sda_gpio,1,PDX_TLMM_PULL_UP,2,-1,0);
    if(!rc)rc=pdx_hw_pin(h,m->scl_gpio,1,PDX_TLMM_PULL_UP,2,-1,0);
    if(rc)return rc;
    const PdxCamCciIo io={b,pdxRCciRead,pdxRCciWrite,pdxRCciDelay};
    rc=pdx_cci_init(&h->cci,0,&io);
    h->cci_version=h->cci.hw_version;
    if(!rc&&!b->io_error){
        h->cci_open=1;
        rc=pdx_cci_configure_timing(&h->cci,m->cci_master,PDX_CCI_SPEED_100KHZ);
    }
    return b->io_error?b->io_error:rc;
}
/* CCI queue 1. Only internal constant tables or validated actuator packets.
 * 8 data words plus 4 control words, no large transient command buffer. */
static inline int pdxRPacket(PdxR *b,unsigned sid,const uint32_t *v,unsigned n){
    PdxCamCciCtx *c=&b->h->cci;
    unsigned m=b->p->m->cci_master;
    if(!v||!n||n>8||!b->h->cci_open||!b->reset||!b->cciClock||c->bus||m>1||
       b->h->chip_id!=b->p->m->chip_id_expected||
       (sid!=b->p->m->i2c_addr_7bit&&!(b->act==1&&b->actBound&&(b->p->sensor==888?sid==0x3e:sid==0x1c))&&
        !(b->calBound&&b->p->sensor==888&&(sid==0x3e||sid==0x50))))
        return -PDX_CAM_EPERM;
    const unsigned load=PDX_CCI_Q_LOAD_DATA(m,1);
    pdx_cci_clear_irqs(c);
    pdxRCciWrite(b,load,pdx_cci_pack_set_param((uint8_t)sid));
    pdxRCciWrite(b,load,PDX_CCI_CMD_LOCK);
    for(unsigned j=0;j<n;j++)pdxRCciWrite(b,load,v[j]);
    pdxRCciWrite(b,load,PDX_CCI_CMD_UNLOCK);
    pdxRCciWrite(b,load,PDX_CCI_CMD_REPORT);
    c->last_words=pdxRCciRead(b,PDX_CCI_Q_CUR_WORD_CNT(m,1));
    if(!b->io_error&&c->last_words==n+4){
        pdxRCciWrite(b,PDX_CCI_Q_EXEC_WORD_CNT(m,1),n+4);
        pdxRCciWrite(b,PDX_CCI_REG_QUEUE_START,PDX_CCI_Q_START_BIT(m,1));
    }else if(!b->io_error)b->io_error=-PDX_CAM_EIO;
    uint32_t irq=b->io_error?0:pdx_cci_wait(c,PDX_CCI_IRQ_REPORT(m)|PDX_CCI_IRQ_ERRORS(m),100000);
    c->last_status=irq;
    if(b->io_error||!(irq&PDX_CCI_IRQ_REPORT(m))||(irq&PDX_CCI_IRQ_ERRORS(m))){
        int rc=b->io_error?b->io_error:irq?-PDX_CAM_EIO:-PDX_CAM_ETIMEDOUT;
        if(irq&PDX_CCI_IRQ_NACK(m))c->nack_count++;
        else if(!irq)c->timeout_count++;
        else c->error_count++;
        b->io_error=0;
        pdx_cci_recover_master(c,m);
        return rc;
    }
    pdx_cci_clear_irqs(c);
    if(!b->io_error){b->batch++;c->tx_count++;}
    return b->io_error;
}
/* c22, as pdx563Verify: did the mode arrive? Before stream-on. Reported, not judged; a failed read ends the attempt. A register the table
 * writes more than once is compared with its last value only. */
static inline int pdxRVerify(PdxR *b,unsigned which){
    PdxCamHw *h=b->h;
    const PdxCamModuleDesc *m=b->p->m;
    if(!h->titan_ready||!h->cci_open||!b->cciClock||h->chip_id!=m->chip_id_expected||
       (which!=REAR_PREVIEW&&which!=REAR_STILL))return -PDX_CAM_EPERM;
    const PdxRearTable *t=b->p->tables+which;
    /* output width and height, then timing words. The IMX650 has another register layout: its tables have no 0x034c. */
    static const uint16_t show[2][5]={{0x0178,0x017a,0x0156,0x015a,0x014e},{0x034c,0x034e,0x0340,0x0342,0x0202}};
    unsigned bad=0,again=0;
    PDX_HW_LOG(h,"mode");
    for(unsigned j=0;j<t->n;j++){
        const uint16_t a=t->reg[j].addr;
        unsigned k=j+1;
        while(k<t->n&&t->reg[k].addr!=a)k++;
        if(k<t->n){again++;continue;}
        uint16_t v=0;
        int rc=pdx_cci_read_reg16_u16_be(&h->cci,m->cci_master,m->i2c_addr_7bit,a,&v);
        if(b->io_error)rc=b->io_error;
        if(rc){PDX_HW_LOG(h," read %x rc=%d\n",a,rc);return rc;}
        const uint8_t want=pdxRExpoWant(b->p->sensor,b->expo,a,t->reg[j].value);   /* c24 */
        if((v>>8)!=want&&bad++<16u)PDX_HW_LOG(h," %x:%x!=%x",a,v>>8,want);
        for(k=0;k<5;k++)if(a==show[b->p->sensor==888][k])PDX_HW_LOG(h," %x=%x",a,v);
    }
    PDX_HW_LOG(h," read=%u differ=%u again=%u\n",t->n-again,bad,again);
    return 0;
}
static inline int pdxRTable(PdxR *b,unsigned which){
    if(which>=REAR_TABLES)return -PDX_CAM_EINVAL;
    const PdxRearTable *t=b->p->tables+which;
    if(!t->reg[t->n].end||(!t->n&&which!=REAR_NORMAL))return -PDX_CAM_EINVAL;
    for(unsigned i=0;i<t->n;){
        uint32_t words[8];
        unsigned n=t->n-i>8?8:t->n-i;
        for(unsigned j=0;j<n;j++){
            const PdxRearReg *r=t->reg+i+j;
            if(r->end)return -PDX_CAM_EINVAL;
            words[j]=PDX_CCI_CMD_WRITE|(3u<<4)|((uint32_t)(r->addr>>8)<<8)|
                     ((uint32_t)(r->addr&255)<<16)|((uint32_t)r->value<<24);
        }
        int rc=pdxRPacket(b,b->p->m->i2c_addr_7bit,words,n);
        if(rc)return rc;
        i+=n;b->acked+=n;
    }
    return 0;
}
