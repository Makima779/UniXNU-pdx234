#pragma once
/* c23. IMX888 module calibration: read it, and give the sensor its pixel table (libcammw.so table 0x1b).
 * The memory sits behind the BU24532. Every write below is a constant of readAndParseCalibrationDataMaunakeaWide @15cb6c,
 * prepareSpiAccess @160fc4, spiPreReadCalibrationDataStart/Stop @161f00/@162678. Nothing here writes the memory or the
 * firmware, and no command value reaches the bus. */
#include "PdxCamRBinding.h"
#define PDXR_CAL_BYTES 0x2dd0u       /* the vendor opens 4000 at 0; c24: up to the end of the LRC part */
#define PDXR_QSC_AT    0x061cu
#define PDXR_QSC_BYTES 3264u         /* 17 x 12 x 16 */
#define PDXR_QSC_REG   0x1200u
#define PDXR_LRC_AT    0x1ab0u       /* c24: 816 values, 3 bytes each and each twice, the way the sensor takes them */
#define PDXR_LRC_BYTES 4896u
enum { PDXR_V_CAL=1,PDXR_V_NO3206,PDXR_V_NOREMOSAIC,PDXR_V_QSC,PDXR_V_AUX,PDXR_V_FULL,PDXR_V_INSPECT,PDXR_V_END };
typedef struct { uint8_t sid,n; uint16_t reg; uint8_t v[4]; uint8_t ready; uint32_t us; } PdxRCalOp;
static const PdxRCalOp pdxRCalOpen[]={
    {0x3e,1,0x6019,{0x87},0,0},{0x3e,1,0x6018,{0x10},1,0},
    {0x3e,4,0x6080,{0xc8,0,0xb4,0xe1},0,0},{0x3e,4,0x6084,{0,0,0,0},1,0},
    {0x3e,4,0x6080,{0xc8,0,0xb0,0xe1},0,0},{0x3e,4,0x6084,{0,0,0,1},1,0},
    {0x50,2,0xfff0,{0x14,0x16},0,0},{0x50,2,0xfff2,{0,1},0,0},
    {0x3e,4,0x6080,{0x10,0x82,0xe8,0xe1},0,0},{0x3e,4,0x6084,{0x10,0,0x81,0x60},0,0},
    {0x50,1,0xfff4,{1},1,100},
    {0x3e,4,0x6080,{0xc8,0,0xb4,0xe1},0,0},{0x3e,4,0x6084,{0,0,0,0x51},0,1000},{0x3e,1,0,{0},0,0}};
static const PdxRCalOp pdxRCalRate[]={
    {0x50,1,0xfff4,{0},0,0},
    {0x3e,4,0x6080,{0x10,0x86,0x8c,0xe1},0,0},{0x3e,4,0x6084,{4,6,0x81,0x80},1,0},
    {0x3e,4,0x6080,{0x10,0x86,0x90,0xe1},0,0},{0x3e,4,0x6084,{4,6,0x81,0x80},1,0},
    {0x3e,4,0x6080,{0xc8,0,0xb4,0xe1},0,0}};          /* then 6084 = 0 0 0 rate/2 */
static const PdxRCalOp pdxRCalFetch[]={
    {0x50,2,0xfff0,{0,0},0,0},{0x50,2,0xfff2,{0x40,0},0,0},
    {0x3e,4,0x6080,{0x10,0x82,0xe8,0xe1},0,0},{0x3e,4,0x6084,{0x10,0,0x81,0x60},0,0},
    {0x50,1,0xfff4,{1},1,200000},                      /* the vendor sleeps 129661 us for 4000 bytes */
    {0x3e,1,0,{0},0,0}};
static const PdxRCalOp pdxRCalClose[]={{0x50,1,0xfff4,{0},0,0}};
/* The budget bounds the whole extended transaction, not just one CCI queue.
 * Check between bus operations. Never send a recovery packet to a sick bus. */
static inline int pdxInspectTime(PdxR *b){
    if(b->variant==PDXR_V_INSPECT &&
       b->h->ops.now_us(b->h->ops.ctx)-b->inspectStart>=15000000ull)return -PDX_CAM_ETIMEDOUT;
    return 0;
}
static inline int pdxRCalSend(PdxR *b,const PdxRCalOp *t){
    if(!b->calBound||(t->sid!=0x3e&&t->sid!=0x50)||!t->n||t->n>4||t->n==3)return -PDX_CAM_EPERM;
    if(pdxInspectTime(b))return -PDX_CAM_ETIMEDOUT;
    uint32_t cmd[2]={9u|((t->n+2u)<<4)|((uint32_t)(t->reg>>8)<<8)|((uint32_t)(t->reg&255u)<<16),0};
    for(unsigned i=0;i<t->n;i++)cmd[(3+i)/4]|=(uint32_t)t->v[i]<<(((3+i)%4)*8);
    int rc=pdxRPacket(b,t->sid,cmd,t->n==1?1:2);
    if(!rc&&t->us)pdx_hw_delay(b->h,t->us);
    return rc?rc:t->ready?pdxRBuWait(b):0;
}
static inline int pdxRCalRun(PdxR *b,const PdxRCalOp *t,unsigned n){
    int rc=0;
    for(unsigned i=0;!rc&&i<n;i++)rc=pdxRCalSend(b,t+i);
    return rc;
}
/* Framing of pdxRVcmPair, eight bytes. */
static inline int pdxRCalGet(PdxR *b,unsigned reg,uint8_t out[8]){
    PdxCamCciCtx *c=&b->h->cci;
    const unsigned m=1;
    if(b->p->sensor!=888||b->p->m->cci_master!=m||c->bus||!b->calBound||(reg&7u)||reg>(b->variant==PDXR_V_INSPECT?0x4000u:PDXR_CAL_BYTES)-8u)return -PDX_CAM_EPERM;
    if(pdxInspectTime(b))return -PDX_CAM_ETIMEDOUT;
    const uint32_t w[]={pdx_cci_pack_set_param(0x50),PDX_CCI_CMD_LOCK,
        PDX_CCI_CMD_WRITE_DISABLE_P|(2u<<4)|(reg&0xff00u)|((reg&255u)<<16),
        PDX_CCI_CMD_READ|(8u<<4),PDX_CCI_CMD_UNLOCK};
    pdx_cci_clear_irqs(c);
    for(unsigned j=0;j<REAR_N(w);j++)pdxRCciWrite(b,PDX_CCI_Q_LOAD_DATA(m,1),w[j]);
    c->last_words=pdxRCciRead(b,PDX_CCI_Q_CUR_WORD_CNT(m,1));
    uint32_t irq=0;
    int rc=-PDX_CAM_EIO;
    if(!b->io_error&&c->last_words==REAR_N(w)){
        pdxRCciWrite(b,PDX_CCI_Q_EXEC_WORD_CNT(m,1),REAR_N(w));
        pdxRCciWrite(b,PDX_CCI_REG_QUEUE_START,PDX_CCI_Q_START_BIT(m,1));
        if(!b->io_error)irq=pdx_cci_wait(c,PDX_CCI_IRQ_RD_DONE(m)|PDX_CCI_IRQ_ERRORS(m),100000);
        if(!irq)rc=-PDX_CAM_ETIMEDOUT;
    }
    c->last_status=irq;
    if((irq&PDX_CCI_IRQ_RD_DONE(m))&&!(irq&PDX_CCI_IRQ_ERRORS(m))){
        c->last_level=pdxRCciRead(b,PDX_CCI_M_READ_BUF_LEVEL(m));
        if(c->last_level==3){
            unsigned at=0;
            for(unsigned k=0;k<3;k++){
                const uint32_t v=pdxRCciRead(b,PDX_CCI_M_READ_DATA(m));
                for(unsigned i=k?0:1;i<4&&at<8;i++)out[at++]=(uint8_t)(v>>(8*i));
            }
            pdx_cci_clear_irqs(c);
            if(!b->io_error){c->rx_count++;return 0;}
        }
    }
    if(irq&PDX_CCI_IRQ_NACK(m))c->nack_count++;
    else if(rc==-PDX_CAM_ETIMEDOUT)c->timeout_count++;
    else c->error_count++;
    if(b->io_error)rc=b->io_error;
    b->io_error=0;pdx_cci_recover_master(c,m);
    return rc;
}
/* No sum covers the LRC part (parseMaunakeaWideCalibrationData @1688f8 takes a value from the first three bytes only), so: both copies alike,
 * and equal to what onInitParameters @132604 packs from the value. */
static inline int pdxRLrcCheck(const uint8_t *d){
    const uint8_t *p=d+PDXR_LRC_AT;
    if(!pdxRNonblank(p,PDXR_LRC_BYTES))return -PDX_CAM_EIO;
    for(unsigned i=0;i<PDXR_LRC_BYTES;i+=6,p+=6){
        const unsigned v=(p[0]&63u)<<4|p[1]>>4;
        const uint8_t w[3]={(uint8_t)(v>>4),(uint8_t)((v&15u)<<4|v>>8),(uint8_t)v};
        for(unsigned j=0;j<6;j++)if(p[j]!=w[j%3])return -PDX_CAM_EIO;
    }
    return 0;
}
/* Both sums as pdxRFactory, on the part read here. */
static inline int pdxRCalCheck(const uint8_t *d){
    const char *name=kPdxCamModules[0].module_name;
    for(unsigned j=0;j<8;j++)if(d[j]!=(uint8_t)name[j])return -PDX_CAM_ENODEV;
    if(pdxRBe16(d+0x50)!=pdxRSum(d,0x1500,1)||pdxRBe16(d+0x1575)!=pdxRSum(d+0x1500,0x6f,0)||
       !pdxRNonblank(d+PDXR_QSC_AT,PDXR_QSC_BYTES))return -PDX_CAM_EIO;
    return pdxRLrcCheck(d);
}
#include "PdxC40Bu.h"
static inline int pdxRCalRead(PdxR *b){
    PdxCamHw *h=b->h;
    uint8_t *d=b->cal,rate=0;
    if(!d||(b->variant!=PDXR_V_CAL&&b->variant!=PDXR_V_INSPECT)||b->p->sensor!=888||!h->cci_open||!b->reset||h->chip_id!=b->p->m->chip_id_expected)return -PDX_CAM_EPERM;
    if(b->variant==PDXR_V_INSPECT&&(!b->prior||d==b->prior||b->level!=PDXR_ID||
       b->flags!=REAR_ALLOW_GPIO72||b->act||b->live||b->p->m->cci_master!=1||
       h->cci.bus||h->chip_id!=0x888||pdxRCalCheck(b->prior)))return -PDX_CAM_EPERM;
    if(b->variant==PDXR_V_INSPECT){
        if(!h->ops.now_us)return -PDX_CAM_EPERM;
        b->inspectStart=h->ops.now_us(h->ops.ctx);
    }
    b->calBound=1;
    PDX_HW_STEP(h,"cal-ready",0);
    int rc=pdxRBuWait(b);                              /* a read, before the first write */
    PDX_HW_STEP(h,"cal-open",rc);
    if(!rc)rc=pdxRCalRun(b,pdxRCalOpen,REAR_N(pdxRCalOpen));
    if(!rc)rc=pdx_cci_read16(&h->cci,1,0x50,0,&rate,1);
    if(b->io_error){rc=b->io_error;b->io_error=0;}
    PDX_HW_STEP(h,"cal-rate",rate);
    if(!rc&&(rate==255u||(b->variant==PDXR_V_INSPECT&&!rate)))rc=-PDX_CAM_EIO;
    if(!rc)rc=pdxRCalRun(b,pdxRCalRate,REAR_N(pdxRCalRate));
    const PdxRCalOp set={0x3e,4,0x6084,{0,0,0,(uint8_t)(rate>>1)},1,1000};
    if(!rc)rc=pdxRCalSend(b,&set);
    PDX_HW_STEP(h,"cal-fetch",rc);
    if(!rc)rc=pdxRCalRun(b,pdxRCalFetch,REAR_N(pdxRCalFetch));
    PDX_HW_STEP(h,"cal-read",rc);
    unsigned at=0;
    for(;!rc&&at<PDXR_CAL_BYTES;at+=8){rc=pdxRCalGet(b,at,d+at);if(rc)break;}
    if(b->variant==PDXR_V_INSPECT){
        if(!rc)rc=pdxC40Inspect(b,rate);
        if(!rc)rc=pdxInspectTime(b);
        PDX_HW_LOG(h,"inspect rc=%d ms=%u pending_down=1\n",rc,
                   (unsigned)((h->ops.now_us(h->ops.ctx)-b->inspectStart)/1000));
        b->calBound=0;
        return rc;
    }
    PDX_HW_STEP(h,"cal-close",at);
    if(!rc)rc=pdxRCalRun(b,pdxRCalClose,REAR_N(pdxRCalClose));   /* after an error the power goes, which closes it too */
    b->calBound=0;
    b->calRead=rc?0:at;
    const int good=rc?rc:pdxRCalCheck(d);
    PDX_HW_LOG(h,"cal rate=%x read=%u/%u rc=%d check=%d",rate,at,PDXR_CAL_BYTES,rc,good);
    if(!rc)PDX_HW_LOG(h," sum=%x/%x sum2=%x/%x qsc=%x %x..%x",pdxRSum(d,0x1500,1),pdxRBe16(d+0x50),pdxRSum(d+0x1500,0x6f,0),
                      pdxRBe16(d+0x1575),pdxRBe(d+PDXR_QSC_AT),pdxRBe(d+PDXR_QSC_AT+4),pdxRBe(d+PDXR_QSC_AT+PDXR_QSC_BYTES-4));
    if(!rc)PDX_HW_LOG(h," lrc=%d %x..%x",pdxRLrcCheck(d),pdxRBe(d+PDXR_LRC_AT),pdxRBe(d+PDXR_LRC_AT+PDXR_LRC_BYTES-4));
    PDX_HW_LOG(h,"\n");
    return good;
}
/* A run of the calibration to consecutive registers, eight a packet. */
static inline int pdxRBytes(PdxR *b,unsigned reg,const uint8_t *d,unsigned n){
    for(unsigned i=0;i<n;i+=8){
        uint32_t w[8];
        const unsigned k=n-i>8?8:n-i;
        for(unsigned j=0;j<k;j++)w[j]=PDX_CCI_CMD_WRITE|(3u<<4)|(((reg+i+j)>>8)<<8)|(((reg+i+j)&255u)<<16)|((uint32_t)d[i+j]<<24);
        const int rc=pdxRPacket(b,b->p->m->i2c_addr_7bit,w,k);
        if(rc)return rc;
        b->acked+=k;
    }
    return 0;
}
static inline int pdxRList(PdxR *b,const PdxRearReg *r,unsigned n){
    for(unsigned i=0;i<n;i++){
        const uint8_t v=r[i].value;
        if(r[i].end)return -PDX_CAM_EINVAL;
        const int rc=pdxRBytes(b,r[i].addr,&v,1);
        if(rc)return rc;
    }
    return 0;
}
/* c24: powerUp @1321c8 sends this right after the global table when the camera's index is 0. */
static inline int pdxRAux(PdxR *b){
    if((b->variant!=PDXR_V_AUX&&b->variant!=PDXR_V_FULL)||b->p->sensor!=888)return -PDX_CAM_EPERM;
    return pdxRList(b,imx888Aux,REAR_N(imx888Aux)-1);
}
/* c24: table 0x13, before the QSC (powerUpDelayed @13220c). DF7F and 7533 turn d000.. and bb00.. into the LRC memory; without them these writes
 * would hit 106 registers of the global table. An error leaves at once and the power goes: nothing tries to close it on a bus that failed. */
static const PdxRearReg pdxRLrcOpen[]={{0xdf7f,1,0},{0x7533,1,0}};
static const PdxRearReg pdxRLrcClose[]={{0x7533,0,0},{0xdf7f,0,0},{0x3214,1,0}};
static inline int pdxRLrc(PdxR *b){
    PdxCamHw *h=b->h;
    const uint8_t *d=b->cal;
    if(!d||b->variant!=PDXR_V_FULL||b->p->sensor!=888||pdxRCalCheck(d))return -PDX_CAM_EPERM;
    int rc=pdxRList(b,pdxRLrcOpen,REAR_N(pdxRLrcOpen));
    if(!rc)rc=pdxRBytes(b,0xd000,d+PDXR_LRC_AT,4096);
    if(!rc)rc=pdxRBytes(b,0xbb00,d+PDXR_LRC_AT+4096,PDXR_LRC_BYTES-4096u);
    if(!rc)rc=pdxRList(b,pdxRLrcClose,REAR_N(pdxRLrcClose));
    PDX_HW_LOG(h,"lrc sent=%u rc=%d\n",PDXR_LRC_BYTES,rc);
    return rc;
}
/* After the global table, before the mode, as powerUpDelayed @13220c. The read-back is reported, not judged. */
static inline int pdxRQsc(PdxR *b){
    PdxCamHw *h=b->h;
    const PdxCamModuleDesc *m=b->p->m;
    const uint8_t *d=b->cal;
    if(!d||(b->variant!=PDXR_V_QSC&&b->variant!=PDXR_V_FULL)||b->p->sensor!=888||pdxRCalCheck(d))return -PDX_CAM_EPERM;
    const int bad=pdxRBytes(b,PDXR_QSC_REG,d+PDXR_QSC_AT,PDXR_QSC_BYTES);
    if(bad)return bad;
    PDX_HW_LOG(h,"qsc sent=%u",PDXR_QSC_BYTES);
    static const uint16_t look[]={0,0x660,PDXR_QSC_BYTES-2};
    for(unsigned k=0;k<REAR_N(look);k++){
        uint16_t v=0;
        int rc=pdx_cci_read_reg16_u16_be(&h->cci,m->cci_master,m->i2c_addr_7bit,(uint16_t)(PDXR_QSC_REG+look[k]),&v);
        if(b->io_error)rc=b->io_error;
        if(rc){PDX_HW_LOG(h," rc=%d\n",rc);return rc;}
        PDX_HW_LOG(h," %x:%x/%x",PDXR_QSC_REG+look[k],v,pdxRBe16(d+PDXR_QSC_AT+look[k]));
    }
    PDX_HW_LOG(h,"\n");
    return 0;
}
/* c23 comparisons on top of the vendor's still mode. */
static const PdxRearReg pdxRNoRemosaic[]={{0x3205,0,0},{0x3206,0,0}};
static inline int pdxRVariant(PdxR *b){
    if(b->variant!=PDXR_V_NO3206&&b->variant!=PDXR_V_NOREMOSAIC)return 0;
    uint32_t w[2];
    unsigned n=0;
    for(unsigned j=b->variant==PDXR_V_NO3206;j<2;j++){
        const PdxRearReg *r=pdxRNoRemosaic+j;
        w[n++]=PDX_CCI_CMD_WRITE|(3u<<4)|((uint32_t)(r->addr>>8)<<8)|((uint32_t)(r->addr&255u)<<16)|((uint32_t)r->value<<24);
    }
    return pdxRPacket(b,b->p->m->i2c_addr_7bit,w,n);
}
