#pragma once
#include "PdxCamRBinding.h"
/* Camino @10d77c..10d964. Five signed BE16 pairs. 0x447fc000 is
 * 1023.0f. Truncation agrees for all nonzero 16-bit differences. */
static inline int pdxRVcmQ12(PdxRView hi,PdxRView lo,uint8_t out[10]){
    if(!hi.bytes||!lo.bytes||!out||hi.length!=10||lo.length!=10)return -PDX_CAM_EPERM;
    uint8_t tmp[10];
    for(unsigned i=0;i<10;i+=2){
        int a=(int)pdxRBe16(hi.bytes+i),b=(int)pdxRBe16(lo.bytes+i);
        int delta=(a>=32768?a-65536:a)-(b>=32768?b-65536:b);
        if(!delta)return -PDX_CAM_EPERM;
        int q=(1023*4096)/delta;
        if(q>32767||q< -32768)return -PDX_CAM_EPERM;
        tmp[i]=(uint8_t)((uint16_t)q>>8);tmp[i+1]=(uint8_t)q;
    }
    for(unsigned j=0;j<10;j++)out[j]=tmp[j];
    return 0;
}
/* Same queue framing as c17 pdx_cci_read16. Keep the generic four-byte
 * read limit unchanged. Only these two exact ten-byte reads are valid. */
static inline int pdxRVcmPair(PdxR *b,unsigned reg,uint8_t out[10]){
    PdxCamCciCtx *c=&b->h->cci;
    if(b->p->sensor!=650||b->p->m->cci_master||c->bus||!b->actBound||!out||
       (reg!=0x7085&&reg!=0x708a))return -PDX_CAM_EPERM;
    const uint32_t w[]={pdx_cci_pack_set_param(0x1c),PDX_CCI_CMD_LOCK,
        PDX_CCI_CMD_WRITE_DISABLE_P|(2u<<4)|0x7000u|((reg&255u)<<16),
        PDX_CCI_CMD_READ|(10u<<4),PDX_CCI_CMD_UNLOCK};
    pdx_cci_clear_irqs(c);
    for(unsigned j=0;j<REAR_N(w);j++)pdxRCciWrite(b,PDX_CCI_Q_LOAD_DATA(0,1),w[j]);
    c->last_words=pdxRCciRead(b,PDX_CCI_Q_CUR_WORD_CNT(0,1));
    uint32_t irq=0;
    int rc=-PDX_CAM_EIO;
    if(!b->io_error&&c->last_words==REAR_N(w)){
        pdxRCciWrite(b,PDX_CCI_Q_EXEC_WORD_CNT(0,1),REAR_N(w));
        pdxRCciWrite(b,PDX_CCI_REG_QUEUE_START,PDX_CCI_Q_START_BIT(0,1));
        if(!b->io_error)irq=pdx_cci_wait(c,PDX_CCI_IRQ_RD_DONE(0)|PDX_CCI_IRQ_ERRORS(0),100000);
        if(!irq)rc=-PDX_CAM_ETIMEDOUT;
    }
    c->last_status=irq;
    if((irq&PDX_CCI_IRQ_RD_DONE(0))&&!(irq&PDX_CCI_IRQ_ERRORS(0))){
        c->last_level=pdxRCciRead(b,PDX_CCI_M_READ_BUF_LEVEL(0));
        if(c->last_level==3){
            unsigned at=0;
            for(unsigned k=0;k<3;k++){
                uint32_t v=pdxRCciRead(b,PDX_CCI_M_READ_DATA(0));
                for(unsigned i=k?0:1;i<4&&at<10;i++)out[at++]=(uint8_t)(v>>(8*i));
            }
            pdx_cci_clear_irqs(c);
            if(!b->io_error){c->rx_count++;return 0;}
        }
    }
    if(irq&PDX_CCI_IRQ_NACK(0))c->nack_count++;
    else if(rc==-PDX_CAM_ETIMEDOUT)c->timeout_count++;
    else c->error_count++;
    if(b->io_error)rc=b->io_error;
    b->io_error=0;pdx_cci_recover_master(c,0);
    return rc;
}
static inline int pdxRVcmCalibrate(PdxR *b,const PdxRCal *cal){
    uint8_t a[10],z[10],coeff[10];
    int rc=pdxRVcmPair(b,0x7085,a);
    if(rc)return rc;
    pdx_hw_delay(b->h,200);
    rc=pdxRVcmPair(b,0x708a,z);
    if(rc)return rc;
    pdx_hw_delay(b->h,200);
    const PdxRView high={a,sizeof(a)},low={z,sizeof(z)};
    rc=pdxRVcmQ12(high,low,coeff);
    if(rc)return rc;
    /* Refuse any value outside the independently approved calibration.
     * WRITE count 12 = BE16 register plus 10 payload bytes. */
    uint32_t w[4]={PDX_CCI_CMD_WRITE|(12u<<4)|(0x70u<<8)|(0x97u<<16),0,0,0};
    for(unsigned j=0;j<10;j++){
        if(coeff[j]!=cal->q12.bytes[j])return -PDX_CAM_EPERM;
        w[(3+j)/4]|=(uint32_t)coeff[j]<<(8*((j+3)%4));
    }
    rc=pdxRPacket(b,0x1c,w,4);
    if(rc)return rc;
    pdx_hw_delay(b->h,200);
    /* @10dd88..10ddec. No servo retry/reset on an unexpected state. */
    uint16_t status=0;
    rc=pdx_cci_read_reg16_u16_be(&b->h->cci,0,0x1c,0x7010,&status);
    if(b->io_error)return b->io_error;
    if(rc)return rc;
    pdx_hw_delay(b->h,200);
    return (status&0xf003u)==(0x1000u|cal->servo)?0:-PDX_CAM_EPERM;
}
