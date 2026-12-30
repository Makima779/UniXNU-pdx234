#pragma once
/* NM-CAM c18: one wait loop for all three rear sensors.
 * Receiver status as the phone reported it (c13..c17): a healthy stream reads 0x4000ff. Bit 22 (packet with an unmapped VC/DT, i.e. the
 * sensor's embedded lines) is normal, and the capture bits 8/9/10 stay 0 because the capture control register 0x208 is not written.
 * Fatal set (c19): camera.ko cam_ife_csid_lite_780_csi2_reg_info @2a558 word 75 is 0x9fa800; the partly fatal 0x1000 (C-PHY SOT reception) is
 * only reported. Bit 11 (no C-PHY EOT) is only reported too: cam_ife_csid_ver2_rx_err_top_half .text+8de64..8dec0 drops it for sensors that
 * use EPD, and on the phone (c18) it was the only error bit of a frame that was correct to the last bit. */
#include "PdxCamStreamCore.h"
#include "PdxCamCphyCore.h"

/* c20: everything the vendor prints when a write master or a path complains, plus the settings the c19 failure left in doubt. Only reads.
 * 1264 CCIF violation, 1270 image size violation (cam_vfe_bus_ver3_err_irq_top_half @1b3758/1b37fc, vfe_lite78x_bus_hw_info +34/+3c), 148c constraint
 * (@1b3b58 +70), 1474..1480 last consumed addresses, 7a20 the port's fill level: queued [6:0], pending [22:16] (@14d8dc). */
static inline void rearDiag(PdxCamHw *h){
    static const uint32_t ifl[]={0x1264,0x1268,0x1270,0x1474,0x1478,0x147c,0x1480,0x1488,0x148c,0x122c,0x534,0x538,0x53c,0x58c,0x594,0x59c,0x5a4,0x5ac};
    static const uint32_t noc[]={0x7a20,0x7a30,0x7a34,0x7a38,0x7a40,0x7a48};
    static const uint32_t cfg[]={0x13de4,0x11294,0x13140,0x13004};     /* camnoc, cphy_rx, csid, ife_lite dividers */
    static const uint32_t ctx[]={0,4,0x10,0x30,0x58,0x68};             /* sctlr, actlr, tcr2, tcr, fsr, fsynr0 */
    PDX_HW_LOG(h,"diag ife");
    for(unsigned i=0;i<sizeof ifl/4;i++) PDX_HW_LOG(h," %x=%x",ifl[i],pdx_hw_rd(h,PDX_CSID(ifl[i])));
    PDX_HW_LOG(h,"\ndiag noc");
    for(unsigned i=0;i<sizeof noc/4;i++) PDX_HW_LOG(h," %x=%x",noc[i],pdx_hw_rd(h,PDX_CAM_CAMNOC_PHYS+noc[i]));
    PDX_HW_LOG(h," clk");
    for(unsigned i=0;i<sizeof cfg/4;i++) PDX_HW_LOG(h," %x=%x",cfg[i],pdx_hw_rd(h,PDX_CAMCC(cfg[i])));
    PDX_HW_LOG(h," cb");
    for(unsigned i=0;i<sizeof ctx/4;i++) PDX_HW_LOG(h," %x=%x",ctx[i],pdx_smmu_rd(h,pdx_smmu_cb(h,h->st.bank)+ctx[i]));
    PDX_HW_LOG(h,"\n");
}
/* c20: the order of events. A line is kept whenever a latched status bit shows up for the first time; the last one says when packets stopped. */
typedef struct { uint32_t t,rx,rdi,bus,done,packets,addr; } RearEvent;
typedef struct { RearEvent e[12]; uint32_t n,packets,still,queued,pending,samples; uint64_t start; } RearTrace;
static inline void rearSample(PdxCamHw *h,RearTrace *r){
    PdxCamStream *s=&h->st;
    const uint32_t rx=s->rx_status,rdi=s->rdi_status,bus=s->bus_status,done=s->buf_done;
    s->rdi_status|=pdx_hw_rd(h,PDX_CSID(0xec));
    s->bus_status|=pdx_hw_rd(h,PDX_CSID(0x1228));
    s->rx_status|=pdx_hw_rd(h,PDX_CSID(0x9c));
    s->buf_done|=pdx_hw_rd(h,PDX_CSID(0x8c));
    const uint32_t fill=pdx_hw_rd(h,PDX_CAM_CAMNOC_PHYS+0x7a20),packets=pdx_hw_rd(h,PDX_CSID(0x240));
    const uint32_t t=h->ops.now_us?(uint32_t)(h->ops.now_us(h->ops.ctx)-r->start):r->samples;
    r->samples++;
    if((fill&127u)>r->queued) r->queued=fill&127u;
    if(((fill>>16)&127u)>r->pending) r->pending=(fill>>16)&127u;
    if(packets!=r->packets){r->packets=packets;r->still=t;}
    if((rx!=s->rx_status||rdi!=s->rdi_status||bus!=s->bus_status||done!=s->buf_done)&&r->n<12u)
        r->e[r->n++]=(RearEvent){t,s->rx_status,s->rdi_status,s->bus_status,s->buf_done,packets,pdx_hw_rd(h,PDX_CSID(0x1474))};
}
static inline void rearTraceLog(PdxCamHw *h,const RearTrace *r){
    for(unsigned i=0;i<r->n;i++) PDX_HW_LOG(h,"ev t=%u rx=%x rdi=%x bus=%x done=%x packets=%u addr=%x\n",r->e[i].t,r->e[i].rx,r->e[i].rdi,r->e[i].bus,r->e[i].done,
                                            r->e[i].packets,r->e[i].addr);
    PDX_HW_LOG(h,"trace samples=%u last_packet t=%u n=%u fill_max queued=%u pending=%u\n",r->samples,r->still,r->packets,r->queued,r->pending);
}

static inline int rearWait(PdxCamHw *h,const uint8_t *frame,uint32_t base,uint32_t bytes,uint32_t stride,uint32_t pixels){
    PdxCamStream *s=&h->st;
    if(!frame||!s->wm_on||!s->rdi_on||!s->attached||!s->streams_on) return -PDX_CAM_EPERM;
    const uint32_t tail=bytes-stride+pixels-32u;
    uint32_t ms=0,errAt=0,errFirst=0;
    int rc=-PDX_CAM_ETIMEDOUT,done=0;
    RearTrace trace; memset(&trace,0,sizeof trace); trace.start=h->ops.now_us?h->ops.now_us(h->ops.ctx):0u;
    for(;ms<1000&&!done;ms++){
        for(unsigned i=0;i<(ms<100u?40u:1u);i++){rearSample(h,&trace);if(ms<100u) pdx_hw_delay(h,20);}  /* about a millisecond, finely looked at */
        s->rx_status|=pdx_hw_rd(h,PDX_CSID(0x9c));
        s->rdi_status|=pdx_hw_rd(h,PDX_CSID(0xec));
        s->buf_done|=pdx_hw_rd(h,PDX_CSID(0x8c));
        s->bus_status|=pdx_hw_rd(h,PDX_CSID(0x1228));
        s->fsr=pdx_smmu_rd(h,pdx_smmu_cb(h,s->bank)+0x58u)&PDX_SMMU_FSR_FAULTS;
        /* Only a translation fault or an unreachable block ends the wait at once. Link errors are judged after it, with the counters. */
        if(s->fsr||pdx_smmu_healthy(h)||s->buf_done==~0u||s->bus_status==~0u){rc=-PDX_CAM_EIO;break;}
        const int status=rearFrameStatus(s->rx_status,s->rdi_status);
        if(status==-PDX_CAM_EIO&&!errFirst){errAt=ms+1u;errFirst=s->rx_status;}
        /* WM0 group 1 @487d8, output offset 0 @49590, HW offset 0 @4a194; start_vfe_out @1ac878..898, CSID done @2b1f0. */
        if((s->rdi_status&(REAR_RDI_SOF|REAR_RDI_EOF))==(REAR_RDI_SOF|REAR_RDI_EOF)&&((s->buf_done|s->bus_status)&2u)){
            h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,base+(tail&~63u),128);
            if(!pdx_all_canary(frame+tail,32)) done=1;
        }
        if(!done&&ms>=100u) pdx_hw_delay(h,1000);
    }
    if(done) rc=0;
    if(rc!=-PDX_CAM_EIO&&rearFrameStatus(s->rx_status,s->rdi_status)==-PDX_CAM_EIO) rc=-PDX_CAM_EIO;
    PDX_HW_LOG(h,"rear wait ms=%u done=%d rx=%x rdi=%x csid_done=%x bus=%x fsr=%x err_first=%x@%u packets=%u ecc=%u crc=%u\n",ms,done,
               s->rx_status,s->rdi_status,s->buf_done,s->bus_status,s->fsr,errFirst,errAt,pdx_hw_rd(h,PDX_CSID(0x240)),
               pdx_hw_rd(h,PDX_CSID(0x244)),pdx_hw_rd(h,PDX_CSID(0x248)));
    rearTraceLog(h,&trace);
    rearDiag(h);
    if(rc) pdx_frame_report(h);
    return rc;
}
