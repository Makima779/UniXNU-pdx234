#pragma once
#include "PdxCamRearTypes.h"
#include "PdxCamCphyTable.h"
/* Logical write plan only. Offsets relative to selected PHY or CSID-Lite0.
 * Single non-combo C-PHY only. No D-PHY fallback. */
enum { REAR_PHY, REAR_CSID };
typedef int (*RearEmit)(void*,unsigned block,uint32_t offset,uint32_t value,unsigned wait_us);
typedef struct {
    uint64_t rate,settle; /* raw Sony/Qualcomm fields, NOT symbol Hz/ns */

    uint32_t cfg1,ctrl; /* RDI0 snapshots */
} RearLink;
static inline unsigned rearLanes(void) {
    return pdxTrioBits[0]|pdxTrioBits[1]|pdxTrioBits[2];
}
static inline int rearLinkValid(const RearLink *l) {
    return l && l->rate && l->rate<=pdxRates[REAR_N(pdxRates)-1].limit &&
           l->settle>=200000000ull && l->settle<65536ull*200000000ull;
}
static inline int rearPhy(const PdxCamModuleDesc *m,unsigned flags,const RearLink *l,RearEmit emit,void *ctx) {
    if(rearBoardGuard(m,flags)) return -PDX_CAM_EPERM;
    if(!emit||!rearLinkValid(l)) return -PDX_CAM_EINVAL;
    unsigned i=0;
    while(i<REAR_N(pdxRates) && l->rate>pdxRates[i].limit) ++i;
    /* cam_csiphy_core_cfg @25c1f0..204,25c284..290 writes is_cphy to
     * g_phy_data[idx]+8. cam_csiphy_release_from_reset_state @25f57c
     * subtracts 4, jump table @e4c70 maps type 5 to 25f5d0. +8 != 0,
     * both combo flags clear -> 25f648. Row @56898 is the sole match. */
    const unsigned j=2;
    /* cam_csiphy_cphy_data_rate_config 259e68..ea0 reciprocal multiply,
       25a024..30, jump table e4c57: type 2 low byte, 3 high, 11 nominal. */
    uint64_t settle=l->settle/200000000ull;
    if(!settle || settle>65535 || i==REAR_N(pdxRates) || csiphy_reset_exit_reg_2_1_2[j].tag!=5)
        return -PDX_CAM_EINVAL;
    /* cam_csiphy_config_dev @25978c applies the rate-specific block first.
       cam_csiphy_release_from_reset_state @25f4e0 uses runtime flags. */
    const struct {const PdxCphyReg *r; unsigned n;} seq[]={
        {csiphy_reset_enter_reg_2_1_2,1},{csiphy_common_reg_2_1_2,4},
        {csiphy_lane_en_reg_2_1_2,1},{pdxRates[i].regs,36},
        {csiphy_3ph_v2_1_2_reg,69},{csiphy_irq_reg_2_1_2,11},
        {csiphy_reset_exit_reg_2_1_2+j,1}};
    for(unsigned b=0;b<REAR_N(seq);++b) for(unsigned k=0;k<seq[b].n;++k){
        const PdxCphyReg *r=seq[b].r+k;
        unsigned v=r->tag==1?rearLanes():r->tag==2?(unsigned)(settle&255):
                   r->tag==3?(unsigned)(settle>>8):r->value;
        int rc=emit(ctx,REAR_PHY,r->off,v,r->us);
        if(rc) return rc;
    }
    return 0;
}
/* cam_csiphy_common_status_reg_dump @2552dc..255378, csiphy_v2_1_2 @5c190.
 * The 20 common words are not all IRQ enable words. Never synthesize W1C bits. */
static inline int rearPhyStatus(unsigned i,uint32_t *status,uint32_t *clear) {
    if(!status||!clear||i>=csiphy_v2_1_2[8]) return -PDX_CAM_EINVAL;
    *status=csiphy_v2_1_2[1]+4*i; *clear=csiphy_v2_1_2[2]+4*i;
    return 0;
}
/* Literals for the RAW10 VC0 policy are from c16 StreamCore:626..674.
 * camera.ko supplies the register offsets/shifts below, not c16's policy. */
static inline int rearCsid(const PdxCamModuleDesc *m,unsigned flags,const RearLink *l,RearEmit emit,void *ctx) {
    if(rearBoardGuard(m,flags)) return -PDX_CAM_EPERM;
    if(!emit||!l) return -PDX_CAM_EINVAL;
    const uint32_t *rx=cam_ife_csid_lite_780_csi2_reg_info;
    const uint32_t *r=cam_ife_csid_lite_780_rdi_0_reg_info;
    const uint32_t *c=cam_ife_csid_lite_780_cmn_reg_info;
    const uint32_t *top=cam_ife_csid_lite_780_top_irq_reg_info;
    /* cam_ife_csid_ver2_start @17b348..17b570, rx @2a65c..2a668 */
    uint32_t cfg=((m->num_lanes-1u)<<rx[65])|((uint32_t)m->lane_assign<<rx[66])|
                 (1u<<rx[67])|((m->csiphy_idx+1u)<<rx[68]);
    uint32_t all=top[7]; /* @2a1e4 */
    /* cam_ife_csid_ver2_start @17a0d8..110,17a148..164:
       c @2a390,2a368,2a480,2a35c, r @2a818. VC0/CID0, RAW10 bypass. */
    const uint32_t path=(0x2bu<<c[42])|(15u<<c[32])|(1u<<r[96])|(c[102]<<c[29]);
    /* R @2a7e0..7f8 fields at start @17a3a8..424. */
    uint32_t clear=0;
    for(unsigned j=82;j<=88;++j) clear|=1u<<r[j];
    const uint32_t writes[][2]={
        {rx[4],cfg},{rx[5],(1u<<rx[38])|(1u<<rx[48])},
        {rx[1],0x1fffffffu},{rx[2],all},{top[4],top[5]},
        {r[4],path},{r[8],l->cfg1 & ~clear},{r[10],r[112]|r[113]} /* @17a5b8..5ec */,
        {r[1],all},{r[2],all},{c[14],all},{c[15],all},{top[4],top[5]},
        {r[5],l->ctrl|1u},{r[4],path|(1u<<c[38])},{c[5],r[125]}};
    for(unsigned i=0;i<REAR_N(writes);++i){
        int rc=emit(ctx,REAR_CSID,writes[i][0],writes[i][1],0);
        if(rc) return rc;
    }
    return 0;
}
/* See evidence/irq.txt, cam_ife_csid_lite_780_{rx,path}_irq_desc
 * @ea6e0..ea920, ea938..eabf0. Input is accumulated over one capture. */
enum { REAR_RX_FATAL=0x9fa000, /* c19: vendor mask without EOT, see PdxCamRearWait.h */
       REAR_RDI_SOF=16, REAR_RDI_EOF=8 };
static inline int rearFrameStatus(uint32_t rx,uint32_t rdi) {
    if((rx & REAR_RX_FATAL) || (rdi & 0x3f1c6007u)) return -PDX_CAM_EIO;
    return (rdi&24u)==24u?0:-PDX_CAM_EBUSY;
}
