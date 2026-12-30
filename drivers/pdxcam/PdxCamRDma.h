#pragma once
/* c17-compatible, single-shot. Camera-owned, pinned memory from PdxCamHwOps only.
 * No pointer or physical address supplied by a command is accepted. */
#include "PdxCamStreamCore.h"
#include "PdxCamCphyCore.h"
#include "PdxCamRearWait.h"
#include "PdxCamRProfiles.h"
#include "PdxCamRExpo.h"

typedef struct {
    uint32_t width,height,pixels,stride,bytes,pages,leaves,alloc;
} PdxRLayout;

static inline PdxRLayout pdxRLayout(const PdxRProfile *p,unsigned still) {
    PdxRLayout d;
    d.width=p->width[still];
    d.height=p->height[still];
    d.pixels=d.width*5u/4u;
    d.stride=(d.pixels+15u)&~15u;
    d.bytes=d.stride*d.height;
    d.pages=(d.bytes+4095u)/4096u;
    d.leaves=(((PDX_CAM_IOVA>>12)&511u)+d.pages+511u)/512u;
    d.alloc=(d.pages+2u)*4096u;
    return d;
}
typedef struct {
    PdxCamHw *h;
    const PdxRProfile *p;
    unsigned slot,flags,gateChecked,gateOwned,gateReset,gateCfg,cciClock,hub,batch,acked,act,actBound,calBound,calRead,variant,expo;
    uint32_t offset,ring,db[11];
    RearLink link;
    uint32_t still,bars,level;
    unsigned rails,clocks,prepared,ife,reset;
    uint32_t passed; /* this persistent context, common 1..4 then per-mode 5..7 */
    uint32_t power_errors;
    int io_error,cleanup,fault;
    uint32_t phy_status[20],phy_words; /* csiphy_v2_1_2 @5c194,5c1b0 */
    uint64_t inspectStart;
    const uint8_t *prior; /* private checked c24 prefix, diagnostic only */
    uint8_t *cal; /* c23: the session's copy of the module calibration */
    const PdxCamLiveOps *live; /* c25: the endless preview; NULL: one frame */
    uint8_t *tables;
    uint8_t *frame; /* never exported until idle, unmapped, checked */
} PdxR;

enum { PDXR_POWER=1,PDXR_CLK,PDXR_CCI,PDXR_ID,PDXR_MODE,PDXR_LINK,PDXR_FRAME };
static inline int pdxRMem(PdxR *b,uint8_t **tables) {
    PdxCamHw *h=b->h;
    PdxRLayout d=pdxRLayout(b->p,b->still);
    uint32_t n=0,m=0;
    uint8_t *f=NULL,*t=NULL;
    int rc=h->ops.mem(h->ops.ctx,PDX_CAM_MEM_FRAME,&f,&n);
    if(!rc) rc=h->ops.mem(h->ops.ctx,PDX_CAM_MEM_TABLES,&t,&m);
    if(rc) return rc;
    /* Three isolated preview slots. One static frame may reuse the entire ring
     * only after the last preview has been retired and unmapped. */
    if(b->slot>=(b->still?1u:3u)) return -PDX_CAM_EINVAL;
    b->offset=d.alloc*b->slot;
    if(!f||!t||n<d.alloc*(b->still?1u:3u)||m<(2+d.leaves)*4096u) return -PDX_CAM_ENOMEM;
    uintptr_t x=(uintptr_t)f,y=(uintptr_t)t;
    if(((x|y)&4095u) || (x<y?y-x<n:x-y<(2+d.leaves)*4096u)) return -PDX_CAM_EINVAL;
    f+=b->offset;
    if((b->frame&&b->frame!=f)||(b->tables&&b->tables!=t)) return -PDX_CAM_EBUSY;
    b->frame=f; b->tables=t; *tables=t;
    return 0;
}
/* Same three-level stage-1 descriptors and IOVA as c17 pdx_smmu_tables.
 * Only the first frame maps. Nothing follows the last leaf, including the two guards.
 * The allocator guarantees stable, distinct frame pages until detach. */
static inline int pdxRTables(PdxR *b) {
    PdxCamHw *h=b->h;
    PdxRLayout d=pdxRLayout(b->p,b->still);
    if(h->quad)return pdxQuadTables(h,b->frame,d.bytes,d.alloc);
    uint64_t pa[34];
    uint8_t *mem=NULL;
    if(h->st.oas>5 || d.leaves>32 || h->st.attached || h->st.streams_on) return -PDX_CAM_EPERM;
    int rc=pdxRMem(b,&mem);
    if(rc) return rc;
    static const unsigned bits[]={32,36,40,42,44,48};
    uint64_t limit=1ull<<bits[h->st.oas];
    for(unsigned j=0;j<2+d.leaves;j++){
        rc=h->ops.mem_pa(h->ops.ctx,PDX_CAM_MEM_TABLES,j,pa+j);
        if(rc) return rc;
        if(!pa[j]||(pa[j]&4095u)||pa[j]>=limit) return -PDX_CAM_EINVAL;
        for(unsigned k=0;k<j;k++) if(pa[j]==pa[k]) return -PDX_CAM_EINVAL;
    }
    uint64_t *t=(uint64_t*)(void*)mem;
    memset(mem,0,(2+d.leaves)*4096u);
    t[PDX_CAM_IOVA>>30]=pa[1]|3u;
    for(unsigned j=0;j<d.leaves;j++)
        t[512u+((PDX_CAM_IOVA>>21)&511u)+j]=pa[j+2]|3u;
    /* Detect duplicate physical pages before installing the mapping. Scratch
     * is the CPU-owned first 64 KiB of the frame before canary initialization. */
    if(d.pages+2u>=32768u||((PDX_CAM_IOVA>>21)&511u)+d.leaves>512u) return -PDX_CAM_EINVAL;
    uint16_t *seen=(uint16_t*)(void*)b->frame;
    memset(seen,0,65536u);
    uint64_t guard[2]={0,0};
    for(unsigned k=0;k<2;k++){
        rc=h->ops.mem_pa(h->ops.ctx,PDX_CAM_MEM_FRAME,b->offset/4096u+d.pages+k,guard+k);
        if(rc) return rc;
        if(!guard[k]||(guard[k]&4095u)||guard[0]==guard[1]) return -PDX_CAM_EINVAL;
        for(unsigned n=0;n<2+d.leaves;n++) if(pa[n]==guard[k]) return -PDX_CAM_EPERM;
    }
    for(unsigned j=0;j<d.pages;j++){
        uint64_t at=0;
        rc=h->ops.mem_pa(h->ops.ctx,PDX_CAM_MEM_FRAME,b->offset/4096u+j,&at);
        if(rc) return rc;
        if(!at||(at&4095u)||at>=limit) return -PDX_CAM_EINVAL;
        for(unsigned k=0;k<2+d.leaves;k++) if(pa[k]==at) return -PDX_CAM_EPERM;
        if(at==guard[0]||at==guard[1]) return -PDX_CAM_EPERM;
        unsigned key=(at>>12)&32767u;
        uint64_t *leaf=t+1024u+((PDX_CAM_IOVA>>12)&511u);
        uint64_t entry=at|(3ull<<53)|0x443u;
        unsigned probe=0;
        while(seen[key]){
            if(seen[key]>j||++probe>j) return -PDX_CAM_EIO;
            if(leaf[seen[key]-1u]==entry) return -PDX_CAM_EPERM;
            key=(key+1u)&32767u;
        }
        seen[key]=(uint16_t)(j+1u);
        leaf[j]=entry;
    }
    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_TABLES,0,(2+d.leaves)*4096u);
    h->st.root=pa[0];
    return 0;
}
static inline int pdxRAttach(PdxR *b) {
    PdxCamHw *h=b->h;
    PdxRLayout d=pdxRLayout(b->p,b->still);
    /* Prepare the frame outside the global SMMU lock. */
    uint8_t *t=NULL;
    if(h->st.attached||h->st.streams_on||h->st.stuck) return -PDX_CAM_EBUSY;
    int rc=pdxRMem(b,&t);
    if(rc) return rc;
    uint8_t *base=b->frame;
    rc=h->ops.smmu_lock(h->ops.ctx,1);
    if(rc) return rc;
    rc=pdx_smmu_scan(h,0);
    if(!rc) rc=pdxRTables(b);
    if(!rc && base!=b->frame) rc=-PDX_CAM_EIO;
    if(!rc){
        memset(base,PDX_CAM_CANARY,d.alloc);
        h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,b->offset,d.alloc);
    }
    for(unsigned n=0;!rc&&n<PDX_SMMU_OP_ATTACHED;n++){
        rc=pdx_smmu_do(h,n);
        if(!rc&&(n==PDX_SMMU_OP_ON||n==PDX_SMMU_OP_SMR2)) rc=pdx_smmu_healthy(h);
    }
    if(rc&&h->st.attached) pdx_hw_note(h,pdx_smmu_detach_locked(h));
    int unlock=h->ops.smmu_lock(h->ops.ctx,0);
    return rc?rc:unlock;
}
/* camera.ko vfe_lite78x_bus_irq_reg @486d0..d8, vfe_lite78x_bus_hw_info
 * @48748..4c, @48760..78, @4879c..a4, @487c8. c17 pdx_wm_on RAW10. */
static inline int pdxRWm(PdxR *b) {
    PdxCamHw *h=b->h;
    const PdxRLayout d=pdxRLayout(b->p,b->still);
    if(!h->st.attached||!h->st.streams_on||!h->st.noc_on||!b->frame||
       h->st.bank==PDX_CAM_SMMU_DISPLAY_BANK||h->st.wm_on||h->st.rdi_on||
       !h->st.rx_on) return -PDX_CAM_EPERM;
    const uint32_t set[][2]={
        {0x1218,~0u},{0x1220,~0u},{0x1230,1},
        {0x1404,PDX_CAM_IOVA>>8},{0x1470,PDX_CAM_IOVA&255u},{0x1408,(d.bytes+255u)>>8},
        {0x140c,(d.height<<16)|(d.stride>>4)},{0x1410,0},{0x1414,d.stride},
        {0x1418,0},{0x1460,1},{0x1464,~0u},{0x1484,0xb00}};
    for(unsigned i=0;i<REAR_N(set);i++){
        int rc=pdx_hw_wr(h,PDX_CSID(set[i][0]),set[i][1]);
        if(rc) return rc;
    }
    for(unsigned i=3;i<=8;i++){
        uint32_t got=0;
        if(h->ops.rd(h->ops.ctx,PDX_CSID(set[i][0]),&got)||got!=set[i][1]) return -PDX_CAM_EIO;
    }
    int rc=pdx_smmu_healthy(h);
    if(rc) return rc;
    h->st.wm_on=1;
    return pdx_hw_wr(h,PDX_CSID(0x1400),1);
}
static inline int pdxRWait(PdxR *b) {
    const PdxRLayout d=pdxRLayout(b->p,b->still);
    if(b->h->quad)return pdx_stream_frames(b->h);
    return rearWait(b->h,b->frame,b->offset,d.bytes,d.stride,d.pixels);
}
/* Check only after a successful halt, interconnect drain and detach. */
static inline int pdxRCheckFrame(PdxR *b) {
    PdxCamHw *h=b->h;
    PdxRLayout d=pdxRLayout(b->p,b->still);
    if(!b->frame||h->st.stuck||h->st.attached||h->st.wm_on||h->st.streams_on||h->st.noc_on)
        return -PDX_CAM_EBUSY;
    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,b->offset,d.alloc);
    h->st.guard_ok=pdx_all_canary(b->frame+d.bytes,d.alloc-d.bytes);
    h->st.rows_ok=0;
    for(unsigned i=0;i<d.height;i++){
        const uint8_t *row=b->frame+i*d.stride;
        if(!pdx_all_canary(row,32)&&!pdx_all_canary(row+d.pixels-32,32)) ++h->st.rows_ok;
    }
    return h->st.guard_ok&&h->st.rows_ok==d.height?0:-PDX_CAM_EIO;
}
