#pragma once
/* c25: the rear preview as an endless stream. This part: three buffers instead of one behind the same translation context.
 * Layout as pdxRLayout: the ring's slot n starts at n*alloc, its last two pages are the guard and stay unmapped. The camera sees the slots at
 * PDX_CAM_IOVA + n*alloc. The single shot of the diagnostic levels keeps its own functions (PdxCamRDma.h). */
#include "PdxCamRDma.h"
#define PDXR_LIVE_SLOTS 3u
static inline uint32_t pdxRLiveIova(const PdxRLayout *d,unsigned slot){return PDX_CAM_IOVA+slot*d->alloc;}
static inline int pdxRLiveTables(PdxR *b){
    PdxCamHw *h=b->h;
    const PdxRLayout d=pdxRLayout(b->p,0);
    const unsigned pages=PDXR_LIVE_SLOTS*(d.pages+2u),leaves=(((PDX_CAM_IOVA>>12)&511u)+pages+511u)/512u;
    uint64_t pa[34];
    uint8_t *mem=NULL;
    if(b->still||b->slot||h->st.oas>5||leaves>32||h->st.attached||h->st.streams_on)return -PDX_CAM_EPERM;
    int rc=pdxRMem(b,&mem);
    if(rc)return rc;
    static const unsigned bits[]={32,36,40,42,44,48};
    const uint64_t limit=1ull<<bits[h->st.oas];
    for(unsigned j=0;j<2+leaves;j++){
        rc=h->ops.mem_pa(h->ops.ctx,PDX_CAM_MEM_TABLES,j,pa+j);
        if(rc)return rc;
        if(!pa[j]||(pa[j]&4095u)||pa[j]>=limit)return -PDX_CAM_EINVAL;
        for(unsigned k=0;k<j;k++)if(pa[j]==pa[k])return -PDX_CAM_EINVAL;
    }
    if(pages>=32768u||((PDX_CAM_IOVA>>21)&511u)+leaves>512u)return -PDX_CAM_EINVAL;
    uint64_t *t=(uint64_t*)(void*)mem;
    memset(mem,0,(2+leaves)*4096u);
    t[PDX_CAM_IOVA>>30]=pa[1]|3u;
    for(unsigned j=0;j<leaves;j++)t[512u+((PDX_CAM_IOVA>>21)&511u)+j]=pa[j+2]|3u;
    /* No physical page twice, guards included. All entries are written first, the guards' are taken out again at the end; nothing walks the
     * tables before the attach. The scratch is the start of the first buffer, before it gets its marks. */
    uint16_t *seen=(uint16_t*)(void*)b->frame;
    uint64_t *leaf=t+1024u+((PDX_CAM_IOVA>>12)&511u);
    memset(seen,0,65536u);
    for(unsigned j=0;j<pages;j++){
        uint64_t at=0;
        rc=h->ops.mem_pa(h->ops.ctx,PDX_CAM_MEM_FRAME,j,&at);
        if(rc)break;
        if(!at||(at&4095u)||at>=limit){rc=-PDX_CAM_EINVAL;break;}
        for(unsigned k=0;k<2+leaves;k++)if(pa[k]==at)rc=-PDX_CAM_EPERM;
        const uint64_t entry=at|(3ull<<53)|0x443u;
        unsigned key=(at>>12)&32767u,probe=0;
        while(!rc&&seen[key]){
            if(seen[key]>j||++probe>j)rc=-PDX_CAM_EIO;
            else if(leaf[seen[key]-1u]==entry)rc=-PDX_CAM_EPERM;
            else key=(key+1u)&32767u;
        }
        if(rc)break;
        seen[key]=(uint16_t)(j+1u);
        leaf[j]=entry;
    }
    if(rc){memset(mem,0,(2+leaves)*4096u);return rc;}
    for(unsigned n=0;n<PDXR_LIVE_SLOTS;n++)for(unsigned k=0;k<2;k++)leaf[n*(d.pages+2u)+d.pages+k]=0;
    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_TABLES,0,(2+leaves)*4096u);
    h->st.root=pa[0];
    return 0;
}
static inline int pdxRLiveAttach(PdxR *b){
    PdxCamHw *h=b->h;
    const PdxRLayout d=pdxRLayout(b->p,0);
    uint8_t *t=NULL;
    if(h->st.attached||h->st.streams_on||h->st.stuck)return -PDX_CAM_EBUSY;
    int rc=pdxRMem(b,&t);
    if(rc)return rc;
    rc=h->ops.smmu_lock(h->ops.ctx,1);
    if(rc)return rc;
    rc=pdx_smmu_scan(h,0);
    if(!rc)rc=pdxRLiveTables(b);
    if(!rc){
        memset(b->frame,PDX_CAM_CANARY,PDXR_LIVE_SLOTS*d.alloc);
        h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,0,PDXR_LIVE_SLOTS*d.alloc);
    }
    for(unsigned n=0;!rc&&n<PDX_SMMU_OP_ATTACHED;n++){
        rc=pdx_smmu_do(h,n);
        if(!rc&&(n==PDX_SMMU_OP_ON||n==PDX_SMMU_OP_SMR2))rc=pdx_smmu_healthy(h);
    }
    if(rc&&h->st.attached)pdx_hw_note(h,pdx_smmu_detach_locked(h));
    const int unlock=h->ops.smmu_lock(h->ops.ctx,0);
    return rc?rc:unlock;
}
