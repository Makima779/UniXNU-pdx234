#pragma once
#include "PdxCamRExpo.h"
#include "PdxCamCphyCore.h"
#include "PdxCamLiveAbi.h"

typedef struct { unsigned width,height,stride,bytes,slot; } PdxGeometry;
static inline PdxGeometry pdxGeometry(unsigned lens){
    PdxGeometry g;
    g.width=lens==2?4000:lens==3?2112:2016;
    g.height=lens==2?3000:1512;
    g.stride=(g.width*5/4+15)&~15u;
    g.bytes=g.stride*g.height;
    g.slot=lens?((g.bytes+4095u)&~4095u)+8192u:PDX_CAM_SLOT_BYTES;
    return g;
}
#define PDX_QUAD_BYTES (3u*(((5008u*3000u+4095u)&~4095u)+8192u))
typedef struct PdxQuad {
    PdxGeometry g;
    unsigned hz;
    unsigned near;      /* c44: pixels per thousand of the newest frame at or above 800 */
    PdxRExpo current;
    void *driver;
    int (*apply)(void *,const PdxRExpo *);
} PdxQuad;
static inline PdxGeometry pdxActive(PdxCamHw *h){
    return h->quad?h->quad->g:pdxGeometry(0);
}
// Exposure budget in equivalent unity-gain rows. Keep cadence near 30 fps even in sunlight.
// Below one lamp period only short shutter is possible. Otherwise quantize before solving gain.
static inline int pdxQuadAE(PdxQuad *q,unsigned mean,unsigned clip){
    PdxRExpo e=q->current;
    const PdxRExpoMode *m=pdxRExpoMode(e.sensor);
    if(!m||(q->hz!=50&&q->hz!=60)||e.x>=m->m)return -PDX_CAM_EINVAL;
    // The validated mode has ns10 >= 14085 and mains is either 50 or 60 Hz.
    const unsigned period=(unsigned)(5000000000ull/q->hz/m->ns10);
    const unsigned limit=(period*3)&~1u;
    const unsigned target=PDX_AE_TARGET;
    unsigned ratio=target*256u/(mean?mean:1u);
    if(ratio<64)ratio=64;
    if(ratio>1024)ratio=1024;
    /* c44: "clipped, so halve it" doubled it again in the next round: a white screen flickered with a period of 14 frames. Go down by a
     * fifth instead, and not up while anything is within that fifth of the clip: what has just come down stays where it is. A frame
     * that is dark apart from a lamp is not made darker still. */
    if(clip>40&&ratio>205&&mean>target/3)ratio=205;
    else if(q->near>40&&ratio>256)ratio=256;
    if(ratio>=233&&ratio<=285&&e.fll>=333333334u/m->ns10&&
       (e.lines<period||e.lines%period==0||e.lines%period==period-1))return 0;
    uint64_t budget=(uint64_t)e.lines*m->m*ratio/((m->m-e.x)*256u);
    unsigned rows=budget>limit*m->most?limit*m->most:(unsigned)budget;
    if(rows<2)rows=2;
    e.lines=(rows>=limit?limit:rows>=period?(rows/period)*period:rows)&~1u;
    e.fll=(333333334u/m->ns10+1)&~1u;
    if(e.fll<e.lines+m->margin)e.fll=e.lines+m->margin;
    e.x=m->m-(m->m*e.lines+rows/2)/rows;
    if(e.lines==q->current.lines&&e.x==q->current.x&&e.fll==q->current.fll)return 0;
    int rc=q->apply(q->driver,&e);
    if(!rc)q->current=e;
    return rc?rc:1;
}

// Map exactly three payloads. Audit all PAs including six unmapped guard pages.
// Scratch hash lives in the first 64 KiB before the ring is filled with canaries.
static inline int pdxQuadTables(PdxCamHw *h,uint8_t *frame,unsigned bytes,unsigned alloc){
    PdxCamStream *s=&h->st;
    PdxGeometry g=h->quad->g;
    if(!h->live||s->attached||s->streams_on||s->oas>5||bytes!=g.bytes||alloc!=g.slot)return -PDX_CAM_EPERM;
    uint8_t *f=NULL,*t=NULL;
    uint32_t n=0,m=0;
    int rc=h->ops.mem(h->ops.ctx,PDX_CAM_MEM_FRAME,&f,&n);
    if(!rc)rc=h->ops.mem(h->ops.ctx,PDX_CAM_MEM_TABLES,&t,&m);
    if(rc)return rc;
    const unsigned step=alloc/4096,pages=step*3,first=(PDX_CAM_IOVA>>12)&511u;
    const unsigned leaves=(first+pages+511)/512,base=(PDX_CAM_IOVA>>21)&511u;
    if(!f||!t||f!=frame||n<3*alloc||m<(2+leaves)*4096||pages>=32768||leaves>32||base+leaves>512||
       (((uintptr_t)f|(uintptr_t)t)&4095u)||
       ((uintptr_t)f<(uintptr_t)t?(uintptr_t)t-(uintptr_t)f<n:(uintptr_t)f-(uintptr_t)t<m))return -PDX_CAM_EINVAL;
    static const unsigned bits[]={32,36,40,42,44,48};
    uint64_t pa[34],*root=(uint64_t*)(void*)t,*leaf=root+1024+first;
    uint16_t *seen=(uint16_t*)(void*)f;
    memset(t,0,(2+leaves)*4096);
    memset(f,0,65536);
    for(unsigned j=0;j<2+leaves+pages;j++){
        unsigned table=j<2+leaves,i=table?j:j-2-leaves;
        uint64_t a=0;
        rc=h->ops.mem_pa(h->ops.ctx,table?PDX_CAM_MEM_TABLES:PDX_CAM_MEM_FRAME,i,&a);
        if(rc)return rc;
        if(!a||(a&4095)||a>=(1ull<<bits[s->oas]))return -PDX_CAM_EINVAL;
        for(unsigned k=0;k<j&&k<2+leaves;k++)if(a==pa[k])return -PDX_CAM_EPERM;
        if(table){pa[j]=a;continue;}
        unsigned key=(a>>12)&32767u;
        while(seen[key]){
            if(seen[key]>i||leaf[seen[key]-1]==a)return -PDX_CAM_EPERM;
            key=(key+1)&32767u;
        }
        seen[key]=(uint16_t)(i+1);
        leaf[i]=a;
    }
    for(unsigned i=0;i<pages;i++)leaf[i]=i%step>=step-2?0:leaf[i]|(3ull<<53)|0x443u;
    for(unsigned i=0;i<leaves;i++)root[512+base+i]=pa[i+2]|3u;
    root[PDX_CAM_IOVA>>30]=pa[1]|3u;
    memset(f,PDX_CAM_CANARY,3*alloc);
    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,0,3*alloc);
    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_TABLES,0,(2+leaves)*4096);
    s->root=pa[0];
    return 0;
}
