#pragma once
/* c25: the rear main camera's preview (IMX888, 4000x3000) without end, for the camera app. The loop is pdx_stream_frames (c16/c17), which the
 * phone has run for hours with the front sensor, on the rear ring's layout and with the rear receiver's idea of an error (PdxCamRearWait.h).
 *
 * Exposure: registers, order and limits of PdxCamRExpo.h. The frame length is fixed at the longest exposure used, 30 ms, so the rate stays at
 * 33 fps. From 10 ms on the exposure is a whole number of half periods of a 50 Hz lamp: no bands and no pumping. The gain does the rest. */
#include "PdxCamRExpo.h"
#include "PdxCamLiveAbi.h"
#define PDXR_AE_TARGET   160u       /* wanted mean above black, of 959, as the front camera */
#define PDXR_AE_PERIOD   3890u      /* 10 ms in lines of 2570.6 ns */
#define PDXR_AE_60       3240u  /* 8.33 ms, even lines */
#define PDXR_AE_LONGEST  (3u*PDXR_AE_PERIOD)
#define PDXR_AE_SHORTEST 16u
#define PDXR_AE_FLL      (PDXR_AE_LONGEST+80u)
#define PDXR_AE_GAIN     (32u*256u)
#define PDXR_AE_SETTLE   4u
typedef struct {unsigned lines,gain,state,base,ev;} PdxRAe;     /* gain: 8.8; base: v36, metered lines*gain while ev quarter stops are taken off */
static inline PdxRAe pdxRAeStart(void){return (PdxRAe){PDXR_AE_LONGEST,4u*256u,PDX_AE_SEARCHING,0,0};}
static inline uint32_t pdxRAeCode(unsigned gain){return 16384u-16384u*256u/gain;}
/* mean above black, clipped pixels per thousand. Returns 1 when the exposure has to be written.
 * v36: bias, quarter stops. The meter keeps working on what the picture would be without it, one step per write. The split below gives up gain before
 * lines and keeps whole lamp periods; a metered exposure of a period or more never goes below one, whatever was asked for. */
static inline int pdxRAeStep(PdxRAe *a,uint32_t mean,uint32_t clipped,unsigned period,unsigned bias){
    const unsigned longest=period*3u;
    const PdxRAe old=*a;
    const unsigned now=a->lines*a->gain;
    if(!a->ev)a->base=now;
    else mean=(uint32_t)((uint64_t)mean*a->base/now);
    uint32_t ratio=PDXR_AE_TARGET*256u/(mean?mean:1u);
    if(ratio>1024u)ratio=1024u;
    if(ratio<64u)ratio=64u;
    if(clipped>=500u&&mean>=480u)ratio=32u; /* saturated, accelerate recovery */
    else if(clipped>50u&&ratio>205u)ratio=205u;
    else if(clipped>20u&&ratio>256u)ratio=256u;
    a->state=PDX_AE_OK;
    if(ratio>=230u&&ratio<=282u){
        if(a->ev==bias)return 0;
        ratio=256u;
    }
    const uint64_t most=(uint64_t)longest*PDXR_AE_GAIN,least=(uint64_t)PDXR_AE_SHORTEST*256u;
    uint64_t want=(uint64_t)a->base*ratio/256u;
    if(want>most)want=most;
    if(want<least)want=least;
    a->base=(unsigned)want;
    if(a->ev!=bias)a->ev+=a->ev<bias?1u:-1u;
    if(a->ev){
        const uint64_t floor=want>=period*256u?period*256u:least;
        want=want*((0x98b5d700u>>(a->ev&3u)*8u&255u)+((a->ev&3u)?0u:256u))>>(8u+(a->ev>>2));
        if(want<floor)want=floor;
    }
    unsigned lines=want/256u>longest?longest:(unsigned)(want/256u);
    lines=lines>=period?lines/period*period:lines&~1u;
    unsigned gain=(unsigned)(want/lines);
    if(gain<256u)gain=256u;
    if(gain>PDXR_AE_GAIN)gain=PDXR_AE_GAIN;
    a->lines=lines;a->gain=gain;
    if(lines==old.lines&&gain==old.gain){a->state=PDX_AE_AT_LIMIT;return 0;}
    a->state=PDX_AE_SEARCHING;
    return 1;
}
/* What the frame says of it, PdxCamLiveAbi.h. */
static inline uint32_t pdxRAeWord(const PdxRAe *a,unsigned settle){
    const unsigned now=a->lines*a->gain;
    return ((a->ev?(uint32_t)(((uint64_t)a->base*256u+now/2u)/now):256u)|(settle?0u:PDX_LIVE_EV_SETTLED))<<16;
}
static inline int pdxRLiveExpo(PdxR *b,const PdxRAe *a){
    if(b->p->sensor!=888||a->gain<256u||a->gain>PDXR_AE_GAIN||a->lines<PDXR_AE_SHORTEST||a->lines>PDXR_AE_LONGEST)return -PDX_CAM_EPERM;
    const PdxRExpo e={888,a->lines,PDXR_AE_FLL,pdxRAeCode(a->gain)};
    PdxRearReg r[PDXR_X_REGS];
    const int n=pdxRExpoRegs(&e,r);
    if(n<3)return n<0?n:-PDX_CAM_EINVAL;
    int rc=0;
    for(int i=0;!rc&&i<n;){
        uint32_t w[8];
        unsigned k=0;
        for(;k<8&&i<n;k++,i++)w[k]=PDX_CCI_CMD_WRITE|(3u<<4)|((uint32_t)(r[i].addr>>8)<<8)|((uint32_t)(r[i].addr&255u)<<16)|((uint32_t)r[i].value<<24);
        rc=pdxRPacket(b,b->p->m->i2c_addr_7bit,w,k);
        if(!rc)b->acked+=k;
    }
    if(rc){                         /* never leave the sensor holding its registers back */
        const uint32_t off=PDX_CCI_CMD_WRITE|(3u<<4)|(0x01u<<8)|(0x04u<<16);
        (void)pdxRPacket(b,b->p->m->i2c_addr_7bit,&off,1);
    }
    return rc;
}
static inline void pdxRLiveEnds(PdxR *b,const PdxRLayout *d,unsigned slot){
    PdxCamHw *h=b->h;
    const uint32_t base=slot*d->alloc;
    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,base,32u);
    for(uint32_t y=0;y<d->height;y++)               /* the end of this line and the start of the next */
        h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,base+y*d->stride+d->pixels-32u,d->stride-d->pixels+64u);
}
static inline void pdxRLiveMark(PdxR *b,const PdxRLayout *d,unsigned slot){
    uint8_t *row=b->frame+slot*d->alloc;
    for(uint32_t y=0;y<d->height;y++,row+=d->stride){
        memset(row,PDX_CAM_CANARY,32u);
        memset(row+d->pixels-32u,PDX_CAM_CANARY,32u);
    }
    pdxRLiveEnds(b,d,slot);
}
static inline uint32_t pdxRLiveRows(PdxR *b,const PdxRLayout *d,unsigned slot){
    const uint8_t *row=b->frame+slot*d->alloc;
    uint32_t rows=0;
    pdxRLiveEnds(b,d,slot);
    for(uint32_t y=0;y<d->height;y++,row+=d->stride)rows+=!pdx_all_canary(row,32u)&&!pdx_all_canary(row+d->pixels-32u,32u);
    return rows;
}
/* Every 24th pair of lines, four pixels out of 64: all four colours equally often. */
static inline void pdxRLiveLight(PdxR *b,const PdxRLayout *d,unsigned slot,uint32_t *mean,uint32_t *clipped){
    PdxCamHw *h=b->h;
    uint32_t sum=0,high=0,n=0;
    for(uint32_t y=0;y<d->height;y+=(y&1u)?47u:1u){
        const uint32_t at=slot*d->alloc+y*d->stride;
        h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,at,d->pixels);
        for(uint32_t x=0;x<d->width;x+=(x&3u)==3u?61u:1u,n++){
            const uint32_t v=pdx_raw10(b->frame+at,x);
            sum+=v;
            high+=v>=1000u;
        }
    }
    *mean=sum/n>PDX_AE_BLACK?sum/n-PDX_AE_BLACK:0u;
    *clipped=high*1000u/n;
}
static inline int pdxRLiveCommit(PdxR *b,const PdxRLayout *d,unsigned slot){
    PdxCamHw *h=b->h;
    const uint32_t at=pdxRLiveIova(d,slot);
    int rc=pdx_hw_wr(h,PDX_CSID(0x1404),at>>8);
    if(!rc)rc=pdx_hw_wr(h,PDX_CSID(0x1470),at&255u);
    if(!rc&&pdx_hw_rd(h,PDX_CSID(0x1404))!=at>>8)rc=-PDX_CAM_EIO;
    return rc?rc:pdx_hw_wr(h,PDX_CSID(0x18),0x00100010u);
}
/* Which slot is safe to hand out, and when: see pdx_stream_frames, whose reasoning and names this keeps. */
static inline int pdxRLiveFrames(PdxR *b,PdxRAe *ae){
    PdxCamHw *h=b->h;
    PdxCamStream *s=&h->st;
    const PdxCamLiveOps *live=b->live;
    const PdxRLayout d=pdxRLayout(b->p,0);
    const uint32_t none=PDXR_LIVE_SLOTS;
    uint32_t active=none,next=0,last=none,too_late=0,ended=0,settle=PDXR_AE_SETTLE,events=0,fsr=0,rx=0,notes=0;
    if(!live||!s->wm_on||!s->rdi_on||!s->attached||!s->streams_on||b->slot)return -PDX_CAM_EPERM;
    const uint64_t start=h->ops.now_us(h->ops.ctx);
    uint64_t first=0,previous=0,heard=start,usable=start;
    int rc=0;
    PdxCamDiag *dg=&h->diag;
    uint64_t looked=0,from=0;
    pdx_diag_start(dg);
    while(!rc&&!live->stop(live->ctx)){
        const uint64_t begin=h->ops.now_us(h->ops.ctx);
        const uint32_t lanes=pdx_hw_rd(h,PDX_CSID(0x9c)),path=pdx_hw_rd(h,PDX_CSID(0xec)),done=pdx_hw_rd(h,PDX_CSID(0x8c));
        const uint64_t now=h->ops.now_us(h->ops.ctx);
        rx|=lanes;s->rdi_status|=path;s->buf_done|=done;
        fsr=pdx_smmu_rd(h,pdx_smmu_cb(h,s->bank)+0x58u)&PDX_SMMU_FSR_FAULTS;
        if(fsr||rearFrameStatus(lanes,path)==-PDX_CAM_EIO){rc=-PDX_CAM_EIO;break;}
        if((path&PDX_RDI_RUP_DONE)||(done&2u)){
            rc=pdx_hw_wr(h,PDX_CSID(0xa4),lanes);           /* exactly what was seen */
            if(!rc)rc=pdx_hw_wr(h,PDX_CSID(0xf4),path);
            if(!rc)rc=pdx_hw_wr(h,PDX_CSID(0x94),done);
            if(!rc)rc=pdx_hw_wr(h,PDX_CSID(0x14),1u);
            if(events++<8u)PDX_HW_LOG(h,"ev t=%u path=%x done=%x addr=%x write=%u next=%u\n",(uint32_t)(now-start),path,done,pdx_hw_rd(h,PDX_CSID(0x1474)),active,next);
        }
        const int sawEnd=(done&2u)!=0u,freed=(path&PDX_RDI_RUP_DONE)&&next!=none;
        uint32_t left=none;
        if((path&PDX_RDI_RUP_DONE)&&next!=none){left=active;active=next;next=none;}
        if(!rc&&(done&2u)){
            const uint32_t at=pdx_hw_rd(h,PDX_CSID(0x1474));
            uint32_t slot=0;
            while(slot<none&&pdxRLiveIova(&d,slot)>>8!=at)slot++;
            if(slot==none||(slot!=active&&slot!=left&&slot!=next)){s->addr_miss++;rc=-PDX_CAM_EIO;break;}
            if(left!=none&&slot!=left&&!ended)s->skipped++;
            if(!first)first=now;
            else if(now-previous>s->gap_us)s->gap_us=(uint32_t)(now-previous);
            pdx_diag_end(dg,previous?(uint32_t)(now-previous):0u,(uint32_t)(now-first));
            if(freed)PDX_DIAG_SET(dg->both,dg->both+1u);
            previous=heard=now;
            const int keep=slot!=none&&slot!=last&&(slot==left||(slot==active&&next!=none&&!too_late));
            too_late=0;
            ended=slot==active;
            if(!keep){
                s->late++;
                if (slot == last) PDX_DIAG_SET(dg->late_same, dg->late_same + 1u);
                else if (next == none) PDX_DIAG_SET(dg->late_open, dg->late_open + 1u);
                else PDX_DIAG_SET(dg->late_race, dg->late_race + 1u);
            }
            else{
                uint32_t mean=0,clipped=0;
                const uint32_t guard=slot*d.alloc+d.bytes;
                h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,guard,d.alloc-d.bytes);
                if(!pdx_all_canary(b->frame+guard,d.alloc-d.bytes)){rc=-PDX_CAM_EIO;break;}
                s->rows_ok=pdxRLiveRows(b,&d,slot);
                if(s->rows_ok!=d.height){PDX_HW_LOG(h,"\nframe %u slot %u rows=%u\n",s->frames,slot,s->rows_ok);rc=-PDX_CAM_EIO;break;}
                s->show=last=slot;
                usable=now;
                pdxRLiveLight(b,&d,slot,&mean,&clipped);
                s->ae_mean=mean;
                if(s->frames<12u)PDX_HW_LOG(h,"%u:%u ",s->frames,mean);
                s->frames++;
                const uint32_t wish=live->ev?__atomic_load_n(live->ev,__ATOMIC_RELAXED):0u;
                live->ready(live->ctx,slot,now,wish||ae->ev?mean|pdxRAeWord(ae,settle):mean);
                if(settle)settle--;
                else if(pdxRAeStep(ae,mean,clipped,h->main60?PDXR_AE_60:PDXR_AE_PERIOD,wish?wish-1u:0u)){
                    const uint64_t t_=h->ops.now_us(h->ops.ctx);
                    rc=pdxRLiveExpo(b,ae);
                    PDX_DIAG_MAX(dg->ae_max,h->ops.now_us(h->ops.ctx)-t_);
                    PDX_DIAG_SET(dg->lines,ae->lines);PDX_DIAG_SET(dg->gain,ae->gain);
                    s->ae_writes++;
                    settle=PDXR_AE_SETTLE;
                    if(notes++<24u)PDX_HW_LOG(h,"[lines=%u gain=%u clip=%u rc=%d] ",ae->lines,ae->gain,clipped,rc);
                }
            }
        }else if(left!=none)ended=0;
        if(!rc&&next==none){
            const uint32_t slot=live->pick(live->ctx,active);
            if(slot>=none||slot==active){rc=-PDX_CAM_EBUSY;break;}
            if(slot==last)last=none;
            pdxRLiveMark(b,&d,slot);
            rc=pdxRLiveCommit(b,&d,slot);
            next=slot;
            too_late=pdx_hw_rd(h,PDX_CSID(0x8c))&2u;
            const uint64_t committed=h->ops.now_us(h->ops.ctx);
            if(freed)PDX_DIAG_MAX(dg->mark_max,committed-now);
            if(too_late&&freed&&pdx_commit_in_time(1,from,committed)){too_late=0;PDX_DIAG_SET(dg->saved,dg->saved+1u);}
        }
        if(now-heard>500000u||now-usable>PDX_LIVE_USABLE_US)pdx_st_keep(&rc,-PDX_CAM_ETIMEDOUT);
        {
            const uint64_t end_ = h->ops.now_us(h->ops.ctx);
            if (sawEnd) { PDX_DIAG_MAX(dg->work_max, end_ - now); PDX_DIAG_SET(dg->work_sum, dg->work_sum + (uint32_t)(end_ - now)); }
            if (looked) PDX_DIAG_MAX(dg->look_max, now - looked);
            looked = now;
            from = begin;
            PDX_DIAG_SET(dg->looks, dg->looks + 1u);
            PDX_DIAG_SET(dg->frames, s->frames); PDX_DIAG_SET(dg->late, s->late); PDX_DIAG_SET(dg->skipped, s->skipped);
            PDX_DIAG_SET(dg->addr_miss, s->addr_miss); PDX_DIAG_SET(dg->gap_us, s->gap_us); PDX_DIAG_SET(dg->ae_writes, s->ae_writes);
        }
        if(!rc)pdx_hw_delay(h,1000u);
    }
    s->rx_status=rx;
    s->ae_state=ae->state;
    const uint32_t seen=s->frames+s->late+s->skipped,ecc=pdx_hw_rd(h,PDX_CSID(0x244)),crc=pdx_hw_rd(h,PDX_CSID(0x248));
    if(seen>1u)s->period_us=(uint32_t)((previous-first)/(seen-1u));
    PDX_HW_LOG(h,"\nrear stream rc=%d frames=%u late=%u skipped=%u addr_miss=%u period=%u us gap=%u us rx=%x rdi=%x fsr=%x ecc=%u crc=%u\n",rc,s->frames,s->late,
               s->skipped,s->addr_miss,s->period_us,s->gap_us,rx,s->rdi_status,fsr,ecc,crc);
    PDX_HW_LOG(h,"exposure state=%u writes=%u lines=%u gain=%u/256 mean=%u target=%u\n",ae->state,s->ae_writes,ae->lines,ae->gain,s->ae_mean,PDXR_AE_TARGET);
    if(ecc||crc)pdx_st_keep(&rc,-PDX_CAM_EIO);
    if(rc)rearDiag(h);
    return rc;
}
