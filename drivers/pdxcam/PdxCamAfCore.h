#ifndef PDX_CAM_AF_CORE_H
#define PDX_CAM_AF_CORE_H
#include <stdint.h>
#include <stddef.h>

/* No bus callbacks. Only simulated, settled frames advance the search. */
enum { AF_563=563, AF_650=650, AF_888=888, AF_EPERM=-1, AF_INVALID=-2,
       AF_UNCERTAIN=-3, AF_COARSE=1, AF_FINE, AF_VERIFY, AF_LOCK };
enum { AF_L1E=1, AF_L3E=2, AF_CCI2=4, AF_DW72=8, AF_PHYSICAL=16 };
typedef struct {
    unsigned lens, resources, epoch, version, expected, checksum, approved;
    int low, high, zlow, zhigh;
} AfPermit;
typedef struct { int zoom, far_code, near_code; } AfKnot;
typedef struct { int zoom, focus; } AfTarget;
typedef struct {
    AfPermit p;
    AfTarget target;
    int lo, hi, coarse, fine, best, point[11];
    uint32_t score[11], baseline;
    unsigned n, stage, changes;
} AfState;
static const int af_keys[9]={1022,1071,1127,1176,1230,1281,1335,1393,1450};

static inline int af_ok(const AfPermit *p) {
    if (!p || p->resources || !p->epoch || !p->version || p->version!=p->expected ||
        !p->checksum || p->checksum!=p->approved || p->low<0 || p->high<p->low)
        return 0;
    int limit=p->lens==AF_563 ? 4095 : 1023;
    if (p->high>limit || p->high-p->low<24) return 0;
    if (p->lens==AF_888) return p->version==0x16903040u && p->low>=175 && p->high<=805;
    if (p->lens==AF_650) return p->version==0x104 && p->zlow>=0 &&
        p->zhigh<=1023 && p->zlow<p->zhigh;
    return p->lens==AF_563;
}
static inline int af_interp(int a,int b,int x,int dx) {
    return a+(b-a)*x/dx;
}
/* Diagnostics only. This is the separate 16-byte center unit, never cal888.
 * It cannot authorize a servo command or synthesize missing gain data. */
typedef struct { uint16_t low[2], high[2]; } AfHallLimits;
static inline int af_hall888(const AfPermit *p,const uint8_t *unit,size_t len,
                             const AfHallLimits *limits,uint16_t result[2]) {
    if (!af_ok(p) || p->lens!=AF_888) return AF_EPERM;
    if (!unit || len!=16 || !limits || !result) return AF_INVALID;
    uint16_t tmp[2];
    for (int i=0;i<2;i++) {
        const uint8_t *b=unit+4*i;
        uint32_t value=((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];
        uint32_t code=value/100;
        if (!code || limits->low[i]>=limits->high[i] ||
            code<limits->low[i] || code>limits->high[i]) return AF_INVALID;
        tmp[i]=(uint16_t)code;
    }
    result[0]=tmp[0]; result[1]=tmp[1];
    return 0;
}
/* Mechanical envelopes are supplied by the owner. No default telephoto DACs. */
static inline int af_begin(AfState *s,const AfPermit *p,int key,const AfKnot *curve,size_t count) {
    if (!s) return AF_INVALID;
    if (!af_ok(p)) { s->stage=0; return AF_EPERM; }
    AfPermit copy=*p;
    *s=(AfState){.p=copy,.lo=copy.low,.hi=copy.high};
    p=&s->p;
    if (p->lens==AF_650) {
        if (!curve || count!=9 || key<af_keys[0] || key>af_keys[8]) return AF_INVALID;
        for (int i=0;i<9;i++) {
            AfKnot k=curve[i];
            if (k.zoom<p->zlow || k.zoom>p->zhigh || k.far_code<p->low ||
                k.near_code>p->high || k.far_code>k.near_code ||
                k.near_code-k.far_code<24) return AF_INVALID;
        }
        int i=0;
        while (key>af_keys[i+1]) i++;
        int x=key-af_keys[i], dx=af_keys[i+1]-af_keys[i];
        AfKnot a=curve[i], b=curve[i+1];
        s->target.zoom=af_interp(a.zoom,b.zoom,x,dx);
        s->lo=af_interp(a.far_code,b.far_code,x,dx);
        s->hi=af_interp(a.near_code,b.near_code,x,dx);
    } else if (key || count || curve) return AF_INVALID;
    s->stage=AF_COARSE;
    s->target.focus=s->lo;
    return 0;
}

typedef struct {
    const uint8_t *data;
    size_t bytes, stride;
    unsigned w,h,x,y,width,height,step,raw10;
} AfRoi;
/* Ratio is in hundredths. An owner must provide the UI-to-vendor-key mapping.
 * Preview only: predict a new pair from the last lock, then run af_begin again. */
static inline int af_follow(const AfState *s,const AfPermit *live,
                            const AfKnot *curve,const uint16_t *ratios,size_t n,
                            int ratio,int *key,AfTarget *prediction) {
    if (!s || !af_ok(live) || live->lens!=AF_650 || s->p.lens!=AF_650 ||
        live->epoch!=s->p.epoch || live->checksum!=s->p.checksum ||
        live->low!=s->p.low || live->high!=s->p.high ||
        live->zlow!=s->p.zlow || live->zhigh!=s->p.zhigh ||
        s->stage!=AF_LOCK || s->lo<live->low || s->hi>live->high ||
        s->hi<=s->lo || s->target.focus<s->lo || s->target.focus>s->hi)
        return AF_EPERM;
    if (!key || !prediction || !ratios || !curve || n!=9 || ratio<350 || ratio>520 ||
        ratios[0]!=350 || ratios[8]!=520) return AF_INVALID;
    for (int j=1;j<9;j++) if (ratios[j]<=ratios[j-1]) return AF_INVALID;
    int i=0;
    while (ratio>ratios[i+1]) i++;
    int k=af_interp(af_keys[i],af_keys[i+1],ratio-ratios[i],ratios[i+1]-ratios[i]);
    AfState next;
    int rc=af_begin(&next,live,k,curve,n);
    if (rc) return rc;
    *key=k;
    prediction->zoom=next.target.zoom;
    prediction->focus=af_interp(next.lo,next.hi,s->target.focus-s->lo,s->hi-s->lo);
    return 0;
}
static inline int af_pixel(const AfRoi *r,unsigned x,unsigned y) {
    const uint8_t *p=r->data+y*r->stride;
    if (!r->raw10) return p[x];
    p+=5*(x/4);
    return (p[x%4]<<2) | ((p[4]>>(2*(x%4)))&3);
}
/* Mean Sobel energy. Same Bayer phase for all taps of packed CSI-2 RAW10. */
static inline int af_tenengrad(const AfRoi *r,uint32_t *out) {
    if (!r || !out || !r->data || r->raw10>1 || r->w>16384 || r->h>16384 ||
        !r->step || r->step>64 || !r->h || !r->w ||
        r->x>r->w || r->width>r->w-r->x || r->y>r->h || r->height>r->h-r->y ||
        (r->raw10 && r->w%4) || r->stride<(r->raw10?r->w/4*5:r->w) ||
        r->stride>r->bytes/r->h) return AF_INVALID;
    unsigned d=1+r->raw10;
    uint64_t sum=0,n=0;
    for (unsigned y=r->y+d;y+d<r->y+r->height;y+=r->step)
        for (unsigned x=r->x+d;x+d<r->x+r->width;x+=r->step) {
            int a=af_pixel(r,x-d,y-d), b=af_pixel(r,x,y-d), c=af_pixel(r,x+d,y-d);
            int l=af_pixel(r,x-d,y), h=af_pixel(r,x+d,y);
            int e=af_pixel(r,x-d,y+d), f=af_pixel(r,x,y+d), g=af_pixel(r,x+d,y+d);
            int gx=c-a+2*(h-l)+g-e, gy=e+2*f+g-a-2*b-c;
            sum+=(uint32_t)(gx*gx+gy*gy);
            n++;
        }
    if (!n) return AF_INVALID;
    *out=(uint32_t)(sum/n);
    return 0;
}
static inline int af_clamp(int x,int lo,int hi) { return x<lo?lo:x>hi?hi:x; }
static inline int af_peak(const AfState *s) {
    int m=s->best,l=-1,r=-1;
    int x=s->point[m];
    for (int i=0;i<(int)s->n;i++) {
        if (s->point[i]<x && (l<0 || s->point[i]>s->point[l])) l=i;
        if (s->point[i]>x && (r<0 || s->point[i]<s->point[r])) r=i;
    }
    if (l<0 || r<0) return x;
    int64_t a=x-s->point[l], b=s->point[r]-x;
    int64_t u=s->score[m]-s->score[l],v=s->score[m]-s->score[r];
    int64_t den=2*(u*b+v*a);
    return den ? af_clamp(x+(int)((u*b*b-v*a*a)/den),x-(int)a,x+(int)b) : x;
}
/* Return 0 for next settled sample, 1 for lock, <0 to discard ALL targets. */
static inline int af_frame(AfState *s,const AfPermit *live,AfTarget ack,uint32_t score) {
    if (!s) return AF_INVALID;
    if (!af_ok(live) || live->lens!=s->p.lens || live->epoch!=s->p.epoch ||
        live->version!=s->p.version || live->checksum!=s->p.checksum ||
        live->low!=s->p.low || live->high!=s->p.high ||
        live->zlow!=s->p.zlow || live->zhigh!=s->p.zhigh ||
        !s->stage || ack.focus!=s->target.focus || ack.zoom!=s->target.zoom ||
        ack.focus<s->lo || ack.focus>s->hi || score>34000000u) {
        s->stage=0; return AF_EPERM;
    }
    if (s->stage==AF_LOCK) {
        uint64_t v=score, ref=s->baseline;
        if (v*100<ref*65 || v*100>ref*150) s->changes++;
        else if (v*100>=ref*80 && v*100<=ref*125) s->changes=0;
        if (s->changes<3) return 1;
        s->changes=s->n=0; s->best=0; s->stage=AF_COARSE;
        s->target.focus=s->lo;
        return 0;
    }
    if (s->stage==AF_VERIFY) {
        if (!score || (uint64_t)score*100 < (uint64_t)s->score[s->best]*92) {
            s->stage=0; return AF_UNCERTAIN;
        }
        s->baseline=score; s->stage=AF_LOCK;
        return 1;
    }
    if (s->n>=11) { s->stage=0; return AF_INVALID; }
    int i=(int)s->n++;
    s->point[i]=ack.focus; s->score[i]=score;
    if (score>s->score[s->best]) s->best=i;
    int span=s->hi-s->lo;
    if (s->n<5) s->target.focus=s->lo+span*(int)s->n/4;
    else if (s->n<9) {
        if (s->n==5) {
            s->stage=AF_FINE; s->coarse=s->point[s->best];
            s->fine=span/16;
        }
        static const int delta[]={-2,-1,1,2};
        int k=s->n-5;
        int off=s->coarse==s->lo?k+1:s->coarse==s->hi?-k-1:delta[k];
        s->target.focus=af_clamp(s->coarse+off*s->fine,s->lo,s->hi);
    } else if (s->n<11) {
        /* Refine inside the measured range even when the maximum is at a stop. */
        if (s->n==9) {
            s->coarse=s->point[s->best];
            s->fine=span/((s->coarse==s->lo || s->coarse==s->hi)?80:48);
            if (!s->fine) s->fine=1;
        }
        int k=s->n-8;
        int off=s->coarse==s->lo?k:s->coarse==s->hi?-k:k==1?-1:1;
        s->target.focus=af_clamp(s->coarse+off*s->fine,s->lo,s->hi);
    } else {
        uint32_t min=score, max=s->score[s->best];
        for (i=0;i<11;i++) if (s->score[i]<min) min=s->score[i];
        if (max<16 || max-min<max/12) { s->stage=0; return AF_UNCERTAIN; }
        s->stage=AF_VERIFY; s->target.focus=af_peak(s);
    }
    return 0;
}
#endif
