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
enum { AF_HISTORY=20,AF_OBS=32 };
/* Workspace for an isolated skewed peak. Never placed on the frame stack. */
typedef struct {
    int x[AF_OBS],y[AF_OBS],at[AF_OBS],norm[AF_OBS],n,delta[6];
    int64_t a[6][7];
} AfFit;
typedef struct {
    AfPermit p;
    AfTarget target;
    int lo, hi, coarse, fine, best, point[AF_HISTORY];
    uint32_t score[AF_HISTORY], baseline;
    unsigned n, stage, changes;
    int local,origin,direction,reverse;
    int rival, anchor, ambiguous,seed;
    uint32_t incumbent, alternate;
    int prediction;
    int probeAt[3];
    uint32_t probeValue[3];
    uint32_t outer[AF_HISTORY],tile;
    uint32_t detail,inner[AF_HISTORY];
    int spatial,guard;
    AfFit fit;
    int resolving,back,noisy,centreOnly;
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
static inline int af_curve_at(const AfPermit *p,int key,const AfKnot *curve,size_t count,AfKnot *out){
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
    out->zoom=af_interp(a.zoom,b.zoom,x,dx);
    out->far_code=af_interp(a.far_code,b.far_code,x,dx);
    out->near_code=af_interp(a.near_code,b.near_code,x,dx);
    return 0;
}
/* Mechanical envelopes are supplied by the owner. No default telephoto DACs. */
static inline int af_begin(AfState *s,const AfPermit *p,int key,const AfKnot *curve,size_t count) {
    if (!s) return AF_INVALID;
    if (!af_ok(p)) { s->stage=0; return AF_EPERM; }
    AfPermit copy=*p;
#ifdef __cplusplus
    *s=AfState{};
#else
    *s=(AfState){0};
#endif
    s->p=copy; s->lo=copy.low; s->hi=copy.high;
    p=&s->p;
    if (p->lens==AF_650) {
        AfKnot out;
        if(af_curve_at(p,key,curve,count,&out))return AF_INVALID;
        s->target.zoom=out.zoom;s->lo=out.far_code;s->hi=out.near_code;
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
    AfKnot next;
    int rc=af_curve_at(live,k,curve,n,&next);
    if (rc) return rc;
    *key=k;
    prediction->zoom=next.zoom;
    prediction->focus=af_interp(next.far_code,next.near_code,s->target.focus-s->lo,s->hi-s->lo);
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
enum { AF_PROBE=1, AF_RISE, AF_GRID, AF_CLIMB, AF_EDGE, AF_PREDICT };
/* Opt in only with a settled, permitted position. af_begin alone retains
 * the cold-start / zoom-curve search for owners without position feedback. */
static inline void af_local(AfState *s,int at) {
    s->fit.n=s->resolving=s->back=s->guard=s->noisy=0;
    s->prediction=s->rival=s->ambiguous=s->seed=0;
    s->baseline=0; s->local=AF_PROBE; s->stage=AF_COARSE; s->target.focus=s->origin=at;
    s->changes=s->best=s->n=0;
    s->fine=af_clamp((s->hi-s->lo)/16,4,24);
}
/* Keep the scan monotone. Cell centres cover both hard stops within
 * half a pitch. Refine the leading two basins, never the adjacent shoulder. */
enum { AF_SURVEY=1, AF_COMPARE, AF_RETURN };
static inline int af_cells(const AfState *s) {
    /* At short travel, a 24-code move covers a full cell. */
    return s->hi-s->lo<=12*24 ? 12:10;
}
static inline int af_gridpoint(const AfState *s,int i) {
    int cells=af_cells(s);
    return s->lo+(s->hi-s->lo)*(2*(s->reverse?cells-1-i:i)+1)/(2*cells);
}
static inline int af_survey(AfState *s,int x) {
    s->stage=AF_COARSE; s->local=AF_GRID;
    s->n=s->best=s->baseline=s->changes=0;
    s->reverse=x-s->lo>s->hi-x;
    s->target.focus=af_gridpoint(s,0);
    return 0;
}
/* Fixed point approximation to log2, in Q10. */
static inline int af_log(uint32_t x) {
    if(!x)return 0;
    unsigned p=31-__builtin_clz(x);
    unsigned z=(unsigned)(((uint64_t)x<<10)/(1u<<p))-1024u;
    return (int)(p*1024+z+((z*(1024-z)*3)>>13));
}
/* Spatial AF is opt-in, for taps with three valid, concentric ROI readings.
 * Only settled positions are stored. Scan, bracket and verify share them. */
enum { AF_SCOUT=1, AF_BRACKET, AF_CONFIRM };
static inline int af_distance(int x,int y){ return x>y?x-y:y-x; }
static inline int af_abort_tap(AfState *s,int x){
    s->spatial=0;
    af_local(s,x);s->guard=1;
    return af_survey(s,x);
}
/* In a diffuse scene the windows co-vary. Average them for noise rejection.
 * Use one common metric for a complete fit, selected at the measured crest. */
static inline unsigned af_channel(const AfState *s,int i,int diffuse){
    if(diffuse==1)return (s->score[i]+2*s->outer[i])/3;
    if(diffuse==2)return s->inner[i];
    if(diffuse==3){
        /* A half-width tile has a quarter of its parent's area.
         * Discount the enclosing response only by that fraction.
         * Limit the correction on a background-only shoulder. */
        unsigned t=s->score[i],o=s->outer[i];
        return o>=4*t?(t+3)/4:(5*t-o+2)/4;
    }
    return s->score[i];
}
/* High precision log2 in Q16 by binary squaring. v > 0. */
static inline int af_log16(uint32_t v){
    int p=31-__builtin_clz(v),q=p<<16;
    uint64_t z=(uint64_t)v<<(30-p);
    for(int bit=15;bit>=0;--bit){
        z=(z*z)>>30;
        if(z>=(2ull<<30)){z>>=1;q|=1<<bit;}
    }
    return q;
}
static inline int af_vertex(int a,int b,int64_t l,int64_t r){
    int64_t den=2*(l*b+r*a),num=l*b*b-r*a*a;
    if(den<=0)return 0;
    int64_t delta=(num+(num<0?-den:den)/2)/den;
    return delta< -a?-a:delta>b?b:(int)delta;
}
/* Distant readings bound the pedestal. Never subtract a shoulder as floor. */
static inline int af_log_vertex(int a,int b,unsigned l,unsigned c,unsigned r,unsigned floor){
    unsigned smallest=l<r?l:r;
    if(c<smallest)smallest=c;
    if(floor*2ull>=smallest)floor=0;
    int h=af_log16(c-floor);
    return af_vertex(a,b,h-af_log16(l-floor),h-af_log16(r-floor));
}
static inline int af_want(AfState *s,int x){
    s->target.focus=af_clamp(x,s->lo,s->hi);return 0;
}
static inline int af_find(const AfState *s,int x){
    for(int i=0;i<(int)s->n;i++)if(s->point[i]==x)return i;
    return -1;
}
/* A local fluctuation must not qualify on a ratio between two windows.
 * Require movement contrast in both channels at the SAME pair of positions. */
static inline int af_evidence(const AfState *s,int k){
    /* Exclude peaks carried mainly by the outer ring. Allow the tile
     * and outer response to agree on a single textured plane. */
    if(4ull*s->score[k]<3ull*s->outer[k])return 0;
    for(int j=0;j<(int)s->n;j++){
        if(af_distance(s->point[k],s->point[j])*16<s->hi-s->lo)continue;
        if(s->score[k]>2ull*s->score[j] && s->outer[k]>2ull*s->outer[j])return 1;
    }
    return 0;
}
static inline int af_finish_tap(AfState *s,int x,unsigned combined,int crest,int proposed){
    if(x!=proposed){
        s->spatial=AF_CONFIRM;s->stage=AF_VERIFY;
        s->incumbent=s->score[crest];
        return af_want(s,proposed);
    }
    int i=af_find(s,x);
    if(i<0 || !af_evidence(s,i) || s->tile*100ull<92ull*s->score[crest])
        return af_abort_tap(s,x);
    s->baseline=combined;s->stage=AF_LOCK;s->spatial=0;s->changes=0;
    return 1;
}
/* The scan has covered the travel and the tile never carried a peak of its
 * own: a tap on a plain patch with texture around it. Every stop also has
 * the enclosing response, so refine that crest instead of scanning again.
 * Only when the flanks are broad enough for this pitch: next to a narrow
 * crest the unmeasured gaps could hide the subject. Returns -1 if not. */
static __attribute__((noinline)) int af_enclosing(AfState *s){
    int k=0,t=0,n=(int)s->n,span=s->hi-s->lo;
    unsigned low=s->outer[0],dark=s->score[0];
    for(int j=1;j<n;j++){
        if(s->outer[j]>s->outer[k])k=j;
        if(s->score[j]>s->score[t])t=j;
        if(s->outer[j]<low)low=s->outer[j];
        if(s->score[j]<dark)dark=s->score[j];
    }
    int x=s->point[k],l=-1,r=-1;
    unsigned top=s->outer[k];
    if(n<4 || top<16 || top-low<top/12)return -1;
    for(int j=0;j<n;j++){
        int at=s->point[j];
        if(at<x && (l<0 || s->point[l]<at))l=j;
        if(at>x && (r<0 || s->point[r]>at))r=j;
    }
    if((l>=0 && s->outer[l]*8ull<top) || (r>=0 && s->outer[r]*8ull<top))return -1;
    /* A shallow range proves breadth only above its own floor. */
    if(top<=3ull*low && ((l>=0 && 4ull*(s->outer[l]-low)<top-low) ||
                         (r>=0 && 4ull*(s->outer[r]-low)<top-low)))return -1;
    /* Either the tile is nearly blank next to its surround at every bright
     * stop, or the whole range is shallow. Otherwise the tile has a say: scan finer. */
    if(top>3ull*low)
        for(int j=0;j<n;j++)
            if(s->outer[j]*8ull>=top && (s->score[j]*5ull>2ull*s->outer[j] ||
               (s->score[j]*3ull>s->outer[j] && s->score[j]>=s->score[k])))return -1;
    /* A tile crest elsewhere is a subject at another depth. */
    if(t!=k && t!=l && t!=r && s->score[t]>2ull*dark)return -1;
    /* So is a second crest behind a real valley. */
    for(int j=0;j<n;j++){
        if(j==k || j==l || j==r || s->outer[j]*2ull<top)continue;
        unsigned valley=s->outer[j];
        for(int i=0;i<n;i++)
            if((s->point[i]-x)*(s->point[i]-s->point[j])<0 && s->outer[i]<valley)valley=s->outer[i];
        if(valley*10ull<s->outer[j]*9ull)return -1;
    }
    int guess=x;
    if(l>=0 && r>=0){
        int a=x-s->point[l],b=s->point[r]-x;
        guess+=af_clamp(af_log_vertex(a,b,s->outer[l],top,s->outer[r],0),-a/2,b/2);
    }
    /* A shallow crest needs the longer baseline to rise above noise. */
    int d=af_clamp(top<=3ull*low?span/12:span/40,1,24);
    s->spatial=0;s->guard=1;
    s->incumbent=top;s->alternate=0;s->anchor=x;s->seed=0;
    s->stage=AF_FINE;s->local=AF_PREDICT;s->rival=AF_SURVEY;
    s->n=s->best=s->changes=s->baseline=0;s->fine=d;s->prediction=0;
    return af_want(s,af_clamp(guess-d,s->lo,s->hi-2*d));
}
static __attribute__((noinline)) int af_tap(AfState *s,int x,uint32_t combined){
    if(!s->tile || !combined || s->tile>34000000u || !s->detail ||
       s->detail>68000000u || s->n>=AF_HISTORY)
        return af_abort_tap(s,x);
    int i=af_find(s,x);
    if(i<0)i=(int)s->n++;
    s->point[i]=x;s->score[i]=s->tile;s->outer[i]=combined;s->inner[i]=s->detail;
    int span=s->hi-s->lo;
    if(s->spatial==AF_CONFIRM){
        if(!af_evidence(s,i) || 100ull*s->tile<92ull*s->incumbent)
            return af_abort_tap(s,x);
        s->stage=AF_LOCK;s->spatial=0;s->baseline=combined;s->changes=0;
        return 1;
    }
    int k=0;
    for(int j=1;j<(int)s->n;j++)if(s->score[j]>s->score[k])k=j;
    int peak=s->point[k];
    unsigned top=s->score[k];
    /* Test the spatial prediction against a directly observed
     * foreground shoulder. The most concentrated sample is least
     * affected by the enclosing ring. A negative residual is not
     * consistent with additional nonnegative texture leaking in. */
    int diffuse=1,consistent=1,clean=k,distinct=0;
    for(int j=0;j<(int)s->n;j++){
        unsigned t=s->score[j],o=s->outer[j],v=s->inner[j];
        if(af_distance(s->point[j],peak)*4>span && o*4ull>top && t*2ull<o)distinct=1;
        if(t*4ull<top)continue;
        if(16ull*af_distance((int)t,(int)o)>top ||
           32ull*af_distance((int)v,(int)t)>top)diffuse=0;
        if(4ull*af_distance((int)v,(int)t)>top || 64ull*v>64ull*t+top)consistent=0;
        if((uint64_t)t*s->outer[clean]>(uint64_t)o*s->score[clean])clean=j;
    }
    if(32ull*af_distance((int)s->inner[clean],(int)s->score[clean])>top)
        consistent=0;
    if(!diffuse){
        diffuse=distinct?0:consistent?2:3;
        for(int j=0;j<(int)s->n;j++)
            if(s->score[j]*4ull>=top && af_channel(s,j,diffuse)>af_channel(s,k,diffuse))k=j;
        peak=s->point[k];
    }
    unsigned floor=af_channel(s,k,diffuse);
    for(int j=0;j<(int)s->n;j++){
        unsigned val=af_channel(s,j,diffuse);
        if(val<floor)floor=val;
    }
    /* A low derived score in a ring is not a dark reference. */
    if(diffuse==3){
        unsigned black=s->score[0];
        for(int j=1;j<(int)s->n;j++)if(s->score[j]<black)black=s->score[j];
        if(black>floor)floor=black;
    }
    int d=span/24;
    if(d>=24)d-=d%24;
    if(s->spatial==AF_BRACKET){
        d=s->fine;
        int m=s->anchor;
        int l=af_find(s,m-d),c=af_find(s,m),r=af_find(s,m+d);
        /* Take the nearest side first; do not resend an observed centre. */
        if(l<0 && (r>=0 || x<=m))return af_want(s,m-d);
        if(c<0)return af_want(s,m);
        if(r<0)return af_want(s,m+d);
        if(l<0)return af_want(s,m-d);
        uint32_t left=af_channel(s,l,diffuse),centre=af_channel(s,c,diffuse),right=af_channel(s,r,diffuse);
        if((left>centre && m-d>s->lo) || (right>centre && m+d<s->hi)){
            if(++s->changes>2)return af_abort_tap(s,x);
            s->anchor=af_clamp(m+(right>left?d:-d),s->lo+d,s->hi-d);
            return af_want(s,s->anchor+(right>left?d:-d));
        }
        if(left+right>=2ull*centre){
            if(m-d==s->lo && left>centre)return af_finish_tap(s,x,combined,k,m-d);
            if(m+d==s->hi && right>centre)return af_finish_tap(s,x,combined,k,m+d);
            return af_abort_tap(s,x);
        }
        int off=af_log_vertex(d,d,left,centre,right,floor);
        return af_finish_tap(s,x,combined,k,m+off);
    }
    /* One to two small moves per shoulder, reserving a distinct
     * inner sample for the final bracket if the slope is uncertain. */
    int half=span/16;
    /* Use complete motor frames for the leading shoulder. */
    if(half>24)half=((half+12)/24)*24;
    /* Bound the inward polish to one slew frame. The outgoing search
     * can cover two slew frames, also at the limit of travel. */
    int inward=af_clamp(half,1,24);
    if(s->n==1){
        s->reverse=x-s->lo>s->hi-x;
        if((s->tile*8ull>combined*9ull && s->detail>combined) ||
           (af_distance((int)s->tile,(int)combined)*64ull<combined &&
            af_distance((int)s->detail,(int)combined)*32ull<combined)){
            /* With texture in the initial window, probe towards the
             * longer side. Avoid a reversal forced by an end stop. */
            int dir=s->reverse?-1:1;
            return af_want(s,x+dir*(2*d));
        }
    }
    /* A second local reading comparable to the first can straddle
     * a summit. Complete the triplet on the higher side before
     * committing to a long move. This never waives the contrast test. */
    if(s->n==2 && !af_evidence(s,k) && af_distance(s->point[0],x)<=half &&
       s->score[k]>s->outer[k]*5ull/4 && s->inner[k]>s->outer[k] &&
       s->score[1-k]*2ull>=s->score[k]){
        int delta=s->point[k]-s->point[1-k];
        int to=peak+delta;
        if(to>=s->lo && to<=s->hi)return af_want(s,to);
    }
    /* A corroborated local fall leaves the unmeasured flank more
     * informative than the next distant grid cell. A steering cue
     * cannot authorize a lock. */
    if(s->n==2 && k==0 && !af_evidence(s,k) &&
       s->tile*4ull<s->score[0]*3ull && combined<s->outer[0] &&
       s->score[0]*8ull>9ull*s->outer[0] && s->inner[0]>s->outer[0]){
        int to=peak+(peak>x?half:-half);
        if(to>=s->lo && to<=s->hi)return af_want(s,to);
    }
    if(af_evidence(s,k)){
        int l=-1,r=-1;
        for(int j=0;j<(int)s->n;j++){
            int t=s->point[j];
            if(t<peak && (l<0 || s->point[l]<t))l=j;
            if(t>peak && (r<0 || s->point[r]>t))r=j;
        }
        int a=l<0?0:peak-s->point[l],b=r<0?0:s->point[r]-peak;
        /* Complete the moving bracket without returning to a fixed grid. */
        int step=af_distance(peak,x)>half?inward:half;
        unsigned c=af_channel(s,k,diffuse);
        unsigned left=l<0?0:af_channel(s,l,diffuse);
        unsigned right=r<0?0:af_channel(s,r,diffuse);
        /* On a reversal, sample the intervening shoulder on the way
         * back. Avoid crossing the summit twice. When the last sample
         * already provides one flank use a single motor frame opposite. */
        if(x<peak && a>half && left*8ull<c)return af_want(s,peak-inward);
        if(x>peak && b>half && right*8ull<c)return af_want(s,peak+inward);
        if((a && a<=half && left*2ull>c) || (b && b<=half && right*2ull>c))
            step=inward;
        /* When rising from the pedestal, advance through the toe
         * in a single leg. Do not extrapolate through the crest. */
        if(x==peak && half>24 && floor*4ull>c && (a>half || b>half))
            step=half+inward;
        /* Estimate which way to approach a missing flank. On a
         * rising pair one long step can cross a narrow maximum.
         * Choose the last leg to fit one motor frame when possible. */
        if(x==peak && (a==half || b==half) && (a?left:right)*3ull>c)
            step=inward;
        /* Avoid sampling immediately beside a hard stop. */
        int room=!a?peak-s->lo:!b?s->hi-peak:0;
        if(room>step && room-step<d && step>inward)step=inward;
        if(peak>s->lo && !a)return af_want(s,peak-step);
        if(peak<s->hi && !b)return af_want(s,peak+step);
        int guess=peak;
        if(a && b){
            if(a>half && left*8ull<c)return af_want(s,peak-inward);
            if(b>half && right*8ull<c)return af_want(s,peak+inward);
            int off=af_log_vertex(a,b,left,c,right,floor);
            guess+=af_clamp(off,-a/2,b/2);
            /* Reuse well-sampled shoulders. For unequal spacing require
             * a separate low reading for pedestal subtraction. */
            int pedestal=2ull*floor<left && 2ull*floor<right;
            int balanced=a==b && 4ull*left>c && 4ull*right>c;
            /* Nearly symmetric wings have little floor-dependent
             * shift. Reuse them if the vertex is insensitive to
             * the pedestal, including modestly uneven spacing. */
            if(!balanced && !pedestal && 2*a>=b && 2*b>=a &&
               left*4ull>c && right*4ull>c){
                unsigned dark=(left<right?left:right)/2;
                int alt=af_log_vertex(a,b,left,c,right,dark?dark-1:0);
                balanced=af_distance(alt,off)<=1;
            }
            if((balanced || pedestal) && a*32>=span && b*32>=span &&
               a*8<=span && b*8<=span && off>=-a/2 && off<=b/2 &&
               left*8ull>c && right*8ull>c && left<c && right<c)
                return af_finish_tap(s,x,combined,k,guess);
        }else{
            int gap=a?-a:b;
            /* Reuse the exact endpoint as one flank of the final fit. */
            if(af_distance(gap,0)>2*d)return af_want(s,peak+(a?-2:2)*d);
            if(2ull*(a?left:right)>c)guess+=gap/4;
        }

        /* One bad flank need not discard the other two readings.
         * Re-centre by replacing only the less informative side. */
        if(a && b && left<c && right<c){
            if(a==b && a>=2*d && (left*4ull<c || right*4ull<c)){
                int to=peak+(left<right?-d:d);
                if(af_find(s,to)<0)return af_want(s,to);
            }
            if(a!=b && a>=d && b>=d && (left*4ull<c || right*4ull<c)){
                int to=peak+(a>b?-d:d);
                if(af_find(s,to)<0)return af_want(s,to);
            }
            if((a*32<span || left*8ull<=c) && a!=d && peak-s->lo>=d &&
               af_find(s,peak-d)<0)return af_want(s,peak-d);
            if((b*32<span || right*8ull<=c) && b!=d && s->hi-peak>=d &&
               af_find(s,peak+d)<0)return af_want(s,peak+d);
            if(a!=b && (2ull*floor>=left || 2ull*floor>=right)){
                int gap=a<b?a:b, to=peak+(a<b?gap:-gap);
                if(gap*32>=span && gap<=half && af_find(s,to)<0)return af_want(s,to);
            }
        }
        /* Prefer a real, already measured shoulder over a second
         * complete triplet, including near hard stops. */
        if(a && b && (a>half || b>half)){
            if(a>half && left<c)return af_want(s,peak-inward);
            if(b>half && right<c)return af_want(s,peak+inward);
        }
        if(af_distance(guess,peak)<=d/2)guess=peak;
        /* Fit at a hard stop with a single extra midpoint if half
         * of the bracket has already been visited. */
        if(!a || !b){
            int gap=a?a:b;
            if(gap>=2*d && gap<=2*half && !(gap&1))d=gap/2;
        }
        s->fine=d;s->anchor=af_clamp(guess,s->lo+d,s->hi-d);
        s->spatial=AF_BRACKET;s->stage=AF_FINE;s->changes=0;
        int next=s->anchor+(x<=s->anchor?-d:d);
        if(af_find(s,next)<0)return af_want(s,next);
        if(af_find(s,s->anchor)<0)return af_want(s,s->anchor);
        return af_want(s,2*s->anchor-next);
    }
    /* Advance from the covered interval, aligned to a whole motor
     * frame when possible. Skip a stop already within half a pitch. */
    int pitch=span/5;
    if(pitch>=24)pitch-=pitch%24;
    /* Cover the nearest end first, filling open intervals in order.
     * No sample from a previous request or exposure epoch is reused. */
    /* A single additional slew frame may close a short tail.
     * Permit that leg only within a quarter of usable travel. */
    int limit=4*(pitch+24)<=span?pitch+24:pitch;
    int last=0;
    for(int pass=0;pass<=(int)s->n;pass++){
        int next=span+1;
        for(int j=0;j<(int)s->n;j++){
            int distance=s->reverse?s->hi-s->point[j]:s->point[j]-s->lo;
            if((pass==0 || distance>last) && distance<next)next=distance;
        }
        int to=-1;
        if(!pass && next>pitch/2){
            int reach=next-pitch/2;
            int move=((reach+23)/24)*24;
            if(move>limit)move=pitch;
            /* Avoid a short extra stop immediately before reversing.
             * Split the remaining interval into equal motor legs. */
            if(reach>pitch && reach<2*pitch && move<=pitch){
                int first=((reach+47)/48)*24;
                move=af_clamp(first,24,pitch);
            }
            to=af_clamp(next-move,0,next-1);
        }
        else if(next<=span && next-last>limit){
            int cells=(next-last+pitch-1)/pitch;
            int move=(next-last+cells-1)/cells;
            if(move>=24)move=((move+23)/24)*24;
            to=last+move;
        }
        else if(next>span && span-last>pitch/2){
            int reach=span-last-pitch/2;
            int move=af_clamp(((reach+23)/24)*24,1,reach<=limit?limit:pitch);
            to=af_clamp(last+move,last+1,span);
        }
        if(to>=0)return af_want(s,s->reverse?s->hi-to:s->lo+to);
        if(next>span)break;
        last=next;
    }
    if(!af_evidence(s,k) && !af_enclosing(s))return 0;
    /* Under-sampled flanks can hide an attenuated small-window summit.
     * Split only the adjacent unresolved interval before global fallback. */
    for(int sign=-1;sign<=1;sign+=2){
        int gap=sign<0?peak-s->lo:s->hi-peak;
        for(int j=0;j<(int)s->n;j++){
            int delta=(s->point[j]-peak)*sign;
            if(delta>0 && delta<gap)gap=delta;
        }
        if(gap>half && s->n<AF_HISTORY/2)
            return af_want(s,peak+sign*(gap+1)/2);
    }
    return af_abort_tap(s,x);
}

/* Resolve skew of a single observed crest. Two positive blur responses
 * share a measured floor. All parameters are Q20, the x unit is 1/16 of
 * the usable travel. The workspace belongs to the search, never the stack. */
enum { AF_Q=1048576,AF_J=65536 };
static inline int af_abs(int v){ return v<0?-v:v; }
static inline int af_unit(const AfState *s,int x){
    return (int)((int64_t)(x-s->lo)*(16*AF_Q)/(s->hi-s->lo));
}
static inline void af_record(AfState *s,int x,uint32_t y){
    AfFit *f=&s->fit;
    for(int i=0;i<f->n;i++) if(f->x[i]==x){ f->y[i]=(int)y;return; }
    if(f->n<AF_OBS){ f->x[f->n]=x; f->y[f->n++]=(int)y; }
}
static inline int af_bell(int u){
    if(af_abs(u)>=4*AF_Q)return 0;
    /* Third-order exp on [-1/16,0], raised to power 256 in Q30. */
    int64_t t=((int64_t)u*u+(1<<17))>>18;
    int64_t sq=(t*t+(1LL<<29))>>30;
    int64_t v=(1LL<<30)-t+sq/2-((sq*t)>>30)/6;
    for(int i=0;i<8;i++)v=(v*v+(1<<29))>>30;
    return (int)((v+512)>>10);
}
static __attribute__((noinline)) int64_t af_residual(AfFit *f,const int *p,int build){
    int64_t sum=0;
    if(build)for(int i=0;i<6;i++)for(int j=i;j<7;j++)f->a[i][j]=0;
    for(int i=0;i<f->n;i++){
        int g[7],v=f->norm[i];
        for(int k=0;k<6;k+=3){
            int u=(int)((int64_t)(f->at[i]-p[k+1])*AF_Q/p[k+2]);
            int b=af_bell(u);
            int z=(int)(((int64_t)b*p[k]+AF_Q/2)>>20);
            int dx=(int)(2LL*z*u/p[k+2]);
            v-=z; g[k]=b/16;g[k+1]=dx/16;g[k+2]=(int)((int64_t)dx*u/(16*AF_Q));
        }
        sum+=(int64_t)v*v;
        if(build){
            g[6]=v;
            for(int j=0;j<6;j++)for(int k=j;k<7;k++)f->a[j][k]+=(int64_t)g[j]*g[k];
        }
    }
    return sum;
}
/* Damped least squares. Reject ill-scaled pivots instead of extrapolating. */
static __attribute__((noinline)) int af_update(AfFit *f,int damp){
    int64_t (*a)[7]=f->a;
    for(int i=0;i<6;i++)a[i][i]+=damp;
    for(int i=0;i<6;i++){
        if(a[i][i]<=0)return 0;
        for(int k=i;k<7;k++){
            int64_t limit=1LL<<(k==6?41:38);
            if(a[i][k]>limit || a[i][k]< -limit)return 0;
        }
        for(int j=i+1;j<6;j++){
            /* The last pivots of a partly merged pair are small.
             * Keep extra bits here, splitting products to fit int64. */
            int64_t q=a[i][j]*(1LL<<23)/a[i][i];
            if(q>(32LL<<23) || q< -(32LL<<23))return 0;
            for(int k=j;k<7;k++){
                int64_t v=a[i][k];
                a[j][k]-=q*(v/4096)/2048+q*(v%4096)/(1LL<<23);
            }
        }
    }
    for(int i=5;i>=0;i--){
        int64_t t=a[i][6]*AF_J;
        for(int k=i+1;k<6;k++)t-=a[i][k]*f->delta[k];
        t/=a[i][i];
        if(t>2*AF_Q || t< -2*AF_Q)return 0;
        f->delta[i]=(int)t;
    }
    return 1;
}
static __attribute__((noinline)) int64_t af_solve(AfFit *f,int *p){
    int damp=1<<22;
    int64_t err=af_residual(f,p,1);
    for(int it=0;it<64;it++){
        if(!af_update(f,damp))break;
        int next[6];
        for(int k=0;k<6;k+=3){
            next[k]=af_clamp(p[k]+f->delta[k],0,2*AF_Q);
            next[k+1]=af_clamp(p[k+1]+f->delta[k+1],0,16*AF_Q);
            next[k+2]=af_clamp(p[k+2]+f->delta[k+2],AF_Q/2,4*AF_Q);
        }
        int64_t e=af_residual(f,next,0);
        if(e<err){
            for(int k=0;k<6;k++)p[k]=next[k];
            int done=err-e<=1;
            err=e;
            if(done)break;
            damp=af_clamp(damp/4,16,1<<28);
        }else{
            if(damp>=1<<28)break;
            damp*=4;
        }
        af_residual(f,p,1);
    }
    return err;
}

/* One observation can be consistent with many decompositions. Accept a
 * displacement only when several starting points agree on the dominant
 * component, with residuals small relative to the measured signal. */
static __attribute__((noinline)) int af_components(AfState *s){
    AfFit *f=&s->fit;
    int span=s->hi-s->lo,x=s->anchor,mid=af_unit(s,x),lo=(int)s->baseline;
    for(int i=0;i<f->n;i++)if(f->y[i]<lo)lo=f->y[i];
    int scale=(int)s->baseline-lo;
    if(scale<1)return x;
    for(int i=0;i<f->n;i++){
        f->at[i]=af_unit(s,f->x[i]);
        if(16LL*(f->y[i]-lo)>17LL*scale)return x;
        f->norm[i]=(int)(((int64_t)(f->y[i]-lo)*AF_Q+scale/2)/scale);
    }
    int candidate=mid,support=0;
    int64_t best=INT64_MAX,other=INT64_MAX;
    int unit=AF_Q/scale+1;
    /* Use the larger of the repeatability and quantization errors. */
    if(s->noisy>unit)unit=s->noisy;
    int64_t uncertainty=(int64_t)f->n*unit*unit/4;
    int tol=(16*AF_Q+span-1)/span;
    for(int sign=-1;sign<=1;sign+=2){
        /* Include a coalescent start with equal widths, in addition
         * to the displaced shoulder hypotheses. */
        for(int step=s->noisy?2:-1;step<=6;step+=s->noisy?2:1){
            int gap=step>0?step*AF_Q/2:AF_Q/4;
            int p[6]={AF_Q*2/3,mid-sign*gap/3,AF_Q*3/2,AF_Q/3,mid+sign*gap*2/3,AF_Q};
            if(step<=0)p[2]=p[5]=AF_Q*5/4;
            if(step<0){p[2]-=AF_Q/8;p[5]+=AF_Q/8;}
            p[1]=af_clamp(p[1],0,16*AF_Q);
            p[4]=af_clamp(p[4],0,16*AF_Q);
            int64_t e=af_solve(f,p);
            int k=p[0]>p[3]?0:3;
            if(p[3-k]<AF_Q/8 || p[k]*4<p[3-k]*5 ||
               af_abs(p[1]-p[4])>4*AF_Q || af_abs(p[k+1]-mid)>AF_Q/2)continue;
            if(s->noisy){
                /* Only correct an observable separation. An unresolved
                 * shoulder has little support for estimating two widths. */
                if(af_abs(p[1]-p[4])<(p[2]+p[5])/3 || p[3-k]*8>7*p[k])continue;
            }
            if(e<best){
                if(af_abs(candidate-p[k+1])>tol){
                    if(best<other)other=best;
                    support=0;
                }
                best=e;candidate=p[k+1];
            }
            if(af_abs(candidate-p[k+1])<=tol)support++;
            else if(e<other)other=e;
        }
    }
    if(s->noisy){
        /* Retain the summit under model disagreement. */
        int64_t variance=(int64_t)unit*unit;
        if(support<2 || best>variance*f->n || other<=best+variance ||
           af_abs(candidate-mid)>AF_Q/3)return x;
        return s->lo+(int)(((int64_t)candidate*span+8*AF_Q)/(16*AF_Q));
    }
    if(best>4096LL*f->n)return x;
    if((support<2 && best>uncertainty) || other<=best+uncertainty)
        return -1;
    return s->lo+(int)(((int64_t)candidate*span+8*AF_Q)/(16*AF_Q));
}
/* A separated rival has already been handled by the ordinary comparison.
 * Only an isolated high-contrast lobe is observable here. A pair of stable
 * distant readings is needed to estimate the common black level. */
static __attribute__((noinline)) int af_isolated(const AfState *s,int x,int top){
    const AfFit *f=&s->fit;
    if(s->guard || s->centreOnly || s->rival!=AF_SURVEY || f->n<9 || top<6000)return 0;
    int span=s->hi-s->lo,low=top,high=0,count=0;
    /* Do not infer a second plane if either wing is truncated. */
    if((x-s->lo)*8<span || (s->hi-x)*8<span)return 0;
    for(int j=0;j<f->n;j++){
        if(af_distance(f->x[j],x)*4<=span)continue;
        int y=f->y[j];
        if(y>high)high=y;
        if(y<low)low=y;
        count++;
    }
    if(count<2 || high>top/8 || high-low>top/32)return 0;
    /* Both shoulders must have measurable energy above black. */
    int left=0,right=0,steep=0;
    for(int j=0;j<f->n;j++){
        int dx=f->x[j]-x;
        /* The two-lobe model is not appropriate for a broad, slowly
         * varying response. Require at least one resolved steep wing. */
        if(af_abs(dx)*6<=span && 2LL*f->y[j]<top+low)steep=1;
        if(af_abs(dx)*4>span || f->y[j]<low+top/64)continue;
        left+=dx<0;right+=dx>0;
    }
    return left && right && steep;
}
static __attribute__((noinline)) int af_resolve(AfState *s,int x,unsigned score){
    if(s->back){
        if(score*100ull<92ull*s->baseline){
            if(s->back==1){s->back=2;return af_want(s,s->anchor);}
            s->stage=0;return AF_UNCERTAIN;
        }
        s->stage=AF_LOCK;s->baseline=score;return 1;
    }
    if(!s->resolving){
        s->anchor=x;s->baseline=score;s->resolving=1;
        /* Check repeatability before selecting the precision and
         * sample budget of the fit. */
        return 0;
    }
    if(s->resolving==1){
        unsigned delta=(unsigned)af_distance((int)score,(int)s->baseline);
        if(delta*1024ull>s->baseline){
            if(score*100ull<92ull*s->baseline){s->stage=0;return AF_UNCERTAIN;}
            /* Only enter the noisy fit after a repeatable crest. For
             * large changes do not extrapolate through subject motion. */
            if(delta*64ull>s->baseline){s->stage=AF_LOCK;s->baseline=score;return 1;}
            s->noisy=af_clamp((int)((uint64_t)delta*AF_Q/s->baseline),AF_Q/256,AF_Q/128);
            af_record(s,x,(score+s->baseline)/2);
        }
    }
    int span=s->hi-s->lo;
    /* Measure both shoulders and both tails, skipping nearby stops
     * already observed. Do not use an extrapolated point as a vote. */
    static const int offsets[]={-2,-4,-6,-8,2,4,6,8,7,3,-3,-7};
    int end=s->resolving>9?12:8;
    while(s->resolving<=end && s->fit.n<AF_OBS){
        int offset=offsets[s->resolving++-1];
        if(s->noisy && (offset%4))continue;
        int t=s->anchor+offset*span/64;
        if(t<s->lo || t>s->hi)continue;
        int covered=0;
        for(int j=0;j<s->fit.n;j++)
            if(af_distance(s->fit.x[j],t)*128<=span)covered=1;
        if(!covered)return af_want(s,t);
    }
    int target=af_components(s);
    if(target<0 && end==8 && s->fit.n<AF_OBS){
        /* Conflicting fits: sample interleaved validation positions
         * once. The extra leg is bounded even if no new point is usable. */
        s->resolving=10;
        return af_want(s,s->anchor+7*span/64);
    }
    if(target<0)target=s->anchor;
    if(target==x && score*100ull>=92ull*s->baseline){
        s->stage=AF_LOCK;s->baseline=score;return 1;
    }
    s->back=target==s->anchor?2:1;
    return af_want(s,target);
}

static inline int af_predict(const AfState *s,int k,int last) {
    if (!k || k==last) return -1;
    int l=af_log(s->score[k-1]), c=af_log(s->score[k]),r=af_log(s->score[k+1]);
    int den=2*(2*c-l-r);
    if (den<128 || l>c || r>c) return -1;
    int a=(s->point[k+1]-s->point[k-1])/2;
    int shift=(r-l)*a;
    return s->point[k]+(shift+(shift<0?-den:den)/2)/den;
}
static inline int af_refine(AfState *s,int x,int rival) {
    int d=(s->hi-s->lo)/(2*af_cells(s));
    s->seed=(int)(rival==AF_COMPARE?s->alternate:s->incumbent);
    s->stage=AF_FINE; s->local=AF_CLIMB; s->rival=rival;
    s->n=s->best=s->changes=s->baseline=0; s->fine=d;
    s->target.focus=af_clamp(x-d,s->lo,s->hi-2*d);
    if(s->target.focus+d!=x)s->seed=0;
    return 0;
}
static inline int af_sample_grid(AfState *s,int x,uint32_t score) {
    int cells=af_cells(s);
    if (s->n>=(unsigned)cells) { s->stage=0; return AF_INVALID; }
    int j=(int)s->n++;
    s->point[j]=x; s->score[j]=score;
    if (score>s->score[s->best]) s->best=j;
    int peaks=0;
    uint32_t valley=0,crest=0;
    for(int k=0;k<j;k++){
        uint32_t v=s->score[k];
        if(v<valley)valley=v;
        if (v<6000 || (k && v<=s->score[k-1]) || v<s->score[k+1]) continue;
        if(peaks && 2ull*valley<crest && 2ull*valley<v &&
            5ull*v>crest && 5ull*crest>v)peaks=2;
        if(!peaks || v>crest){crest=valley=v; if(!peaks)peaks=1;}
    }
    if (j+1<cells && peaks<2) { s->target.focus=af_gridpoint(s,j+1); return 0; }
    int other=-1;
    uint32_t low=score, top=s->score[s->best];
    s->alternate=0;
    for(int k=0;k<=j;k++) {
        uint32_t v=s->score[k];
        if(v<low)low=v;
        if(k>=s->best-1 && k<=s->best+1)continue;
        /* Suppress the broad, nearly level flank of the best cell.
         * Retain steep shoulders where a second peak may be undersampled. */
        uint32_t inner=s->score[k+(k<s->best?1:-1)];
        if(inner>v && inner*10ull>9ull*top)continue;
        if(v>s->alternate){
            s->alternate=v; s->coarse=s->point[k]; other=k;
        }
    }
    /* After a failed spatial search a shallow crest is only a candidate:
     * the caller holds still on it and demands repeatability to lock. */
    if (top<16 || top-low<top/12) { s->stage=0; return AF_UNCERTAIN; }
    /* When both need refinement, visit the basin nearest the sweep
     * endpoint first, so the final comparison needs only one long move. */
    if(other>s->best && (7ull*s->alternate>=4ull*top ||
        (2ull*s->alternate>=top && (other-s->best)*4>=3*cells))) {
        s->coarse=s->point[s->best]; s->best=other;
        s->alternate=top; top=s->score[other];
    }
    s->incumbent=top;
    int guess=af_predict(s,s->best,j);
    /* A near-equal neighbouring cell may hide another peak. Avoid
     * extrapolating its slope across a shoulder. */
    if (s->alternate*4ull>3ull*top)guess=-1;
    /* A dim, bracketed peak can go directly to a short averaged
     * triplet. Subtract the observed floor before fitting its log. */
    if(top<6000 && guess>=0 && top>low*2 && 2*s->alternate<top){
        int k=s->best;
        int l=af_log(s->score[k-1]-low),c=af_log(top-low),r=af_log(s->score[k+1]-low);
        int den=2*(2*c-l-r);
        if(den>0 && l && r){
            int dx=(s->point[k+1]-s->point[k-1])/2;
            int t=s->point[k]+(r-l)*dx/den;
            int half=af_clamp((s->hi-s->lo)/32,1,24);
            s->local=AF_EDGE;s->stage=AF_FINE;s->rival=AF_SURVEY;
            s->fine=half;s->n=s->best=0;s->target.focus=af_clamp(t-half,s->lo,s->hi-2*half);
            return 0;
        }
    }
    if (guess>=0 && top>=6000) {
        int d=af_clamp((s->hi-s->lo)/44,1,20);
        int k=s->best;
        uint32_t a=s->score[k-1], b=s->score[k+1];
        /* A clean, isolated peak permits a single confirmation. Test its
         * height against the fit. An inconsistent sample forces a bracket. */
        if ((k<2 || s->score[k-2]<top/8) && (k+2>j || s->score[k+2]<top/8) &&
            low<top/15 && a>low && b>low && a+b<top && s->alternate*2ull<top) {
            int l=af_log(a-low), c=af_log(top-low), r=af_log(b-low);
            int den=2*(2*c-l-r), dx=(s->point[k+1]-s->point[k-1])/2;
            if (den>3600 && den<10000) {
                int v=dx*(r-l);
                s->prediction=c+(r-l)*(r-l)/(4*den);
                s->seed=(int)low;
                s->anchor=s->point[k];
                s->target.focus=s->anchor+(v+(v<0?-den:den)/2)/den;
                s->rival=AF_SURVEY; s->stage=AF_VERIFY;
                return 0;
            }
        }
        /* Retain a settled centre already close to the prediction. */
        s->anchor=s->point[s->best];
        int dx=guess-s->point[s->best];
        s->seed=0;
        if (dx*2>=-d && dx*2<=d) {
            s->seed=(int)top; guess=s->point[s->best];
        }
        s->stage=AF_FINE;s->local=AF_PREDICT;s->rival=AF_SURVEY;
        s->n=s->best=s->changes=s->baseline=0; s->fine=d;
        s->target.focus=af_clamp(guess-d,s->lo,s->hi-2*d);
        return 0;
    }
    return af_refine(s,s->point[s->best],AF_SURVEY);
}
static inline int af_near(AfState *s,int x,uint32_t score) {
    /* A low value by itself cannot distinguish a dim in-focus target
     * from a noisy valley. Check temporal contrast before moving. */
    if (s->local==AF_PROBE && !s->n && (s->changes || (score>=1600 && score<11000))) {
        if (!s->changes) {
            s->baseline=score; s->changes=1; return 0;
        }
        uint32_t a=s->baseline;
        if (score*100ull<a*98ull || score*100ull>a*102ull)
            return af_survey(s,x);
        if (++s->changes<4)return 0;
        s->changes=s->baseline=0;
    }
    /* A stop forces a one-sided fit. Average the triplet there so a
     * single noisy endpoint cannot move the vertex outside its bracket. */
    int atStop=s->local==AF_EDGE && s->rival &&
        (x-(int)s->n*s->fine==s->lo || x+(2-(int)s->n)*s->fine==s->hi);
    if (s->stage==AF_FINE && (atStop || ((!s->rival || s->incumbent<6000) && score<6000) || s->baseline)) {
        if (s->changes<2) { ++s->changes; s->baseline+=score+1; return 0; }
        score=(score+s->baseline-1)/3; s->baseline=s->changes=0;
    }
    int i=(int)s->n++,d=s->fine;
    s->point[i]=x; s->score[i]=score;
    if (score>s->score[s->best]) s->best=i;
    if (s->stage==AF_FINE) {
        if (i==0 && s->local!=AF_EDGE && s->seed>=6000) {
            s->point[1]=x+d; s->score[1]=(uint32_t)s->seed; s->n=2;
            if (s->score[1]>s->score[0])s->best=1;
            s->target.focus=x+2*d;
        } else if (i<2) s->target.focus=x+d;
        else {
            if(s->guard && s->local==AF_PREDICT){
                /* A triplet that slid down is stored in visiting order. */
                if(s->point[0]>x){
                    uint32_t v=s->score[0];
                    s->point[2]=s->point[0];s->score[2]=v;
                    s->point[0]=x;s->score[0]=score;
                    x=s->point[2];score=v;s->best=2-s->best;
                }
                /* The crest lies beyond an edge. Keep the two samples next
                 * to it and take one more, instead of a new bracket. */
                int beyond=s->best?x+d:s->point[0]-d;
                if(s->best!=1 && beyond>=s->lo && beyond<=s->hi && ++s->prediction<6){
                    if(s->best){
                        s->point[0]=s->point[1];s->score[0]=s->score[1];
                        s->point[1]=x;s->score[1]=score;
                    }else{
                        int at=s->point[0];uint32_t v=s->score[0];
                        s->point[0]=s->point[1];s->score[0]=s->score[1];
                        s->point[1]=at;s->score[1]=v;
                    }
                    s->n=2;s->best=s->score[1]>s->score[0];
                    return af_want(s,beyond);
                }
                /* A level triplet in a scene with contrast sits on a shelf
                 * beside the crest. Look once with a wider one. */
                uint32_t edge=s->score[0]<score?s->score[0]:score;
                if(d<24 && s->score[1]>=edge && 32ull*(s->score[1]-edge)<s->score[1]){
                    d=af_clamp(3*d,24,(s->hi-s->lo)/4);
                    s->fine=d;s->n=s->best=0;
                    return af_want(s,af_clamp(s->point[1]-d,s->lo,s->hi-2*d));
                }
            }
            s->stage=AF_VERIFY;
            int64_t l=s->score[0],c=s->score[1],r=score;
            int64_t den=2*(2*c-l-r);
            int64_t num=(r-l)*d;
            int off=den>0?(int)((num+(num<0?-den:den)/2)/den):0;
            s->target.focus=den>0?s->point[1]+af_clamp(off,-d,d):s->point[s->best];
            if (s->best!=1 && s->point[0]>s->lo && x<s->hi && (int64_t)s->score[s->best]*10>11*c)
                s->ambiguous=1;
            /* Normalise curvature by the actual sampling interval. */
            int64_t span=s->hi-s->lo;
            if (!s->rival && c>=6000 && s->local!=AF_EDGE &&
                (s->point[0]==s->lo || x==s->hi) && den>0 && den*span*span>250*c*d*d)
                s->ambiguous=1;
            if (!s->rival && den>0 && den*span*span>330*c*d*d)
                s->ambiguous=1;
            if(s->local==AF_PREDICT && s->best!=1 && (num>den*d || num< -den*d)) {
                /* The other peak tilted this cell. Re-bracket from its measured maximum. */
                return af_refine(s,s->anchor,AF_SURVEY);
            }
            if(s->local==AF_PREDICT && den>0 && s->best==1 &&
               !(s->guard && c>2ll*s->incumbent) &&
               2*(num<0?-num:num)<=den*d) return 0;
            if ((s->rival==AF_COMPARE || s->rival==AF_SURVEY) && s->local!=AF_EDGE) {
                d=af_clamp((int)span/(c<6000?42:(s->alternate*3ull>s->incumbent?48:64)),1,24);
                s->local=AF_EDGE; s->fine=d; s->n=s->best=0; s->stage=AF_FINE;
                s->target.focus=af_clamp(s->target.focus-d,s->lo,s->hi-2*d);
            } else if (s->local!=AF_EDGE && (s->best!=1 || s->point[0]==s->lo || x==s->hi)) {
                if (s->score[s->best]>=4096) d=(d+1)/2;
                s->local=AF_EDGE; s->fine=d; s->n=s->best=0; s->stage=AF_FINE;
                s->target.focus=af_clamp(s->target.focus-d,s->lo,s->hi-2*d);
            }
        }
        return 0;
    }
    if(s->local==AF_PROBE){
        s->probeAt[i]=x; s->probeValue[i]=score;
    }
    if (s->local==AF_PROBE && !i && score<1600)
        return af_survey(s,x);
    if (s->local==AF_PROBE && i==1 && (score>=6000 || s->score[0]>=6000) &&
        (2ull*score<s->score[0] || 2ull*s->score[0]<score))
        return af_survey(s,x);
    if (!i) { s->target.focus=af_clamp(x-d,s->lo,s->hi); return 0; }
    if (i==1) { s->target.focus=af_clamp(s->origin+d,s->lo,s->hi); return 0; }
    int k=s->best,m=s->point[k];
    uint32_t top=s->score[k];
    if (s->local==AF_PROBE) {
        uint32_t bot=s->score[0];
        for (int j=1;j<3;++j) if (s->score[j]<bot) bot=s->score[j];
        /* Start the coverage pass before climbing a narrow maximum.
         * For equally spaced probes compare the geometric mean of the
         * sides with the centre. The absolute floor is evaluated independently. */
        uint64_t center=(uint64_t)s->score[0]*s->score[0];
        uint64_t sides=(uint64_t)s->score[1]*s->score[2];
        int compact=(s->hi-s->lo)>20*d;
        int narrow=sides*100<center*(compact?84:62);
        uint64_t centreLimit=(top>=6000?100ull:105ull)*s->score[0];
        int valley=centreLimit<100ull*s->score[1] && centreLimit<100ull*s->score[2];
        if (valley || s->ambiguous || top<2048 || (top-bot)*64u<top || (top>=6000 && narrow) ||
            (top>=4096 && (uint64_t)bot*10<3ull*top))
            return af_survey(s,x);
        s->direction=k==1?-1:k==2?1:0;
        s->local=AF_RISE;
    }
    /* A strong rise out of a dim valley can hide a second basin. */
    if (s->local==AF_CLIMB && top>=6000 && s->score[1]<6000 && top>3ull*s->score[1])
        return af_survey(s,x);
    if (s->direction && (s->local==AF_RISE || k==i)) {
        int stride=af_clamp((s->hi-s->lo)/8,2*d,72);
        int to=af_clamp(m+s->direction*stride,s->lo,s->hi);
        if (to!=m) {
            /* Keep the last ascending pair, including on a full traverse. */
            int j=s->local==AF_RISE?0:1;
            uint32_t prev=s->score[j]; int pos=s->point[j];
            s->score[0]=prev; s->point[0]=pos;
            s->score[1]=top; s->point[1]=m;
            s->n=2; s->best=1; s->target.focus=to;
            s->local=AF_CLIMB;
            return 0;
        }
    }
    if (s->local==AF_CLIMB && top>=6000) {
        for(int t=0;t<3;t++){
            int gap=s->point[t]-m;
            if (gap<0) gap=-gap;
            if (gap*8<=s->hi-s->lo && s->score[t]*100ull<top*46ull)
                return af_survey(s,x);
        }
    }
    /* A bounded vertex estimate followed by a symmetric triplet. */
    int peak=af_peak(s);
    if (m==s->lo || m==s->hi) {
        int gap=s->local==AF_CLIMB?(m==s->lo?s->point[1]-m:m-s->point[1]):0;
        if (gap>=2*d) peak+=m==s->lo?gap/4:-gap/4;
    }
    d=af_clamp((s->hi-s->lo)/(top<6000?28:36),1,24);
    s->stage=AF_FINE; s->best=s->n=0; s->fine=d;
    s->target.focus=af_clamp(peak-d,s->lo,s->hi-2*d);
    if (top>=6000 && peak-m>=-3 && peak-m<=3 && m-d>=s->lo && m+d<=s->hi)
        s->target.focus=m-d;
    /* Reuse the settled summit only at the exact centre of this triplet. */
    s->seed=s->target.focus+d==m?(int)top:0;
    return 0;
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
        if (s->changes<(s->local?(ref<4096?7u:5u):3u)) return 1;
        if (s->local) { af_local(s,ack.focus); return 0; }
        s->changes=s->n=0; s->best=0; s->stage=AF_COARSE;
        s->target.focus=s->lo;
        return 0;
    }
    if(s->spatial)return af_tap(s,ack.focus,score);
    if(s->local && !s->guard)af_record(s,ack.focus,score);
    if(s->resolving)return af_resolve(s,ack.focus,score);
    if (s->stage==AF_VERIFY) {
        if (s->local==AF_GRID && s->prediction) {
            int diff=af_log(score>(unsigned)s->seed?score-(unsigned)s->seed:0)-s->prediction;
            s->prediction=0;
            if (diff< -28 || diff>28) return af_refine(s,s->anchor,AF_SURVEY);
        }
        if (s->rival==AF_COMPARE && (uint64_t)score*100 <= (uint64_t)s->incumbent*101) {
            s->rival=AF_RETURN; s->target.focus=s->anchor;
            return 0;
        }
        uint32_t check=s->rival==AF_RETURN?s->incumbent:s->score[s->best];
        if (!score || (uint64_t)score*100 < (uint64_t)check*92) {
            if (s->local && !s->rival) return af_survey(s,ack.focus);
            s->stage=0; return AF_UNCERTAIN;
        }
        if (s->rival==AF_SURVEY && (uint64_t)s->alternate*2>=score) {
            s->anchor=ack.focus; s->incumbent=score;
            return af_refine(s,s->coarse,AF_COMPARE);
        }
        if (s->local && !s->rival && score<12000) {
            uint32_t floor=score;
            for(int t=0;t<3;t++)if(s->probeValue[t]<floor)floor=s->probeValue[t];
            if (floor*100ull>=score*(score>6000?86ull:94ull) || (s->local==AF_EDGE && floor*5ull>=score*4ull))
                s->ambiguous=1;
        }
        if(s->local && !s->rival && score>=6000){
            int span=s->hi-s->lo;
            for(int t=0;t<3;t++){
                int gap=s->probeAt[t]-ack.focus;
                int u=1000*(gap<0?-gap:gap)/span;
                /* Soft lower envelope of the measured single-chart response,
                 * evaluated only where the probes cover the peak's flank. */
                /* An unusually flat outer skirt next to a sharp peak
                 * is evidence of a second overlapping basin. */
                if (u>=99 && u<=210 && s->local==AF_CLIMB &&
                    s->probeValue[t]*(uint64_t)(1000+u*u/24) > (uint64_t)score*1000)
                    s->ambiguous=1;
                if (u<36 || u>240)continue;
                uint64_t z=(uint64_t)u*u;
                uint64_t weight=1000000+62*z+600*z*z/1000000;
                if (s->probeValue[t]*weight<(uint64_t)score*1000000)
                    s->ambiguous=1;
            }
        }
        if (s->local && !s->rival && (s->ambiguous || score<2400))
            return af_survey(s,ack.focus);
        if(s->local && af_isolated(s,ack.focus,(int)score))
            return af_resolve(s,ack.focus,score);
        s->baseline=score; s->stage=AF_LOCK;
        return 1;
    }
    if (s->local && s->local!=AF_GRID) {
        if (s->n>=3) { s->stage=0; return AF_INVALID; }
        return af_near(s,ack.focus,score);
    }
    if (s->local==AF_GRID) return af_sample_grid(s,ack.focus,score);
    if (s->n>=11) { s->stage=0; return AF_INVALID; }
    int i=(int)s->n++;
    s->point[i]=ack.focus; s->score[i]=score;
    if (score>s->score[s->best]) s->best=i;
    int span=s->hi-s->lo;
    if (s->n<5) s->target.focus=s->lo+span*(s->reverse?4-(int)s->n:(int)s->n)/4;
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
