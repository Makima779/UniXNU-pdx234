#ifndef PDX_CAM_TELE650_H
#define PDX_CAM_TELE650_H
/* Offline protocol core, no bus binding, power control or motion interface.
 * Only an in-memory replay transcript is accepted. All times in microseconds.
 * C11/C++17, integer-only, caller-owned storage. */
#include <stdint.h>
#include <stddef.h>
enum { T650_DENIED=-1, T650_IO=-5, T650_ID=-19, T650_ARG=-22,
       T650_RANGE=-34, T650_TIME=-110, T650_CANCEL=-125 };
static inline unsigned t650_be(const uint8_t *p) {
    return ((unsigned)p[0]<<8)|p[1];
}
static inline int t650_signed(const uint8_t *p) {
    int u=(int)t650_be(p);
    return u>=32768?u-65536:u;
}
typedef struct { int16_t v[3][9]; unsigned checked; } T650Curve;
/* Runtime identity is independent of both checks below. */
typedef struct { unsigned bad_sum, blank, header_bad, check, factory_ok; } T650Audit;
static inline int t650_points(T650Curve *r,const uint8_t *p,size_t n,unsigned checked) {
    if(!r)return T650_ARG;
    r->checked=0;
    if(!p||n!=54||checked!=1)return T650_DENIED;
    for(unsigned j=0;j<3;j++){
        unsigned varied=0;
        for(unsigned i=0;i<9;i++){
            r->v[j][i]=(int16_t)t650_signed(p+18*j+2*i);
            varied|=(unsigned)(r->v[j][i]!=r->v[j][0]);
        }
        if(!varied)return T650_DENIED;
    }
    r->checked=1;
    return 0;
}
/* Bits 0..7 correspond to the eight rows. Preserve every failure, including
 * stricter C41 nonblank tests. A curve-only success cannot imply factory_ok. */
static inline int t650_audit(const uint8_t *p,size_t n,T650Audit *a,T650Curve *r) {
    static const uint16_t rows[8][3]={
        {0,0x1700,0x50},{0x206c,0x5b0,0x2050},{0x3580,16,0x36a0},
        {0x3590,16,0x36a2},{0x35a0,40,0x36a4},{0x35f0,40,0x36a8},
        {0x3640,48,0x36ac},{0x3670,48,0x36ae}};
    if(r)r->checked=0;
    if(!a)return T650_ARG;
    a->bad_sum=a->blank=a->check=a->factory_ok=0;
    a->header_bad=1;
    if(!p||n!=0x5000||!r)return T650_ARG;
    for(unsigned i=0;i<8;i++)if(p[i]!=(uint8_t)"LGI12BC0"[i])return T650_DENIED;
    a->header_bad=0;
    for(unsigned i=0;i<8;i++){
        unsigned s=0;
        for(unsigned j=0;j<rows[i][1];j++)
            if(i||j<0x50||j>=0x6c)s+=p[rows[i][0]+j];
        if(i&&(!s||s==255u*rows[i][1]))a->blank|=1u<<i;
        if((s&65535u)!=t650_be(p+rows[i][2]))a->bad_sum|=1u<<i;
    }
    unsigned failed=a->bad_sum|a->blank;
    a->factory_ok=!failed;
    if(!(failed&3u))a->check=!t650_points(r,p+0x16a0,54,1);
    return (a->check&&a->factory_ok)?0:T650_DENIED;
}
/* Weighted integer truncation. Equivalence to vendor float32 verified for
 * these 429 keys on this unit only. B/C outputs are math diagnostics only. */
static inline int t650_interp(const T650Curve *r,int k,int out[3]){
    static const int key[]={1022,1071,1127,1176,1230,1281,1335,1393,1450};
    if(!r||!out||r->checked!=1)return T650_DENIED;
    if(k<key[0]||k>key[8])return T650_RANGE;
    unsigned i=0;
    while(i<7&&k>=key[i+1])++i;
    for(unsigned j=0;j<3;j++)
        out[j]=(r->v[j][i]*(key[i+1]-k)+r->v[j][i+1]*(k-key[i]))/(key[i+1]-key[i]);
    return 0;
}
/* Reproduce binary32 division, nearest/even then FCVTZS #12, no FP state.
 * Diagnostic only. Reject overflow instead of retaining wrapped low bytes. */
static inline int t650_q12(int a,int b,int *out){
    if(!out||a< -32768||a>32767||b< -32768||b>32767||a==b)return T650_RANGE;
    int d=a-b;
    unsigned m=(unsigned)(d<0?-d:d);
    uint64_t num=1023u*4096u;
    unsigned sh=0;
    while(num<((uint64_t)m<<23)){num<<=1;++sh;}
    uint64_t q=num/m, rem=num%m;
    if(rem*2>m||(rem*2==m&&(q&1u)))++q;
    int v=(int)(q>>sh);
    if(d<0)v=-v;
    if(v< -32768||v>32767)return T650_RANGE;
    *out=v;
    return 0;
}
enum T650Stage { T650_RESET,T650_START,T650_KEY,T650_CHIP,T650_MOD,T650_CAL,T650_REV,
    T650_STATUS,T650_TRACK,
    /* c47: five words each. 7050..707a in nine overlapping reads, 7097..709b, 70ac..70b2 in two. */
    T650_CURVE,T650_CURVE_END=T650_CURVE+8,T650_GAIN,T650_SLOPE,T650_LIMIT,T650_TEMP,T650_ZFLAG,T650_FFLAG,
    T650_CC,T650_CD,T650_C8,T650_ZPOS,T650_FPOS,T650_STOP,T650_SLEEP,T650_COUNT };
#ifdef __cplusplus
static_assert(T650_COUNT<=31,"stage masks are 32 bits");
#endif
typedef struct {
    uint16_t reg,word;
    uint32_t wait_after;
    uint8_t write,n;
} T650Op;
/* Static plan, not a general register API. No servo-on, tracking enable,
 * gain programming or target writes. STOP/SLEEP are the non-servo tail
 * @10c6cc and @10c788. They are not a verified physical rollback. */
static const T650Op t650_ops[T650_COUNT]={
    {0xd002,1,4000,1,2},{0xd001,1,100000,1,2},{0xebf1,0x56fa,0,1,2},
    {0x7000,0,0,0,2},{0x700d,0,0,0,2},{0x700e,0,0,0,2},{0x7001,0,0,0,2},
    {0x7010,0,200,0,2},{0x70aa,0,200,0,2},
    {0x7050,0,200,0,10},{0x7055,0,200,0,10},{0x705a,0,200,0,10},{0x705f,0,200,0,10},
    {0x7064,0,200,0,10},{0x7069,0,200,0,10},{0x706e,0,200,0,10},{0x7073,0,200,0,10},
    {0x7076,0,200,0,10},{0x7097,0,200,0,10},{0x70ac,0,200,0,10},{0x70ae,0,200,0,10},
    {0x70ee,0,200,0,2},{0x71d4,0,200,0,2},
    {0x72d4,0,200,0,2},{0x70cc,0,200,0,2},{0x70cd,0,200,0,2},
    {0x70c8,0,200,0,2},{0x71d1,0,200,0,2},{0x72d1,0,200,0,2},
    {0xd001,0,200,1,2},{0xd000,0,200,1,2}};
typedef struct {
    unsigned offline_enable,epoch,exclusive,servo_never_started;
    uint32_t per_op_us,forward_us;
} T650Gate;
typedef struct {
    int rc;
    uint32_t elapsed_us;
    unsigned epoch,received;
    uint8_t data[10];
} T650Reply;
typedef struct {
    uint64_t at;
    uint16_t reg;
    uint8_t cci,master,sid,write,n,be[2],stage;
} T650Event;
typedef struct {
    T650Event trace[T650_COUNT];
    uint16_t raw[T650_COUNT];
    uint64_t elapsed;
    unsigned count,valid,cleanup_failed,dirty,identity_ok,complete,failed_stage;
    int primary,rollback;
} T650Result;
/* Pure finite transcript. Replies indexed by step, including rollback.
 * Timings and timeouts are replay inputs, not a claim about bus latency.
 * A lost epoch forbids further transactions. A failure may be post-commit.
 * Dirty means physical state unknown, even when cleanup was acknowledged. */
/* Event interface. Recompute from the immutable, stage-indexed transcript.
 * Supply epoch even for unanswered steps. With a missing completion, return
 * +1 and only the last trace entry is pending. Event.at is the earliest time.
 * Never submit a pending event twice. On timeout supply an error completion.
 * Keep the gate frozen, signal cancellation by rc, epoch loss by epoch.
 * The caller cannot select a SID, address, word, transfer length or next state. */
static inline int t650_next(const T650Gate *g,const T650Reply *reply,size_t count,
                            uint32_t answered,T650Result *r){
    if(!r)return T650_ARG;
    r->count=r->valid=r->cleanup_failed=r->dirty=r->identity_ok=r->complete=0;
    r->elapsed=0;r->failed_stage=T650_COUNT;r->primary=T650_DENIED;r->rollback=0;
    for(unsigned j=0;j<T650_COUNT;j++)r->raw[j]=0;
    if(!g||!reply||count!=T650_COUNT||g->offline_enable!=1||g->exclusive!=1||
       !g->epoch||g->servo_never_started!=1||!g->per_op_us||!g->forward_us)return T650_DENIED;
    r->primary=0;
    for(unsigned i=0;i<T650_COUNT;){
        const T650Op *op=&t650_ops[i];
        const T650Reply *x=&reply[i];
        if(x->epoch!=g->epoch){
            if(!r->primary){r->primary=T650_CANCEL;r->failed_stage=i;}
            if(r->count){r->rollback=T650_CANCEL;r->dirty=1;}
            break;
        }
        if(i<T650_STOP&&r->elapsed>=g->forward_us){
            r->primary=T650_TIME;r->failed_stage=i;i=T650_STOP;continue;
        }
        T650Event *e=&r->trace[r->count++];
        e->stage=(uint8_t)i;e->at=r->elapsed;e->cci=e->master=0;e->sid=0x1c;
        e->write=op->write;e->reg=op->reg;e->n=op->n;
        e->be[0]=(uint8_t)(op->word>>8);e->be[1]=(uint8_t)op->word;
        if(!(answered&(1u<<i))){r->dirty=1;return 1;}
        r->elapsed+=x->elapsed_us;
        int rc=x->rc>0?T650_IO:x->rc;
        if(x->elapsed_us>g->per_op_us)rc=T650_TIME;
        if(!rc&&!op->write&&x->received!=op->n)rc=T650_IO;
        if(!rc&&!op->write){
            r->raw[i]=(uint16_t)t650_be(x->data);
            r->valid|=1u<<i;
            if(i==T650_CHIP&&r->raw[i]!=0x9841)rc=T650_ID;
            if(i==T650_REV){
                r->identity_ok=r->raw[T650_MOD]==8&&r->raw[T650_CAL]==8&&r->raw[i]==0x104;
                if(!r->identity_ok)rc=T650_DENIED;
            }
        }
        r->elapsed+=op->wait_after;
        if(i<T650_STOP){
            if(!rc&&r->elapsed>=g->forward_us)rc=T650_TIME;
            if(rc){r->primary=rc;r->failed_stage=i;i=T650_STOP;continue;}
        }else if(rc){
            r->cleanup_failed|=1u<<(i-T650_STOP);
            if(!r->rollback)r->rollback=rc;
        }
        ++i;
    }
    r->dirty=(r->count!=0)&&(r->rollback!=0||r->primary!=0);
    r->complete=!r->primary&&!r->rollback;
    return r->primary?r->primary:r->rollback;
}
static inline int t650_replay(const T650Gate *g,const T650Reply *reply,size_t count,T650Result *r){
    return t650_next(g,reply,count,UINT32_MAX,r);
}
enum T650Mode { T650_FIXED_AF, T650_CONTINUOUS };
/* Both modes permanently fail closed. Re-review only after same-epoch
 * 9841/0008/0008/0104, full factory bytes, known status/track transitions,
 * 7085/708A five signed pairs and independent Q12 provenance (7097 is a
 * WRITE destination), 71D4/72D4, 70CC/CD/C8, 71D1/72D1 stable and linked
 * to physical limits. Need independent no-OIS start/stop, B/C semantics,
 * and measured AF envelope at k=1022. Zoom also needs calibrated tracking,
 * simultaneous axes feedback, bounded rate and collision-safe rollback.
 * No collection of register values alone enables motion. */
static inline int t650_plan(enum T650Mode mode,int k,int focus,const T650Result *wake,
                             const T650Curve *curve,const T650Audit *audit){
    (void)mode;(void)k;(void)focus;(void)wake;(void)curve;(void)audit;
    return T650_DENIED;
}
#endif
