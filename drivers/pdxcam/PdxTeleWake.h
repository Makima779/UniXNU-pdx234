#pragma once
// Runs PdxTeleServo.h on the camera's bus thread, a few transfers per frame, and keeps every value for the report.
#include "PdxTeleServo.h"
struct TeleBus {
    int (*tx)(unsigned reg,unsigned word);
    int (*rx)(unsigned reg,uint8_t *dst,unsigned n);
    uint64_t (*now)();
    void (*delay)(unsigned us);
};
struct TeleEvent{uint32_t at;uint16_t v;int8_t rc;uint8_t line;};             // line: table line, TS_TAIL + tail word, or TS_ROUND + 8*z.w + z.i
enum TeleState {TELE_IDLE,TELE_ASKED,TELE_DONE};
enum{TELE_LOG=1400,TELE_LONGEST=21};                                                         // log2 of us, 2.1 s; from the zoom line on 16 times that: there its own checks end it far sooner
// The answer holds 32 KiB: of a zoom run one round in 262 ms is kept, and the first of each phase.
struct TeleWake {
    TeleServo s;
    unsigned state,run,epoch,frames,n;
    int top;                                                                 // highest level allowed: one above the last that ended clean since boot;
                                                                             // -1: a run with current in the motors ended badly, nothing may start until the next boot
    uint16_t period;                                                         // 70B4 for the walk, measured by DRY; 0: not yet
    uint32_t mark;bool keep;                                                 // zoom: quarter second and phase last written down; whether this round is
    uint64_t begin,end,due;
    TeleEvent log[TELE_LOG];                                                 // last, so that every other field is near the base
    bool may(unsigned level)const{return !busy()&&level<TS_LEVELS&&(int)level<=top;}
    void ask(unsigned level,unsigned session){
        run++;epoch=session;frames=n=0;begin=end=due=0;s.begin(level);
        __atomic_store_n(&state,(unsigned)TELE_ASKED,__ATOMIC_RELEASE);
    }
    bool busy()const{return __atomic_load_n(&state,__ATOMIC_ACQUIRE)==TELE_ASKED;}
    void finish(uint64_t t){
        end=t;
        if(s.good()){top+=s.level==top;if(s.level==TS_DRY)period=s.z.period;}
        else if((s.level==TS_HOLD||s.level>TS_DRY)&&(unsigned)s.failed>=TS_CLOSE&&(s.cleanup||s.primary!=TS_CANCEL))top=-1;   // failed is -1 when only the end went wrong
        __atomic_store_n(&state,(unsigned)TELE_DONE,__ATOMIC_RELEASE);}
    // A tail word was never acknowledged: the caller has to cut the power.
    bool unsafe()const{return !busy()&&s.powerOff;}
    // One frame's worth on the thread that owns the bus. stop: the stream is ending, so the tail goes out now, all of it.
    __attribute__((noinline)) void step(const TeleBus &b,bool stop){
        if(!busy())return;
        const uint64_t t0=b.now();
        if(!frames++)begin=t0;
        if(stop){s.abort(TS_CANCEL);due=0;}
        for(;;){
            uint64_t now=b.now();
            if(s.i<TS_N&&(now-begin)>>(s.i<TS_ZOOM?TELE_LONGEST:TELE_LONGEST+4))s.abort(TS_TIME);
            if(now<due){
                if(due-now>2500)return;
                b.delay((unsigned)(due-now)+1);now=b.now();
            }
            // The tail never waits for another frame. HOLD fills more of each frame, so the lens is unwatched for less of it.
            if(!stop&&s.i<TS_N&&now-t0>(s.level>=TS_HOLD?12000u:8000u))return;
            if(s.zooming()){
                if(!s.z.period){s.z.begin(s.level-TS_DRY,period,(uint32_t)(now>>10));if(s.z.why)s.abort(TS_VALUE);}
                if(!s.z.i){const uint32_t m=(uint32_t)(now>>18)*8+s.z.phase;keep=m!=mark;mark=m;}
            }
            const bool zoom=s.zooming();TsCmd c;
            if(!s.next(c)){finish(now);return;}
            const uint8_t line=zoom?(uint8_t)(TS_ROUND+8*s.z.w+s.z.i):s.i<TS_N?s.i:(uint8_t)(TS_TAIL+s.tail);
            uint8_t d[2]={(uint8_t)(c.val>>8),(uint8_t)c.val};
            const int rc=c.write?b.tx(c.reg,c.val):b.rx(c.reg,d,2);
            const uint64_t after=b.now();const uint16_t v=(uint16_t)(d[0]<<8|d[1]);
            if((!zoom||keep||rc)&&n<TELE_LOG)log[n++]={(uint32_t)(after-begin),v,(int8_t)(rc?-5:0),line};
            const bool ran=s.i<TS_N;s.done(rc?TS_IO:0,v,(uint32_t)(after-now),(uint32_t)(after>>10));
            due=s.i>=TS_N&&ran?after:after+c.wait;                       // off at once
        }
    }
    // The power went away without step(stop): nothing more may be sent to the next session.
    void lost(const TeleBus &b){
        if(!busy())return;
        s.abort(TS_CANCEL);s.finished=1;finish(b.now());
    }
};
