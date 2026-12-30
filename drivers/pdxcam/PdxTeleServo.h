#pragma once
// IMX650 module, DW9841 AF side, CCI0 master 0, SID 0x1c. Never 0x72. HOLD and the runs after it put current in the motors:
// HALL switches the loop to standby (firmware keeps both DACs at 0) and reads where the lens rests.
// ZERO closes the loop with both output gains written 0 and read back, and watches 71C3/72C3 (private target - position).
// HOLD is ZERO with the vendor's first gain, 0400, and the chip's own output limit cut from 700 to 200: the lens is held where it rests.
// On 7011 0->2 firmware 0104 walks a private target from the measured position to 0 in steps of 10, one step each time a 16-bit
// counter exceeds 70B4: with 70B4=FFFF there is no step. 70B4, 71xx and 72xx are RAM, reloaded from the chip's flash at power-up.
// DRY, NUDGE, CENTRE and WIDE go on from there with PdxTeleZoomCore.h, which lets that walk happen, slowly, and then writes 71C0/72C0:
// DRY the whole way with both gains 0, NUDGE 64 units, CENTRE to 0 and to a place to let go, WIDE to the 85 mm key first.
// 7012 is only ever 0 or 1 (6 would write the chip's flash).
#include "PdxTeleZoomCore.h"
enum TsLevel:uint8_t{TS_HALL,TS_ZERO,TS_HOLD,TS_DRY,TS_NUDGE,TS_CENTRE,TS_WIDE,TS_LEVELS};
enum{TS_IO=-5,TS_ID=-19,TS_VALUE=-34,TS_TIME=-110,TS_CANCEL=-125};
enum TsCheck:uint8_t{C_NONE,C_ID,C_EQ,C_POLL,C_POS,C_HOLD,C_ERR,C_OUT};
struct TsOp{uint16_t reg,val;uint8_t write,chk,skip,ms;};   // skip: bit per level that leaves this line out; ms: wait afterwards; val of a C_POS.. line: axis
enum{TS_OUT=200};
// The chip's own cut of both drives, for one level each: a little above what the move gives up at, because between two frames nobody else is watching.
#define TS_CLAMP(n,write,chk,skip) {0x711b,n,write,chk,skip,0},{0x711c,(uint16_t)-n,write,chk,skip,0},{0x721b,n,write,chk,skip,0},{0x721c,(uint16_t)-n,write,chk,skip,0},
// 71CE.. no ramp of the chip's own, 71D2/72D2 as the factory sets them: only DRY and later. Gain 0: ZERO and DRY.
#define TS_SET(write,chk) {0x70b4,0xffff,write,chk,1,0},{0x711d,0,write,chk,0x75,0},{0x721d,0,write,chk,0x75,0}, \
    {0x71ce,0,write,chk,7,0},{0x71cf,0,write,chk,7,0},{0x72ce,0,write,chk,7,0},{0x72cf,0,write,chk,7,0},{0x71d2,0x4000,write,chk,7,0},{0x72d2,0x4000,write,chk,7,0}, \
    TS_CLAMP(TS_OUT,write,chk,0x7b) TS_CLAMP(176,write,chk,0x0f) {0x711d,0x400,write,chk,0x0b,0},{0x721d,0x400,write,chk,0x0b,0},
static constexpr TsOp ts_ops[]={
    {0x7000,0,0,0,0,0},                                                      // asleep: only that something answers, before the first write
    {0xd002,1,1,0,0,4},{0xd001,1,1,0,0,100},{0xebf1,0x56fa,1,0,0,0},
    {0x7000,0x9841,0,C_ID,0,0},{0x700d,8,0,C_ID,0,0},{0x700e,8,0,C_ID,0,0},{0x7001,0x104,0,C_ID,0,0},
    {0x7010,0,0,C_EQ,0,0},{0x7011,0,0,C_EQ,0,0},{0x7012,0,0,C_EQ,0,0},
    {0x70b4,0,0,0,0,0},{0x711d,0,0,0,0,0},{0x721d,0,0,0,0,0},{0x711b,0,0,0,0,0},{0x711c,0,0,0,0,0},{0x721b,0,0,0,0,0},{0x721c,0,0,0,0,0},
    {0x71d1,0,0,0,0,0},{0x72d1,0,0,0,0,0},
    TS_SET(1,0) TS_SET(0,C_EQ)
    {0x7012,1,1,0,0,2},{0x7010,0x1000,0,C_POLL,0,2},
    {0x71c1,0,0,C_POS,0,0},{0x72c1,1,0,C_POS,0,5},                          // TS_POS times
    {0x7011,2,1,0,1,2},
    {0x7010,0x1000,0,C_EQ,1,0},{0x71c1,0,0,C_HOLD,1,0},{0x72c1,1,0,C_HOLD,1,0},{0x71c3,0,0,C_ERR,1,0},{0x72c3,1,0,C_ERR,1,0},
    {0x71d1,0,0,C_OUT,1,0},{0x72d1,1,0,C_OUT,1,8},                          // TS_HOLDS or TS_HOLDS_K times
    {0x71c0,0,0,C_EQ,7,0},{0x72c0,0,0,C_EQ,7,0},{0x70ee,0,0,0,7,0},          // the walk will end where these say: 0
    {0x7010,0,0,0,7,0},                                                      // TS_ZOOM: stands for all of PdxTeleZoomCore.h
    {0x7011,0,1,0,0,2},{0x7010,0x1000,0,C_EQ,0,0},
};
enum{TS_ARM=58,TS_POS0=60,TS_CLOSE=62,TS_HOLD0=63,TS_ZOOM=73,TS_TAIL=128,TS_ROUND=160,TS_N=sizeof ts_ops/sizeof ts_ops[0],TS_POS=6,TS_HOLDS=20,TS_HOLDS_K=48,TS_POLLS=10,TS_SPREAD=24,TS_RANGE=2300,TS_DRIFT=32,TS_OP_US=20000};
static_assert(ts_ops[TS_POS0].reg==0x71c1&&ts_ops[TS_POS0].chk==C_POS&&ts_ops[TS_HOLD0].reg==0x7010&&ts_ops[TS_CLOSE].reg==0x7011&&ts_ops[TS_ARM].reg==0x7012&&
              ts_ops[TS_ZOOM-1].reg==0x70ee&&ts_ops[TS_ZOOM+1].reg==0x7011&&(int)TS_N<TS_TAIL,"loop heads");
// Every end goes through here. 5 and 6 are sent once a 7012/7011 write was ever attempted: each alone zeroes both DACs in the next loop pass.
// 0..4 come first when a zoom run is aborted: the chip stands still, half gain, none. One failure there and it is straight to 5.
enum{TAIL_OFF=5,TAIL_SLEEP=7,TAIL_N=9};
static const uint16_t ts_tail[TAIL_N][2]={{0x70b4,0xffff},{0x711d,0x200},{0x721d,0x200},{0x711d,0},{0x721d,0},{0x7011,0},{0x7012,0},{0xd001,0},{0xd000,0}};
struct TsCmd{uint16_t reg,val;uint8_t write;uint32_t wait;};
static inline bool ts_writes(unsigned reg,unsigned val){
    for(const TsOp &o:ts_ops)if(o.write&&o.reg==reg&&o.val==val)return true;
    for(const auto &t:ts_tail)if(t[0]==reg&&t[1]==val)return true;
    return false;
}
static inline bool ts_reads(unsigned reg){
    for(const TsOp &o:ts_ops)if(!o.write&&o.reg==reg)return true;
    return false;
}
struct TeleServo{
    uint8_t level,i,rep,tail,tries,powerOff,finished,cleanup;   // tail: next word of ts_tail; cleanup: those from TAIL_OFF up that were never acknowledged
    int primary,failed;                               // first error and its table line
    int16_t lo[2],hi[2];
    TzOp cur;                                         // the zoom run's transfer on its way
    TeleZoom z;
    void begin(unsigned l){*this=TeleServo{};level=(uint8_t)l;tail=TAIL_OFF;failed=-1;lo[0]=lo[1]=32767;hi[0]=hi[1]=-32768;}
    void abort(int rc){if(!primary){primary=rc;failed=i;}if(i<TS_N){tail=i==TS_ZOOM?0:i>=TS_ARM?TAIL_OFF:i?TAIL_SLEEP:TAIL_N;i=TS_N;}}
    bool zooming()const{return level>TS_HOLD&&i==TS_ZOOM;}
    // The words whose values are not in the tables. The caller passes one to the wire only if this agrees.
    // On its own account it knows the walk's word and the span between the factory's outermost targets.
    bool moves(unsigned reg,unsigned val)const{
        return zooming()&&cur.write&&cur.reg==reg&&cur.val==val&&(reg==0x70b4?val-1<5000:(reg|0x300)==0x73c0&&(uint16_t)(val+1900)<=3800);
    }
    // The next transfer, or false when the run is over. The caller waits `wait` us after completing it.
    bool next(TsCmd &c){
        if(finished)return false;
        while(i<TS_N&&(ts_ops[i].skip>>level&1))i++;
        if(i<TS_N&&i!=TS_ZOOM){
            const TsOp &o=ts_ops[i];c={o.reg,o.val,o.write,level==TS_HOLD&&o.chk==C_OUT?0u:o.ms*1000u};   // HOLD looks again at once
            return true;
        }
        if(i==TS_ZOOM){cur=z.next();c={cur.reg,cur.val,cur.write,0};return true;}
        if(tail>=TAIL_N){finished=1;return false;}
        c={ts_tail[tail][0],ts_tail[tail][1],1,tail<TAIL_OFF?0u:200u};return true;
    }
    void done(int rc,uint16_t v,uint32_t took,uint32_t now){
        if(!rc&&took>TS_OP_US)rc=TS_TIME;
        if(i>=TS_N){                                  // one retry each; a failure never skips the words after it
            if(tail<TAIL_OFF){tail=rc||level==TS_DRY?(uint8_t)TAIL_OFF:(uint8_t)(tail+1);return;}   // DRY has no gain to take away
            if(rc&&!tries){tries=1;return;}
            if(rc){cleanup|=1<<(tail-TAIL_OFF);powerOff=1;}
            tries=0;tail++;return;
        }
        const TsOp &o=ts_ops[i];
        if(rc){if(i==TS_ZOOM)z.why=TZ_BUS;abort(rc);return;}
        if(i==TS_ZOOM){z.done(cur,v,now);if(z.why)abort(TS_VALUE);else if(z.phase==TeleZoom::DONE)i++;return;}
        if(o.write){i++;return;}
        const int s=(int16_t)v;const unsigned a=o.val&1;bool bad=false;unsigned again=0,head=0;
        switch(o.chk){
        case C_NONE:break;
        case C_ID:if(v!=o.val){abort(TS_ID);return;}break;
        case C_EQ:bad=v!=o.val;break;
        case C_POLL:if(v!=o.val){if(++rep>=TS_POLLS)abort(TS_TIME);return;}rep=0;break;
        case C_POS:
            if(s<lo[a])lo[a]=(int16_t)s;
            if(s>hi[a])hi[a]=(int16_t)s;
            bad=lo[a]<-TS_RANGE||hi[a]>TS_RANGE||hi[a]-lo[a]>TS_SPREAD;
            if(a){again=TS_POS;head=TS_POS0;}
            break;
        case C_HOLD:{const int d=s-(lo[a]+hi[a])/2;bad=d>TS_DRIFT||d<-TS_DRIFT;break;}
        case C_ERR:bad=s>TS_DRIFT||s<-TS_DRIFT;break;
        case C_OUT:
            if(level==TS_ZERO||level==TS_DRY)bad=rep==TS_HOLDS-1&&s;   // by now the loop has written its (zero) output over the stale word
            else bad=s>=TS_OUT||s<=-TS_OUT;                       // at the limit: it is fighting something
            if(a){again=level==TS_HOLD?TS_HOLDS_K:TS_HOLDS;head=TS_HOLD0;}
            break;
        }
        if(bad){abort(TS_VALUE);return;}
        if(again){if(++rep<again){i=(uint8_t)head;return;}rep=0;}
        i++;
    }
    bool good()const{return finished&&!primary&&!cleanup;}
};
