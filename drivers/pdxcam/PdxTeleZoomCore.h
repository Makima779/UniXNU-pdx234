#pragma once
// Telephoto zoom group: from where it rests (about +1965) to the 85 mm key and back. No bus, clock or platform code.
//
// PdxTeleServo.h hands over with the loop closed (7012=1, 7011=2), 70B4=FFFF, the lens held where it rests and watched for twenty rounds,
// 71CE/71CF/72CE/72CF=0, 71D2/72D2=4000 and 71C0=72C0=0. From there only three words are written, all public (firmware 0104 executed, walk_fw.py):
//   70B4   FFFF: the chip stands still. N: it brings BOTH groups 10 units nearer to 0 every N+1 passes, the factory's own way in.
//   71C0, 72C0   once 7010=1002 (both at 0): the targets, followed at once.
// After a failure nobody writes a target any more, so the chip stands still by itself, except in the walk: 70B4=FFFF is the first word of the way out.
#include <stdint.h>
enum TzRun:uint8_t{TZ_DRY,TZ_NUDGE,TZ_CENTRE,TZ_WIDE};   // gain 0, whole route | 64 units and let go | to (0,0), then park | to 85 mm, then park
enum TzWhy:uint8_t{TZ_OK,TZ_BUS,TZ_STATE,TZ_READBACK,TZ_FORCE,TZ_FAR,TZ_JUMP,TZ_ROUTE,TZ_PACE,TZ_STALL,TZ_HEAT,TZ_LATE,TZ_START};
// Time is in ticks of 1024 us. The walk is asked for one unit a tick.
enum{TZ_FREEZE=0xffff,TZ_NUDGE_BY=64,TZ_TRY=49,       // TZ_TRY: 70B4 in the dry run, which only measures the pace
     TZ_STEP=16,TZ_BAND=30,TZ_OUT=160,TZ_ERR=60,TZ_LEAP=48,TZ_ROUNDS=6,TZ_HOLD=12,TZ_HOT=60,TZ_WARM=10,TZ_GAP=100,TZ_WINDOW=100};
static constexpr uint16_t tz_look[]={0x7010,0x71c1,0x72c1,0x71c3,0x72c3,0x71d1,0x72d1,0x70ee};
// Where to go: the 85 mm key of this phone's EEPROM (16A0[0]; focus half way between 16B2[0] and 16C4[0]), then the factory's own three places
// for taking the current away (libcammw 114a88): both groups pulled down, both pulled up, else.
static constexpr int16_t tz_place[4][2]={{-1285,-1258},{-1600,-1900},{1900,0},{1900,-1400}};
struct TzOp{uint16_t reg,val;uint8_t write;};
struct TeleZoom{
    enum Phase:uint8_t{CHECK,WALK,HELD,CENTRE,OUT,THERE,BACK,DONE};
    uint8_t phase,why,i,w,miss,place;                 // i: word of the round, the first w of which are writes and their read-backs
    int8_t warm;
    uint16_t period;                                  // 70B4 for the walk, found by the dry run
    int run,n,gone,gm;                                // n: rounds in this phase; how far the walk got, and at the last look at its pace
    int v[8],aim[2],last[2],drive[2],pull[2];   // drive: largest seen
    uint32_t tw,tm,tlast,tr,span;                  // walk begin, last look at the pace, last round, first place read, from there to the last target read
    static int abs(int x){return x<0?-x:x;}
    void begin(int r,uint16_t p,uint32_t now){run=r;period=r?p:(uint16_t)TZ_TRY;tlast=now;if(!period)why=TZ_START;}
    TzOp next()const{
        if(i>=w)return {tz_look[i-w],0,0};
        const uint8_t wr=!(i&1);
        if(phase<=HELD)return {0x70b4,phase==WALK?period:(uint16_t)TZ_FREEZE,wr};
        return {(uint16_t)(0x71c0+256*(i/2)),(uint16_t)aim[i/2],wr};
    }
    void done(const TzOp &o,uint16_t got,uint32_t now){
        const int r=i-w;
        if(r>=0)v[r]=(int16_t)got;
        else if(!o.write&&got!=o.val)why=TZ_READBACK;
        if(r==1)tr=now;
        if(r==4)span=now-tr;                          // the frame may have ended in between, and the chip walks on
        i++;
        if(r<7)return;
        i=w=0;why=judge(now);tlast=now;
    }
private:
    void enter(Phase p){phase=p;n=miss=0;pull[0]=pull[1]=0;}
    // Both targets one step nearer to `place`; the one with less to go gets there first. Nothing left to do: w=0.
    void step(){
        w=0;
        for(int a=0;a<2;a++){const int d=tz_place[place][a]-aim[a];if(d)w=4;aim[a]+=d>TZ_STEP?TZ_STEP:d<-TZ_STEP?-TZ_STEP:d;}
    }
    TzWhy judge(uint32_t now){
        const int t=(int8_t)v[7],dt=(int)(now-tlast);const bool walk=phase==WALK,there=v[0]==0x1002;
        if(!warm)warm=(int8_t)t;
        if(t<=0||t>TZ_HOT||t-warm>TZ_WARM)return TZ_HEAT;
        if(run&&dt>TZ_GAP)return TZ_LATE;             // nobody looked for that long
        if((!there&&v[0]!=0x1000)||(!walk&&there!=(phase>=CENTRE)))return TZ_STATE;
        int to[2],s[2],go[2],far=0,off=0,g=0,most=0;  // to: where the chip is steering to, from two public words
        for(int a=0;a<2;a++){
            const int pos=v[1+a],err=abs(v[3+a]),out=v[5+a],size=abs(out);to[a]=pos+v[3+a];
            if(size>drive[a])drive[a]=size;
            if(size>(run?TZ_OUT:0))return TZ_FORCE;
            if(err>far)far=err;
            // a place it cannot have reached since the last round
            if((phase||n)&&abs(pos-last[a])>TZ_LEAP+(walk?2*dt:TZ_STEP))return TZ_JUMP;
            last[a]=pos;pull[a]+=out;
            if(!n&&!walk&&phase<=HELD)aim[a]=to[a];   // it must stay there; in the walk this is where it began
            const int e=abs(to[a]-aim[a]);if(e>off)off=e;
            s[a]=abs(aim[a]);go[a]=s[a]-abs(to[a]); // how far each target has walked
            if(go[a]>g)g=go[a];
            if(s[a]>most)most=s[a];
        }
        if(run&&far>TZ_ERR)return TZ_FAR;
        n++;
        if(walk){
            // both leave together, 10 at a time; the shorter one waits at 0
            for(int a=0;a<2;a++)if(abs(go[a]-(g<s[a]?g:s[a]))>2*TZ_BAND+(int)span*(run?2:8))return TZ_ROUTE;
            if(g>gone)gone=g;
            const int due=(int)(now-tm),all=(int)(now-tw);
            if(run&&due>=TZ_WINDOW){                  // much faster than measured, or not moving
                const int made=gone-gm;
                if(made>due*3/2+TZ_BAND)return TZ_PACE;
                if((made<due/3&&gone<most-TZ_BAND)||all>most*3/2+300)return TZ_STALL;
                gm=gone;tm=now;
            }
            if(run==TZ_NUDGE&&g>=TZ_NUDGE_BY){enter(HELD);w=2;return TZ_OK;}
            if(!there)return TZ_OK;
            if(!run)period=(uint16_t)((TZ_TRY+1)*most/(all+1));   // pace at TZ_TRY -> period for one unit a tick
            aim[0]=aim[1]=0;enter(CENTRE);return TZ_OK;
        }
        // The chip follows the target it was given, and (with current) the lens follows the chip.
        if(off>TZ_LEAP)return TZ_ROUTE;              // wide, because the lens may move between the reading of its place and of its error
        if(run&&far>TZ_BAND)return ++miss>TZ_ROUNDS?TZ_STALL:TZ_OK;
        miss=0;
        if(phase==OUT||phase==BACK){step();if(w){n=0;return TZ_OK;}}
        if(n<TZ_HOLD)return TZ_OK;
        switch(phase){
        case CHECK:enter(WALK);w=2;tw=tm=now;break;
        case CENTRE:if(run!=TZ_CENTRE){enter(OUT);break;}[[fallthrough]];   // place is 0
        case THERE:place=pull[0]>0&&pull[1]>0?1:pull[0]<0&&pull[1]<0?2:3;enter(BACK);break;
        case OUT:enter(THERE);break;
        default:phase=DONE;
        }
        return TZ_OK;
    }
};
