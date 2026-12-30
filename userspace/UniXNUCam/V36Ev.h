#pragma once
// v36: closes the loop V35Watch could only watch. The kernel (PdxCamLiveAbi.h, PDX_LIVE_HAS_EV) takes quarter stops off the metered exposure of the main
// camera and says with every frame how much really is off. Nothing here is guessed from the picture except which side of a change a frame is on.
#include "PdxCamLiveAbi.h"
#include "V35Meter.h"
#include "V36Exposure.h"
#include <algorithm>
#include <cmath>
inline unsigned v36AppliedX100(uint32_t word){          // applied_ev_x100: how far below the meter, 0..200
    const unsigned r=word&0x7ffu;
    return r>256u?unsigned(std::lround(100.0*std::log2(r/256.0))):0u;
}
struct V36Ev {
    static constexpr unsigned kEngage=120,kDone=40,kFree=20;    // clipped cells per ten thousand: start, stop going down, expected after a step back
    static constexpr unsigned kCalm=90,kCalmMost=1440,kStuck=16,kFreeze=150;
    unsigned want=0;                    // quarter stops, the wish of the next TAKE
    float gain=0;                       // of the last frame: 0 nothing taken off
    unsigned hot=0,calm=0,wait=kCalm,since=1u<<20,stuck=0,frozen=0,moving=0,top=PDX_LIVE_EV_STEPS;
    float settledGain=1;
    uint16_t sum[256]={};uint8_t clean[256]={};
    // on: the ISP that can use it is selected and the kernel has it. freeze: a lens is searching or a picture is being taken.
    float step(const V35Meter &m,uint32_t word,bool on,bool freeze){
        const bool known=(word&0x7ffu)>=256u,settled=!known||(word&PDX_LIVE_EV_SETTLED);
        const float now=known?float(word&0x7ffu)/256.f:1.f;
        if(!known&&!on){*this={};return 0;}
        const float is=settled?now:_side(m,now);
        if(settled){
            settledGain=now;moving=0;
            for(unsigned k=0;k<256;k++){clean[k]=!m.clip[k]&&m.sum[k]>=16*24;sum[k]=m.sum[k];}
        }else ++moving;
        gain=is>1.004f?is:0.f;
        if(!on){want=0;hot=calm=0;return gain;}
        if(since<1u<<20)++since;
        frozen=freeze?std::min(frozen+1,kFreeze+1):0;
        if(!settled||(frozen&&frozen<=kFreeze)){if(!settled)hot=calm=0;return gain;}
        const unsigned applied=v36AppliedX100(word);
        if(applied+12<want*25){                         // the kernel is on its way, or at a limit of the sensor
            if(++stuck<kStuck)return gain;
            top=want=(applied+12)/25;                   // no more to be had in this light
        }
        stuck=0;
        const bool scene=want||(m.mean>=20&&m.dark>=16&&m.hot>=2);     // first request only for a scene that has both ends; how dark the rest is no longer matters: what is taken off is known and put back
        const bool over=m.clip_ratio>=(want?kDone+1:kEngage);
        if(scene&&over&&want<top){
            calm=0;
            if(++hot>=(want?2u:6u)){
                hot=0;
                if(since<240)wait=std::min(wait*4,kCalmMost);           // had only just been given back: next time later
                want=std::min(top,want+(m.clip_ratio>=600?2u:1u));
            }
            return gain;
        }
        hot=0;
        // Cells that would clip a quarter stop up. Only then, and only after a while, a quarter stop comes back.
        const bool room=want&&m.clip_ratio<=kDone&&m.near<=kFree;
        calm=room?calm+1:0;
        if(calm>=wait){calm=0;--want;since=0;top=PDX_LIVE_EV_STEPS;}
        if(!want&&since>1800)wait=kCalm;
        return gain;
    }
private:
    // Between a write and the settled mark a frame may still be old. Tiles that were clean before tell: nearer to no change, or to the change.
    float _side(const V35Meter &m,float now)const{
        if(moving>=3)return now;
        unsigned a=0,b=0;
        for(unsigned k=0;k<256;k++)if(clean[k]&&!m.clip[k]){a+=sum[k];b+=m.sum[k];}
        const float change=settledGain/now-1.f,seen=a>4096?float(b)/float(a)-1.f:change;
        return std::abs(seen)<std::abs(change)*.5f||(seen>0)!=(change>0)?settledGain:now;
    }
};
