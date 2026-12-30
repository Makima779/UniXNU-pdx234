#pragma once
#include "PdxCamAfCore.h"
#include "PdxCamLiveAbi.h"
struct WireFocus {
    AfState af;
    unsigned x,y,serial,epoch,hold,mean,grace,cooldown;
    int target,state;
    unsigned prevWide,prevCenter;
    unsigned lowCenter,highCenter;
    // Shallow crest: samples still to repeat, and their range.
    unsigned proof,proofLow,proofHigh,proofWait;
    // All samples of this hold: count, last value, range, sum, and summed step between neighbours.
    unsigned held,heldLast,heldLow,heldHigh;
    uint64_t heldSum,heldStep,heldScore;
    // Where to rest if nothing locks: the sharpest stop, or the start.
    unsigned bestScore,parked,parkScore,parkChanges,unsettled,retried,exposed;
    int home,bestAt,parkAt;
};
static inline bool wireRoi(AfRoi &r,unsigned x,unsigned y,unsigned flip,unsigned zoomQ){
    if(x>65535||y>65535||r.w<64||r.h<64||r.w>16384||r.h>16384||zoomQ<256||zoomQ>8192)return false;
    if(flip&1)x=65535-x;
    if(flip&2)y=65535-y;
    unsigned vw=r.w*256/zoomQ,vh=r.h*256/zoomQ;
    r.width=vw/5;r.height=vh/5;
    if(r.width<12)r.width=12;
    if(r.height<12)r.height=12;
    r.x=(unsigned)af_clamp((int)((r.w-vw)/2+x*vw/65535)-(int)r.width/2,0,(int)(r.w-r.width))&~3u;
    r.y=(unsigned)af_clamp((int)((r.h-vh)/2+y*vh/65535)-(int)r.height/2,0,(int)(r.h-r.height))&~1u;
    return true;
}
// Compare the central half-width to the original ROI. Keep the owner score
// unchanged. Only settled samples from the same request may vote on a conflict.
static inline unsigned wireCenter(AfRoi r) {
    if (r.width<32 || r.height<32) return 0;
    r.x+=(r.width/4)&~3u; r.y+=(r.height/4)&~1u;
    r.width/=2; r.height/=2;
    uint32_t score=0;
    return af_tenengrad(&r,&score)?0:score;
}
// One quarter of the width and height of the original tap window.
static inline unsigned wireTile(AfRoi r) {
    if(r.width<64 || r.height<64 || r.x>r.w || r.y>r.h ||
       r.width>r.w-r.x || r.height>r.h-r.y)return 0;
    r.x+=(r.width*3/8)&~3u;r.y+=(r.height*3/8)&~1u;
    r.width/=4;r.height/=4;r.step=2;
    uint32_t score=0;
    return af_tenengrad(&r,&score)?0:score;
}
static inline bool wireOppose(unsigned x,unsigned y,unsigned a,unsigned b) {
    return x && y && a && b && (uint64_t)x*10>11ull*y && (uint64_t)a*10>11ull*b;
}
// Extrapolate one octave in log window size. The centre ROI is
// halfway between the wide and tile widths in that coordinate.
// Saturate a negative predicted response rather than wrapping it.
static inline unsigned wireDetail(unsigned wide,unsigned mid){
    return 2*mid>wide?2*mid-wide:1;
}
/* With two real windows, use a centre-surround contrast metric.
 * If the surround dominates, keep some of the observed centre
 * response. Double differences must not create a false black level. */
static inline unsigned wireSubject(unsigned wide,unsigned center){
    if(!center || center>34000000u || wide>34000000u)return wide;
    unsigned detail=wireDetail(wide,center);
    if(detail<center/4)detail=center/4;
    return detail>34000000u?34000000u:detail;
}
enum { WIRE_PROOF=12, WIRE_HOLD=36, WIRE_MOVING=1, WIRE_PARKED=2 };
static inline void wireSpan(WireFocus &f,unsigned contrast,unsigned score,int at,bool fresh){
    if(fresh){f.lowCenter=f.highCenter=contrast;f.bestScore=score;f.bestAt=at;return;}
    if(contrast>f.highCenter)f.highCenter=contrast;
    if(contrast<f.lowCenter)f.lowCenter=contrast;
    if(score>f.bestScore){f.bestScore=score;f.bestAt=at;}
}
/* Stay on one stop and watch it. Reached from a finished search, so the
 * stage is already that of a lock. No score is carried over. */
static inline int wireHold(WireFocus &f,int at){
    f.af.stage=AF_LOCK;f.af.spatial=0;f.af.changes=0;
    f.af.target.focus=f.target=at;
    f.proof=WIRE_PROOF;f.proofLow=~0u;f.proofHigh=f.proofWait=f.held=0;f.heldSum=f.heldStep=f.heldScore=0;
    return f.state=0;
}
/* Scan once, then rest. Scanning the same scene again gives the same answer,
 * and the last stop of a scan is a hard end, i.e. out of focus. */
static inline int wireGiveUp(WireFocus &f){
    const bool shallow=(f.highCenter-f.lowCenter)*12ull<f.highCenter;
    if(!f.proof&&!shallow)return wireHold(f,f.bestAt);
    f.af.stage=0;f.proof=0;
    if(f.unsettled && !f.retried){f.retried=1;f.cooldown=30;return f.state=AF_UNCERTAIN;}
    f.parked=WIRE_MOVING;
    f.parkAt=shallow?f.home:f.bestAt;
    f.target=f.parkAt;
    return f.state=0;
}
/* The search looked at many stops and kept the best, so on a blank scene the
 * best is luck: held still, the mean falls back to the middle of the range
 * seen. On a real crest it stays near the top, however noisy one frame is.
 * mean >= low + MEAN% of the range; range >= SNR times the frame noise,
 * which is the mean step between neighbours / 1.13. All of the hold within
 * 1/WIRE_WIDE of its top, or the light itself is moving. */
enum { WIRE_MEAN=65, WIRE_SNR=6, WIRE_WIDE=4 };
static inline bool wireHigh(const WireFocus &f){
    return 100*f.heldSum>=(uint64_t)f.held*(100ull*f.lowCenter+(uint64_t)WIRE_MEAN*(f.highCenter-f.lowCenter));
}
static inline bool wireClear(const WireFocus &f){
    return (f.heldHigh-f.heldLow)*(uint64_t)WIRE_WIDE<=f.heldHigh &&
        113ull*(f.highCenter-f.lowCenter)*(f.held-1)>=100ull*WIRE_SNR*f.heldStep;
}
static inline int wireProve(WireFocus &f,unsigned value,unsigned score){
    if(f.held)f.heldStep+=value>f.heldLast?value-f.heldLast:f.heldLast-value;
    if(!f.held||value<f.heldLow)f.heldLow=value;
    if(!f.held||value>f.heldHigh)f.heldHigh=value;
    f.held++;f.heldLast=value;f.heldSum+=value;f.heldScore+=score;
    if(value<f.proofLow)f.proofLow=value;
    if(value>f.proofHigh)f.proofHigh=value;
    const unsigned range=f.proofHigh-f.proofLow,seen=f.highCenter-f.lowCenter;
    // After an exposure step the range seen by the search is on another scale.
    const bool scaled=!f.proofWait;
    bool lock=false;
    if(range*12ull>f.proofHigh || range*2ull*f.highCenter>(uint64_t)f.proofHigh*seen){
        f.proof=WIRE_PROOF;f.proofLow=f.proofHigh=value;    // Start the quiet window again from here.
    }else if(!--f.proof)lock=!scaled||wireHigh(f);
    // Noise alone never spans a factor of three. A shallow crest needs the full hold.
    if(!lock && scaled && (f.held>=WIRE_HOLD || (f.held>=WIRE_PROOF && f.highCenter>3ull*f.lowCenter)))
        lock=wireHigh(f)&&wireClear(f);
    if(lock){f.proof=0;f.af.baseline=(unsigned)(f.heldScore/f.held);return f.state=1;}
    if(!f.proof)f.proof=1;  // Still a hold: giving up from here must not start another.
    if(f.held>=WIRE_HOLD)return wireGiveUp(f);
    f.target=f.af.target.focus;return f.state=0;
}
// Only a real, measured acknowledgement can close the loop. A score alone is not a lock.
static inline int wireFocusStep(WireFocus &f,const WireReply &r,unsigned serial,unsigned score,unsigned mean=0,unsigned center=0,unsigned tile=0){
    // The grace runs out while the lens moves; the change itself is kept for the next settled sample.
    if(mean && f.mean && (mean*8>f.mean*9 || mean*9<f.mean*8)){f.grace=3;f.exposed=1;}
    f.mean=mean;
    const bool ae=f.grace!=0; if(ae)--f.grace;
    f.target=-1;
    if(r.rc==1&&r.armed==1&&r.epoch==f.epoch&&f.serial==serial){
        if(f.parked){
            if(f.parked==WIRE_PARKED)return f.state=-1;
            f.target=f.parkAt;return f.state=0;
        }
        if(f.af.stage){f.target=f.af.target.focus;return f.state=0;}
    }
    if(r.rc||r.armed!=1||!r.epoch||(r.sensor!=563&&r.sensor!=888)||r.position<r.low||r.position>r.high){
        f.state=-1;f.af.stage=0;f.parked=f.proof=0;return -1;
    }
    if(f.cooldown&&f.serial==serial&&f.epoch==r.epoch){--f.cooldown;return f.state=-1;}
    f.cooldown=0;
    AfPermit p={r.sensor,0,r.epoch,r.version,r.version,r.checksum,r.checksum,r.low,r.high,0,0};
    if(!af_ok(&p)||(p.lens==563&&p.high>1023)){f.af.stage=0;return f.state=-1;}
    unsigned wide=score;
    if(f.serial!=serial||f.epoch!=r.epoch||f.af.p.lens!=r.sensor)f.parked=f.retried=0;
    if(f.parked){
        const unsigned now=center?(unsigned)(((uint64_t)wide+center)/2):wide;
        if(f.parked==WIRE_MOVING){
            if(r.position!=f.parkAt){f.target=f.parkAt;return f.state=0;}
            f.parked=WIRE_PARKED;f.parkScore=now;f.parkChanges=0;
            return f.state=AF_UNCERTAIN;
        }
        // Same loss-of-focus rule as a lock: only a lasting change searches again.
        if(now*100ull<f.parkScore*65ull||now*100ull>f.parkScore*150ull)f.parkChanges++;
        else if(now*100ull>=f.parkScore*80ull&&now*100ull<=f.parkScore*125ull)f.parkChanges=0;
        if(f.parkChanges<7)return f.state=-1;
        f.parked=f.retried=0;
    }
    const bool spatial=tile && center && tile<=34000000u && center<=34000000u && wide<=34000000u;
    if(center)score=(unsigned)(((uint64_t)wide+center)/2);
    if(!f.af.stage||f.epoch!=r.epoch||f.serial!=serial||f.af.p.lens!=r.sensor){
        f.serial=serial;f.epoch=r.epoch;f.proof=0;f.unsettled=ae;f.exposed=0;
        if(!f.retried)f.home=r.position;
        if(af_begin(&f.af,&p,0,nullptr,0))return f.state=-1;
        af_local(&f.af,r.position);
        /* Latch the metric per request. Never change the scale after
         * falling back from a tile or between search and tracking. */
        f.af.centreOnly=!tile && center && center<=34000000u && wide<=34000000u;
        if(f.af.centreOnly)score=wireSubject(wide,center);
        wireSpan(f,f.af.centreOnly?center:score,score,r.position,true);
        // Only a requested spatial measurement starts this path. A single
        // coincident reading does not establish a uniform scene.
        if(spatial && !ae && r.high-r.low>=64){
            f.af.spatial=AF_SCOUT;f.af.tile=tile;f.af.detail=wireDetail(wide,center);
        }
        f.prevWide=wide; f.prevCenter=center;
        f.state=af_frame(&f.af,&p,{0,r.position},score);
        if(!f.state)f.target=f.af.target.focus;
        return f.state;
    }
    if(f.af.p.version!=p.version||f.af.p.checksum!=p.checksum||f.af.p.low!=p.low||f.af.p.high!=p.high){
        f.af.stage=0;return f.state=-1;
    }
    if(r.position!=f.af.target.focus){
        // Reassert the endpoint while the owner is slewing or rejecting stale frames.
        f.target=f.af.target.focus;
        return f.state=0;
    }
    if((ae||f.hold)&&f.af.stage==AF_LOCK&&!f.proof){f.af.changes=0;return f.state=1;}
    if(!ae && f.af.stage==AF_COARSE &&
       (wireOppose(wide,f.prevWide,f.prevCenter,center) ||
        wireOppose(f.prevWide,wide,center,f.prevCenter))) f.af.ambiguous=1;
    f.prevWide=wide; f.prevCenter=center;
    if(f.af.centreOnly){
        if(!center || center>34000000u || wide>34000000u){
            f.af.stage=0;return f.state=-1;
        }
        score=wireSubject(wide,center);
    }
    // The derived contrast triples the noise. Repeat the measured window.
    const bool fresh=ae||f.exposed;f.exposed=0;
    if(f.proof && fresh && ++f.proofWait<=30){
        // Exposure moved under the check: start it over, a bounded number of times.
        f.proof=WIRE_PROOF;f.proofLow=~0u;f.proofHigh=f.held=0;f.heldSum=f.heldStep=f.heldScore=0;
        f.target=f.af.target.focus;return f.state=0;
    }
    if(f.proof)return wireProve(f,f.af.centreOnly?center:score,score);
    // Scores from two exposures do not compare.
    if(f.af.stage!=AF_LOCK){
        f.unsettled|=fresh;
        wireSpan(f,f.af.centreOnly?center:score,score,r.position,fresh);
    }
    if(f.af.spatial){
        f.af.tile=spatial&&!ae?tile:0;
        f.af.detail=f.af.tile?wireDetail(wide,center):0;
    }
    const bool confirming=f.af.stage==AF_VERIFY,held=f.af.stage==AF_LOCK;
    f.state=af_frame(&f.af,&p,{0,r.position},score);
    /* Derived contrast alone must not validate a search. Demand
     * independent contrast in the actual central measurement, or,
     * for a shallow crest, a reading that stays put at the crest. */
    if((f.af.centreOnly||f.af.guard) && confirming && f.state==1 && f.highCenter<=2ull*f.lowCenter){
        if(!f.af.rival)f.state=af_survey(&f.af,r.position);
        else return wireHold(f,r.position);
    }
    /* Never settle for less than a stop already measured. */
    if((f.af.centreOnly||f.af.guard) && confirming && f.state==1 && score*100ull<92ull*f.bestScore)
        return wireHold(f,f.bestAt);
    // Focus was lost: a new search, with nothing kept from the old scene.
    if(held && !f.state){f.home=r.position;f.unsettled=ae;f.retried=0;}
    if(!f.state && f.af.local==AF_PROBE && !f.af.n)
        wireSpan(f,f.af.centreOnly?center:score,score,r.position,true);
    if(f.state==AF_UNCERTAIN)return wireGiveUp(f);
    if(!f.state)f.target=f.af.target.focus;
    return f.state;
}
