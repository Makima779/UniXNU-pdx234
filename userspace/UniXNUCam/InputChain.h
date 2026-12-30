#pragma once
#include <stdint.h>
#include <string.h>
#include <limits.h>
namespace micchain {
constexpr int64_t fs=48000;
constexpr uint64_t tpf=400;
constexpr uint32_t maxFill=12000;
struct Time { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; };
static_assert(sizeof(Time)==24,"CMTime");
template<class T> inline T get(const void* p,size_t off){
    T v;memcpy(&v,static_cast<const unsigned char*>(p)+off,sizeof v);return v;
}
template<class T> inline void put(void* p,size_t off,T v){
    memcpy(static_cast<unsigned char*>(p)+off,&v,sizeof v);
}
struct Packet { uint64_t raw,now; double sample; uint32_t frames,flags; };
struct State {
    uint64_t expected=0,raw=0,sample=0;
    int64_t end=0;
    uint32_t frames=0, extrapolated=0;
};
struct Stats {
    uint64_t calls=0,valid=0,first=0,commits=0,skipped=0,errors=0;
    uint64_t fill=0,gaps=0,disjoint=0,synthetic=0,stale=0,mismatch=0;
    uint64_t transitions=0,native=0,legacy=0;
    int64_t firstAgeUs=0;
    bool disabled=false;
};
struct Plan { State next; int64_t start; uint32_t fill; bool gap; };
inline uint64_t legacyStep(uint32_t n){return ((uint64_t(n)*1000000000+24000)/48000)*3/125;}
inline bool recent(uint64_t h,uint64_t now){
    return h>0&&(h>now?h-now<=38400:now-h<=6720000);
}
inline bool sameTime(Time t,int64_t sample){
    return t.timescale==fs&&t.epoch==0&&(t.flags&1)&&!(t.flags&28)&&t.value==sample;
}
template<class Mapper> inline bool plan(const State& old,Packet p,bool allowFill,
                                        Mapper map,Plan& r,Stats& st){
    if((p.flags&3)!=3 || !p.raw || !p.frames || p.frames>4800 ||
       !(p.sample>=0&&p.sample<0x1p52)||double(uint64_t(p.sample))!=p.sample)return false;
    uint64_t sample=uint64_t(p.sample),h=p.raw;
    const bool prior=old.expected!=0, continuous=prior&&sample==old.sample;
    uint32_t synthesized=0;
    if(continuous && h>old.raw){
        uint64_t d=h-old.raw;
        ++st.transitions;
        if(d==tpf*old.frames)++st.native;
        if(d==500ull*old.frames){
            ++st.legacy;
            // Characteristic of a missing host reconstructed by the AU.
            // Never extrapolate the first packet or bridge a sample reset.
            if(old.extrapolated>=4||!recent(old.expected,p.now))return false;
            h=old.expected;synthesized=old.extrapolated+1;
        }
    }
    if(!recent(h,p.now)||h>UINT64_MAX-500ull*p.frames){++st.stale;return false;}
    if(prior && h<=old.expected-tpf*old.frames)return false;
    int64_t target=map(h);
    if(target<0||target>INT64_MAX-5000)return false;
    if(prior&&old.end>INT64_MAX-5000)return false;
    int64_t delta=prior?target-old.end:0;
    if(delta< -2)return false;
    if(prior&&delta<=2){target=old.end;delta=0;}
    uint32_t fill=0;
    if(delta>2&&allowFill&&delta<=maxFill&&sample>=old.sample){
        const int64_t ds=int64_t(sample-old.sample);
        // Both timing and samples must substantiate a bounded hole.
        if(ds>0 && ds>=delta-2 && ds<=delta+2)fill=uint32_t(delta);
    }
    r={{h+tpf*p.frames,p.raw,sample+p.frames,target+p.frames,p.frames,synthesized},
       target-fill,fill,delta>2};
    if(!prior)st.firstAgeUs=(p.now>=h?int64_t(p.now-h):-int64_t(h-p.now))*625/12000;
    return true;
}
// A single serial input consumer owns the inactive head until the stock
// callback dequeues it. Never touch an enqueued successful buffer again.
template<class Mapper,class Invoke>
inline int run(State& state,Stats& st,bool write,bool allowFill,void* node,void* head,
               Packet p,Mapper map,Invoke invoke,int64_t floor=0){
    ++st.calls;
    auto bypass=[&](){
        ++st.skipped;
        int rc=invoke();
        // A successful passthrough consumed this packet. Do not count it
        // as lost PCM or insert duplicate silence on the next good packet.
        if(!rc)state={};
        else ++st.errors;
        return rc;
    };
    Plan r{};
    auto clamped=[&](uint64_t h){
        int64_t t=map(h);
        // A returning packet may predate an already emitted silence prefix.
        // On a continuous sample sequence carry the small displacement forward.
        if(floor>0&&allowFill&&t>=0&&t<floor&&floor-t<=16800&&
           state.expected&&p.sample==double(state.sample))return floor;
        return t;
    };
    if(st.disabled || !node || !head || !plan(state,p,allowFill,clamped,r,st)){
        return bypass();
    }
    // The generator may already have covered part of the return gap.
    // Preserve PCM and advance its position only by a bounded late arrival.
    if(floor>0 && allowFill){
        int64_t target=r.next.end-p.frames;
        if(target<floor){
            if(floor-target>16800 || floor>INT64_MAX-5000)return bypass();
            r.fill=0;r.start=floor;r.next.end=floor+p.frames;
        }else if(r.start<floor){
            r.fill=uint32_t(target-floor);r.start=floor;
        }else if(floor>state.end && target-floor<=maxFill && target-floor>2){
            r.fill=uint32_t(target-floor);r.start=floor;r.gap=true;
        }
    }
    const auto prev=get<Time>(node,0x198);
    const auto n=get<uint32_t>(node,0x1b0);
    const auto expected=get<uint64_t>(node,0x160);
    const auto expectedSample=get<Time>(node,0x168);
    if(n>4800 || get<uint32_t>(head,0x38)!=0 || !get<void*>(head,0x30)){
        return bypass();
    }
    ++st.valid;
    if(write){
        // Bypass the pre-render unsigned/24 MHz comparison. Prepare exactly
        // what the original continuous and prepend branches consume.
        put(node,0x160,uint64_t(0));
        put(node,0x198,Time{r.start-n,48000,1,0});
        put(head,0x38,r.fill);
    }
    int rc=invoke();
    if(rc){
        ++st.errors;
        if(write){
            // Stock failure returns its slot to inactive, without Reset.
            put(head,0x38,uint32_t(0));
            put(node,0x198,prev);put(node,0x1b0,n);
            put(node,0x160,expected);put(node,0x168,expectedSample);
        }
        return rc;
    }
    if(write){
        const auto stock=get<uint64_t>(node,0x160);
        if(!sameTime(get<Time>(node,0x198),r.next.end-p.frames)||
           get<uint32_t>(node,0x1b0)!=p.frames||
           !sameTime(get<Time>(node,0x168),int64_t(r.next.sample))||
           (stock!=p.raw+legacyStep(p.frames) && stock!=r.next.expected)){
            ++st.mismatch;st.disabled=true;return rc;
        }
        put(node,0x160,r.next.expected);
        ++st.commits;
    }
    if(st.calls==1)++st.first;
    if(r.next.extrapolated)++st.synthetic;
    if(r.gap){++st.gaps;if(!r.fill)++st.disjoint;}
    st.fill+=r.fill;
    state=r.next;
    return rc;
}
}
