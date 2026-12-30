#pragma once
#include <atomic>
#include <stdint.h>
namespace micchain {
// All positions are pre-latency 48 kHz sample indices, half-open intervals.
struct Continuity {
    std::atomic<int64_t> end{0}; // -1: serial input proc owns the timeline
    std::atomic<int64_t> origin{0};
    std::atomic<unsigned> pending{0};
    std::atomic<bool> closed{false}, fault{false};
    std::atomic<uint64_t> hint{0};
    std::atomic<uintptr_t> coordinator{0};
    std::atomic<unsigned> generation{0};
    std::atomic<int64_t> settings{0};
    std::atomic<unsigned> markers{0}, rejected{0};
    // The following counters are confined to the sample generator queue.
    int64_t silence=0,tail=0;
    unsigned failures=0,late=0,hit=0,abandon=0;
    static constexpr int64_t hold=2208,quantum=1104,maxDebt=48000;
    void boot(int64_t t){
        int64_t zero=0;
        if(t>0&&t<INT64_MAX-48000)origin.compare_exchange_strong(zero,t);
    }
    int64_t enter(){
        if(closed.load())return -1;
        auto v=end.load();
        while(v>=0){
            if(end.compare_exchange_weak(v,-1)){
                if(closed.load()){end.store(v);return -1;}
                ++pending;return v;
            }
        }
        return -1;
    }
    void leave(int64_t before,int64_t after,bool ok,bool consumed){
        if(consumed&&(!ok||after<before))fault.store(true);
        end.store(ok&&after>=before?after:before);
    }
    void drained(){--pending;}
    // Timer and final flush share one serial queue. Construct before claiming.
    // Concurrent input either wins the CAS or sees the full reservation.
    template<class Make,class Emit,class Release>
    void service(int64_t now,int64_t cut,bool final,Make make,Emit emit,Release release){
        if(now<=0||now>INT64_MAX-48000||fault.load())return;
        for(unsigned i=0;i<(final?44u:4u);++i){
            int64_t seen=end.load();
            int64_t a=seen?seen:origin.load();
            if(a<=0||pending.load()||fault.load()||(!final&&closed.load()))return;
            int64_t limit=final?now:now-hold;
            if(cut>0&&a<cut&&limit>=cut)limit=cut;
            if(limit<=a)return;
            if(limit-a>maxDebt){++abandon;fault.store(true);return;}
            auto len=limit-a;
            if(len>quantum)len=quantum;
            if(!final && len<quantum && a+len!=cut)return;
            auto block=make(a,uint32_t(len));
            if(!block){++failures;return;}
            int64_t next=a+len;
            if((!final&&closed.load())||pending.load()||fault.load()||
               !end.compare_exchange_strong(seen,next)){release(block);++late;return;}
            emit(block);release(block);
            silence+=len;if(final)tail+=len;
            if(next==cut){++hit;if(!final)return;}
        }
    }
};
struct Marker {
    // Legacy absolute host seconds -> native ticks, never scale node PTS.
    static bool recover(int64_t ns,uint64_t begin,uint64_t done,uint64_t& tick){
        if(ns<=0||done<begin||done-begin>192000000)return false;
        auto q=(__uint128_t(ns)*3+62)/125;
        if(q>UINT64_MAX)return false;
        tick=uint64_t(q);
        if(tick>done?tick-done>38400:done-tick>192000000)return false;
        if(tick<begin&&begin-tick>6720000)return false;
        // Wholly within the request window is ambiguous at short uptime.
        auto native=(__uint128_t(ns)*12+312)/625;
        return native+1920000<begin;
    }
};
}
