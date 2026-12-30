#pragma once
// One replaceable bucket. Audio callbacks never sleep, allocate or enter the bus.
// Epoch changes discard racing writers. Cancellation cannot interrupt an in-flight
// bounded STOP transaction. There is no replay after a route change.
struct IosSink {
    unsigned state; // low 7 bits pending amplitude, bit 7 running, upper bits epoch
    unsigned physical;
    void route(bool on) {
        unsigned old=__atomic_load_n(&state,__ATOMIC_RELAXED);
        while(!__atomic_compare_exchange_n(&state,&old,((old+256)&~255u)|(on?128u:0u),
                                           false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) {}
    }
    bool submit(unsigned amp) {
        if(!amp || amp>127 || !__atomic_load_n(&physical,__ATOMIC_ACQUIRE)) return false;
        unsigned old=__atomic_load_n(&state,__ATOMIC_ACQUIRE);
        if(!(old&128) || (old&127)>=amp) return false;
        return __atomic_compare_exchange_n(&state,&old,(old&~127u)|amp,false,
                                           __ATOMIC_RELEASE,__ATOMIC_RELAXED);
    }
    unsigned take(){
        unsigned v=__atomic_fetch_and(&state,~127u,__ATOMIC_ACQ_REL);
        return (v&128)?v&127:0;
    }
    static unsigned duration(unsigned a){ return a<43?8:a<86?12:18; }
    static unsigned attenuation(unsigned a){ return 96+(127-a); }
};
