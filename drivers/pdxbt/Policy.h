#pragma once
namespace pdxbt {
struct Recovery {
    unsigned attempts=0;
    unsigned backoff(Fault fault){
        if(attempts>=3 || (fault!=Timeout && fault!=Fifo && fault!=BadFrame &&
                          fault!=Sleep && fault!=Busy && fault!=Stopped)) return 0;
        return 100u<<attempts++;
    }
};
struct Signal {
    unsigned pending=0;
    void post(){__atomic_store_n(&pending,1u,__ATOMIC_RELEASE);}
    bool take(){return __atomic_exchange_n(&pending,0u,__ATOMIC_ACQ_REL);}
};
// Zero means no timer. Only unfinished transfers and IBS transitions have deadlines.
inline unsigned deadlineMs(bool fragment,bool backpressure,IbsLink::Tx tx){
    if(fragment || backpressure) return 50;
    if(tx==IbsLink::Tx::Waking) return 100;
    return tx==IbsLink::Tx::Awake?2000:0;
}
}
