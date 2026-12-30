#pragma once
#include "Command.hpp"
namespace pdx4 {
// Internal workloop-only v2 binding. The C49 owner supplies validated CB5
// slot identities. No Video Mode counters or DCS scheduling are exposed.
struct Backend {
    Engine *e;
    uint64_t (*clock)();
    unsigned reserved,shared;
    NativeDpuBackendOps ops;
    static Engine &engine(void *p){return *static_cast<Backend*>(p)->e;}
    static bool send(void *p,const Layer *l,uint32_t n,uint32_t bg,bool,uint64_t *hint){
        auto &b=*static_cast<Backend*>(p);
        if(hint)*hint=0;
        return b.e->present(l,n,b.reserved,bg,b.clock(),b.shared);
    }
    void bind(Engine &s,uint64_t (*us)()){
        e=&s;clock=us;
        ops.abiVersion=native_dpu::kBackendAbiVersionV2;
        ops.structSize=sizeof(ops);
        ops.name="PDX234 DPU9 Command";
        ops.context=this;
        ops.internalSlotMask=s.allowedSlots();
        ops.defaultMaxLayers=1;
        ops.capabilities=native_dpu::kCapMultiLayer|native_dpu::kCapSmartDma|native_dpu::kCapQseed4;
        if(s.hw.ubwcReady)ops.capabilities|=native_dpu::kCapUbwcDirect|native_dpu::kCapUbwcCompanion;
        ops.start=[](void *p,unsigned w,unsigned h,unsigned hz){
            return w==1096 && h==2560 && hz==120 && engine(p).route();
        };
        ops.stop=[](void *p){engine(p).quiesce();};
        ops.canScanout=[](void *p,const Layer *l,unsigned n){
            auto &x=engine(p);
            sm8550_dpu9::rm::Plan plan{};
            return x.stage && n<=(x.stage==1?1u:4u) && validateAndPlan(x.hw,l,n,plan);
        };
        ops.presentWithBackground=send;
        ops.present=[](void *p,const Layer *l,unsigned n,bool fast,uint64_t *hint){
            return send(p,l,n,0xff000000,fast,hint);
        };
        ops.pollLatched=[](void *p,uint64_t *hint){
            auto &b=*static_cast<Backend*>(p);
            if(hint)*hint=0;
            return b.e->poll(b.clock());
        };
        ops.reserveScanout=[](void *p,const Key *k,unsigned n){engine(p).hw.busy.setPreparing(k,n);};
        ops.scanoutBusy=[](void *p,uint64_t key){return engine(p).hw.busy.isBusy(key);};
        ops.activeScanoutKeys=[](void *p,Key *out,unsigned n){return engine(p).hw.busy.copyActive(out,n);};
        ops.getRefreshRate=[](void*){return 120u;};
    }
};
}
