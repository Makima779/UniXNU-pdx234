#pragma once
#include "PdxCamLiveV2.h"
#include <pthread.h>
// Adapt lenses.patch to asynchronous START. One lease spans the entire
// TAKE/copy/GIVE operation. Drain the previous owner before changing epoch.
class LensGate {
    pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
    uint64_t epoch=0;
public:
    struct Guard {
        LensGate &g;
        explicit Guard(LensGate &gate):g(gate){pthread_mutex_lock(&g.lock);}
        ~Guard(){pthread_mutex_unlock(&g.lock);}
        Guard(const Guard&)=delete;
    };
    bool current(uint64_t token)const{return token&&epoch==token;}
    uint64_t advance(){return ++epoch;}
};
