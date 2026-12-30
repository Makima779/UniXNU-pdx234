// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>
enum F1State { F1Off, F1Ok, F1Missing, F1Perm, F1Hash, F1Error, F1Size, F1Busy, F1Wait, F1Reading };
enum { F1MetaBytes=130, F1HandleOff=40, F1HandleBytes=58 };
static inline int f1Policy(int dir,int typeOK,int ownerDisk,unsigned uid,
                           unsigned mode,unsigned links,uint64_t n,unsigned want) {
    if (!typeOK || !ownerDisk || uid || (mode&07777U)!=(dir?0700U:0400U) ||
        (!dir && links!=1)) return F1Perm;
    return (!dir && n!=want)?F1Size:F1Ok;
}
#ifdef __cplusplus
#include "PdxFpF1Core.h"
namespace f1load {
using namespace pdx_fp_f1;
struct Gate {
    unsigned status;
    bool manual; // guarded by the same lock as the DMA slots
    bool start() {
        unsigned v=F1Off;
        return __atomic_compare_exchange_n(&status,&v,F1Wait,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    }
    void set(unsigned n) { __atomic_store_n(&status,n,__ATOMIC_RELEASE); }
    unsigned get() const { return __atomic_load_n(&status,__ATOMIC_ACQUIRE); }
    bool permit(bool active) const { return !manual && !active && get()==F1Reading; }
};
static inline int validate(const uint8_t *meta,const uint8_t *ta,const uint8_t *stock) {
    uint8_t sum[32];
    sha256Compute(meta,98,sum);
    if (memcmp(meta,"PDX1TA01",8) || memcmp(sum,meta+98,32) ||
        memcmp(stock,meta+8,32)) return F1Hash;
    unsigned nz=0;
    for(unsigned i=0;i<F1HandleBytes;++i) nz|=meta[F1HandleOff+i];
    if(!nz) return F1Hash;
    sha256Compute(ta,kStockEgisapBytes,sum);
    return memcmp(sum,stock,32)?F1Hash:F1Ok;
}
// The reader and submitter never own these buffers. Erase even after a short read.
template<class IO> int run(IO &io, Gate &gate, const uint8_t *stock) {
    if(!io.ready()) return F1Wait;
    gate.set(F1Reading);
    uint8_t meta[F1MetaBytes]={};
    uint8_t *ta=nullptr;
    int rc=io.read(0,meta,sizeof(meta));
    if(rc==F1Ok) {
        ta=io.alloc(kStockEgisapBytes);
        rc=ta?io.read(1,ta,kStockEgisapBytes):F1Error;
    }
    if(rc==F1Ok) rc=validate(meta,ta,stock);
    if(rc==F1Ok) rc=io.ready()?io.submit(ta,meta+F1HandleOff):F1Wait;
    if(ta) { io.wipe(ta,kStockEgisapBytes); io.release(ta,kStockEgisapBytes); }
    io.wipe(meta,sizeof(meta));
    return rc;
}
}
#endif
