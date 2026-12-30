#pragma once
#include <stdint.h>
#ifndef PDX_FREEZER
#define PDX_FREEZER 1
#endif
// Enable only together with a rebuilt and independently verified user library.
#ifndef PDX_DASD_GUARD_READY
#define PDX_DASD_GUARD_READY 0
#endif
static inline unsigned pdx_vm_mode(unsigned request,unsigned mode,unsigned state,
    uint64_t pages,uint64_t seed,uint64_t total,uint64_t avail,uint32_t bsize,
    unsigned before,unsigned after,uint64_t errors,int mount_ok,int dir_ok) {
    const uint64_t gib=1ULL<<30;
    return PDX_FREEZER && request==1 && mode==2 && (state==2 || state==3) &&
        pages>=16*gib/4096 && pages<=0xffffffffULL && seed==pages*4096 &&
        bsize>=4096 && bsize<=65536 && !(bsize&(bsize-1)) &&
        total>=12*gib/bsize && total<=seed/bsize && avail<=total && avail>=4*gib/bsize &&
        !before && !after && !errors && mount_ok && dir_ok ? 32 : 2;
}
