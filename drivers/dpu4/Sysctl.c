#include <sys/param.h>
#include <sys/sysctl.h>
extern int pdx4_ubwc_mode;
SYSCTL_INT(_hw, OID_AUTO, unixnu_dpu_ubwc_scanout, CTLFLAG_RD | CTLFLAG_LOCKED,
           &pdx4_ubwc_mode, 0, "Command mode scanout: off, application, all");

#include <sys/proc.h>
#include <libkern/libkern.h>
extern const char *proc_best_name(proc_t);
static unsigned caLayers, caHits;
unsigned pdx_ca_set(int mode,unsigned *hits);
int pdx_ca_vmm(int original);
unsigned pdx_ca_set(int mode,unsigned *hits){
    if(mode==0 || mode==1)__atomic_store_n(&caLayers,(unsigned)mode,__ATOMIC_RELEASE);
    *hits=__atomic_load_n(&caHits,__ATOMIC_RELAXED);
    return __atomic_load_n(&caLayers,__ATOMIC_ACQUIRE);
}
int pdx_ca_vmm(int original){
    if(original && __atomic_load_n(&caLayers,__ATOMIC_ACQUIRE)){
        proc_t p=current_proc();
        const char *name=p?proc_best_name(p):NULL;
        if(name && !strcmp(name,"backboardd")){
            __atomic_fetch_add(&caHits,1,__ATOMIC_RELAXED);
            return 0;
        }
    }
    return original;
}
